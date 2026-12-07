//! Blocking control-channel client. `mwsqlctl` is synchronous (no tokio), so it
//! speaks the shared [`mw_core::control`] codec directly over a Unix-domain
//! socket (Unix) or a named pipe (Windows). One request per connection: connect,
//! send `Hello`, send the request, read one `Response`.
//!
//! This is the online counterpart to the offline `ops`/`envs`/… modules: in
//! service mode the CLI no longer elevates to write the root-owned sealed config
//! itself — it asks the running privileged daemon over this channel, which
//! authorizes the peer by kernel credentials (root/Administrators or the
//! `middlewhere-admins` group).

use std::io::{Read, Write};
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};

use mw_core::control::{
    read_frame, write_frame, BastionInputDto, EnvInputDto, ProbeResultDto, Request, Response,
    PROTOCOL_VERSION,
};
use mw_core::mutate::{BastionAuthInput, PolicyTarget};

use crate::ops;

/// Socket/pipe name the daemon keys its control channel on. Matches mwsqld's
/// `control::SERVICE_NAME`. Config commands carry no `--service-name`, so this is
/// the fixed default the CLI dials.
pub const CONTROL_SERVICE_NAME: &str = "mwsqld";

/// The privileged group whose members may drive the control channel; only used
/// to phrase the "you're not authorized" hint. Mirrors `control::ADMIN_GROUP`.
const ADMIN_GROUP: &str = "middlewhere-admins";

/// A failed control-channel call, split so the router can tell "the daemon isn't
/// running" (worth an `--offline` hint) apart from every other failure.
#[derive(Debug)]
pub enum CallError {
    /// Nothing is listening — no socket/pipe, or a stale socket with no daemon
    /// behind it. The service is almost certainly not running.
    Unreachable(String),
    /// Everything else: a framing/protocol error, a transport permission denial,
    /// or a `Denied`/`Error` response from the daemon.
    Failed(anyhow::Error),
}

// ---------------------------------------------------------------------------
// mode decision (pure — unit-tested)
// ---------------------------------------------------------------------------

/// How a config/read command reaches the sealed config.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Mode {
    /// Talk to the running daemon over the control channel (service mode).
    Channel,
    /// Read/write the sealed config file in-process (`--user`, or `--offline`).
    Direct,
}

/// Resolve the access mode. The control channel ALWAYS mutates whatever config
/// the running daemon loaded — it cannot target a specific directory — so the
/// channel is only correct when the caller means "the running system service".
/// Channel iff a flagless command (no `--user`, no `--offline`, no explicit
/// `--state-dir`/`MW_STATE_DIR`) resolves to the system service dir; everything
/// else edits a config file directly:
///   - an explicit `--state-dir` names a specific config → Direct (going to the
///     channel would silently mutate the daemon's production config instead);
///   - a v0.2.x legacy per-user resolution (a resolved dir other than the system
///     service dir) → Direct;
///   - `--user` / `--offline` → Direct.
///
/// Both derived inputs are computed here — `state_dir_arg.is_some()` for the
/// explicit-dir test and `resolved_state_dir == default_state_dir()` for the
/// system-target test — so the router and wizard pass only raw inputs and the
/// derivation can't drift between call sites.
///
/// If no daemon is up on the channel path, [`call`] returns
/// [`CallError::Unreachable`] and the CLI prints the recovery hint.
pub fn decide_mode(
    user: bool,
    offline: bool,
    state_dir_arg: Option<&Path>,
    resolved_state_dir: &Path,
) -> Mode {
    let state_dir_explicit = state_dir_arg.is_some();
    let target_is_system = resolved_state_dir == mw_core::state::default_state_dir();
    if !user && !offline && !state_dir_explicit && target_is_system {
        Mode::Channel
    } else {
        Mode::Direct
    }
}

/// Whether a Direct (config-file-editing) command is safe to run without the
/// running service in the loop. Only a **mutation** can clobber the daemon: the
/// Direct path writes the sealed config with no cross-process lock and no live
/// apply, so against a running service it both loses updates (a concurrent
/// channel write can win) and leaves the daemon serving the old config. Reads are
/// always fine, and `--user` targets the per-user dir the daemon never owns.
/// `reachable` is [`is_reachable`]'s result; callers should only probe (and pass
/// `true`) when it could matter — a non-`--user` mutation.
pub fn direct_mutation_ok(is_user: bool, is_mutation: bool, reachable: bool) -> bool {
    !is_mutation || is_user || !reachable
}

/// `--offline` edits the sealed config directly. When that config is the
/// root/service-owned system dir, the process must already be privileged — the
/// CLI no longer auto-elevates for config. Returns whether the offline access is
/// permitted (always true when not offline or the target is user-writable).
pub fn offline_privilege_ok(offline: bool, target_needs_root: bool, privileged: bool) -> bool {
    !offline || !target_needs_root || privileged
}

// ---------------------------------------------------------------------------
// request builders (pure — unit-tested)
// ---------------------------------------------------------------------------

/// Build an [`AddBastion`](Request::AddBastion) payload from the CLI's bastion
/// input plus the already-resolved auth secret (prompted/read locally). Parses
/// pins with `ops::parse_fingerprints`, the same as the offline path.
pub fn bastion_dto(input: &ops::BastionInput, auth: BastionAuthInput) -> Result<BastionInputDto> {
    let fingerprints = ops::parse_fingerprints(&input.fingerprints)?;
    Ok(BastionInputDto {
        name: input.name.clone(),
        host: input.host.clone(),
        port: input.port,
        ssh_user: input.ssh_user.clone(),
        auth,
        fingerprints,
    })
}

/// Build an [`AddEnv`](Request::AddEnv) payload from the CLI's env input. The
/// daemon applies the engine-default port when `backend_port` is `None`, exactly
/// as the offline path does.
pub fn env_dto(input: &ops::EnvInput) -> EnvInputDto {
    EnvInputDto {
        name: input.name.clone(),
        backend_host: input.backend_host.clone(),
        backend_port: input.backend_port,
        engine: input.engine,
        database: input.database.clone(),
        bastion: input.bastion.clone(),
        credential: input.credential.clone(),
        policy: input.policy.clone(),
        listen_port: input.listen_port,
        max_pool: input.max_pool,
        reset_on_release: input.reset_on_release,
    }
}

/// Map the `policy` subcommand's two toggle flags to a [`PolicyTarget`]. Exactly
/// one must be set, matching the offline dispatch.
pub fn policy_target(read_only: bool, read_write: bool) -> Result<PolicyTarget> {
    match (read_only, read_write) {
        (true, false) => Ok(PolicyTarget::ReadOnly),
        (false, true) => Ok(PolicyTarget::ReadWrite),
        _ => bail!("specify exactly one of --read-only, --read-write or --custom"),
    }
}

// ---------------------------------------------------------------------------
// row parsers (pure — unit-tested). The daemon returns tab-delimited rows; the
// wizard needs a few fields back as structured data for its selection prompts.
// ---------------------------------------------------------------------------

/// A bastion's name, host, and pinned-fingerprint count, parsed from a
/// `ListBastions` row (`name\tuser@host:port\tauth\tpinned=N`).
#[derive(Debug, PartialEq, Eq)]
pub struct BastionInfo {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub pinned: usize,
    /// The pinned keys' SHA-256 hashes (base64), when the row lists them.
    pub keys: Vec<String>,
}

pub fn parse_bastion_row(row: &str) -> Option<BastionInfo> {
    let mut f = row.split('\t');
    let name = f.next()?.to_string();
    let endpoint = f.next()?; // user@host:port
    let _auth = f.next()?;
    let pinned = f.next()?.strip_prefix("pinned=")?.parse().ok()?;
    let keys = f
        .next()
        .and_then(|k| k.strip_prefix("keys="))
        .map(|k| {
            k.split(',')
                .filter_map(|f| f.rsplit_once(':').map(|(_, h)| h.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let host_port = endpoint
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(endpoint);
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (host_port, 22),
    };
    Some(BastionInfo {
        name,
        host: host.to_string(),
        port,
        pinned,
        keys,
    })
}

/// A credential name, parsed from a `ListCreds` row (`name\tuser`).
pub fn parse_cred_name(row: &str) -> Option<String> {
    row.split('\t').next().map(|s| s.to_string())
}

/// `policy --custom dml,ddl`: the statement classes to allow; `none` allows
/// reads only.
pub fn custom_policy(list: &str) -> Result<PolicyTarget> {
    let (mut allow_dml, mut allow_ddl, mut allow_admin) = (false, false, false);
    for part in list.split(',').map(str::trim) {
        match part {
            "dml" => allow_dml = true,
            "ddl" => allow_ddl = true,
            "admin" => allow_admin = true,
            "none" if list.trim() == "none" => {}
            other => {
                bail!("--custom takes dml, ddl and admin, comma-separated, or none (got {other:?})")
            }
        }
    }
    Ok(PolicyTarget::Custom {
        allow_dml,
        allow_ddl,
        allow_admin,
    })
}

// ---------------------------------------------------------------------------
// rendering
// ---------------------------------------------------------------------------

/// Render probe results like `env test`: `✓` per connected env, a skip note for
/// an unsupported engine, `✗` for a real failure. Returns `Err` (non-zero exit)
/// if any *supported* env failed, matching the offline env-test semantics.
pub fn render_probe_results(results: &[ProbeResultDto]) -> Result<()> {
    if results.is_empty() {
        eprintln!("validation skipped: no environments configured");
        return Ok(());
    }
    let mut failed = Vec::new();
    for r in results {
        if r.ok {
            eprintln!("✓ {} connected.", r.env);
        } else if !r.supported {
            eprintln!("validation skipped ({}): {}", r.env, r.reason);
        } else {
            eprintln!("✗ {}: {}", r.env, r.reason);
            failed.push(r.env.clone());
        }
    }
    if !failed.is_empty() {
        bail!("connection failed: {}", failed.join(", "));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// transport
// ---------------------------------------------------------------------------

/// Connect, handshake, send `req`, read one response. `state_dir` supplies the
/// Unix fallback socket path so it matches the daemon's own resolution.
pub fn call(service_name: &str, state_dir: &Path, req: &Request) -> Result<Response, CallError> {
    #[cfg(unix)]
    {
        let _ = service_name;
        call_unix(service_name, state_dir, req)
    }
    #[cfg(windows)]
    {
        let _ = state_dir;
        call_windows(service_name, req)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (service_name, state_dir, req);
        Err(CallError::Failed(anyhow!(
            "no control-channel transport on this platform"
        )))
    }
}

/// Cheap liveness probe: is a daemon actually listening on the control channel?
/// Connect (and nothing more) to the socket/pipe the router would dial — a
/// successful connect means a daemon answered. A missing or stale endpoint
/// (connect-refused / not-found) is not-reachable; any other error means the
/// endpoint exists (the daemon is up but e.g. we lack rights), so it counts as
/// reachable — matching [`call`]'s [`CallError::Unreachable`] classification.
/// Used to guard a Direct config mutation from clobbering a running service.
pub fn is_reachable(state_dir: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        let path = unix_socket_path(state_dir, CONTROL_SERVICE_NAME);
        match UnixStream::connect(&path) {
            Ok(_) => true,
            Err(e) => !matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ),
        }
    }
    #[cfg(windows)]
    {
        let _ = state_dir;
        use std::fs::OpenOptions;
        use std::os::windows::fs::OpenOptionsExt;
        const ERROR_FILE_NOT_FOUND: i32 = 2;
        const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
        let pipe = format!(r"\\.\pipe\middlewhere-{CONTROL_SERVICE_NAME}-control");
        match OpenOptions::new()
            .access_mode(PIPE_CLIENT_ACCESS)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(&pipe)
        {
            Ok(_) => true,
            // Only "no such pipe" is not-reachable; busy/access-denied still mean
            // the daemon is up.
            Err(e) => e.raw_os_error() != Some(ERROR_FILE_NOT_FOUND),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = state_dir;
        false
    }
}

/// Call the daemon, turning a not-reachable error into a clear "start the
/// service / use --offline" message. Shared by the router and the wizard, which
/// have both already committed to the channel.
pub fn checked_call(state_dir: &Path, req: &Request) -> Result<Response> {
    match call(CONTROL_SERVICE_NAME, state_dir, req) {
        Ok(r) => Ok(r),
        Err(CallError::Unreachable(ep)) => bail!(
            "the middleWHERE service isn't reachable at {ep}; start it, pass \
             --user for a per-user deployment, or run {} to edit the sealed \
             config directly.",
            offline_hint()
        ),
        Err(CallError::Failed(e)) => Err(e),
    }
}

/// [`checked_call`] specialized to a read that must return `Rows`.
pub fn rows(state_dir: &Path, req: &Request) -> Result<Vec<String>> {
    match checked_call(state_dir, req)? {
        Response::Rows(v) => Ok(v),
        other => bail!("expected a row listing from the daemon, got {other:?}"),
    }
}

/// The platform-appropriate `--offline` invocation for error hints.
fn offline_hint() -> &'static str {
    if cfg!(windows) {
        "`mwsqlctl --offline <cmd>` from an elevated terminal"
    } else {
        "`sudo mwsqlctl --offline <cmd>`"
    }
}

/// Run the handshake + one request/response over an established stream.
fn exchange<S: Read + Write>(stream: &mut S, req: &Request) -> Result<Response> {
    write_frame(
        stream,
        &Request::Hello {
            version: PROTOCOL_VERSION,
        },
    )
    .context("send handshake")?;
    write_frame(stream, req).context("send request")?;
    read_frame(stream).context("read response")
}

/// Map the daemon's reply into the client's `Result`: a `Denied`/`Error`
/// response is an error, a framing failure is an error, anything else is the
/// value the caller renders.
fn finish(exchanged: Result<Response>) -> Result<Response, CallError> {
    match exchanged {
        Ok(Response::Denied(m)) => Err(CallError::Failed(anyhow!(
            "permission denied: {m} (are you in the {ADMIN_GROUP} group?)"
        ))),
        Ok(Response::Error(m)) => Err(CallError::Failed(anyhow!("{m}"))),
        Ok(ok) => Ok(ok),
        Err(e) => Err(CallError::Failed(e)),
    }
}

#[cfg(unix)]
fn call_unix(service_name: &str, state_dir: &Path, req: &Request) -> Result<Response, CallError> {
    use std::os::unix::net::UnixStream;

    let path = unix_socket_path(state_dir, service_name);
    let mut stream = match UnixStream::connect(&path) {
        Ok(s) => s,
        Err(e) => {
            return Err(match e.kind() {
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
                    CallError::Unreachable(path.display().to_string())
                }
                std::io::ErrorKind::PermissionDenied => CallError::Failed(anyhow!(
                    "permission denied opening the control socket {} \
                     (need root or membership in {ADMIN_GROUP})",
                    path.display()
                )),
                _ => CallError::Failed(
                    anyhow::Error::new(e).context(format!("connect {}", path.display())),
                ),
            });
        }
    };
    finish(exchange(&mut stream, req))
}

/// The daemon binds `<runtime>/<svc>.sock` when its runtime dir is usable, else
/// `<state_dir>/control.sock`. Dial the runtime socket when it actually exists,
/// else the state-dir fallback — the same per-OS candidates in the same order as
/// mwsqld `control::unix::resolve_socket`. The runtime dir comes from the single
/// source of truth [`mw_core::control::runtime_dir_for`] so CLI and daemon can
/// never diverge.
#[cfg(unix)]
fn unix_socket_path(state_dir: &Path, svc: &str) -> std::path::PathBuf {
    if let Some(dir) = mw_core::control::runtime_dir_for(std::env::consts::OS) {
        let sock = dir.join(format!("{svc}.sock"));
        if sock.exists() {
            return sock;
        }
    }
    state_dir.join("control.sock")
}

/// FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES |
/// FILE_WRITE_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE: exactly what the
/// daemon's DACL grants the admins group (`ADMINS_PIPE_RIGHTS` in mwsqld).
/// GENERIC_WRITE would also ask for FILE_CREATE_PIPE_INSTANCE, which the group
/// deliberately lacks, and be denied.
#[cfg(windows)]
const PIPE_CLIENT_ACCESS: u32 = 0x0012_0183;

#[cfg(windows)]
fn call_windows(service_name: &str, req: &Request) -> Result<Response, CallError> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_PIPE_BUSY: i32 = 231;
    // SECURITY_IMPERSONATION_LEVEL::SecurityIdentification << 16. Opening the
    // pipe with this (std ORs in SECURITY_SQOS_PRESENT for us) caps the daemon's
    // ImpersonateNamedPipeClient at IDENTIFICATION: it may check our token's
    // membership but never act *as* us. Defense-in-depth against a compromised
    // daemon — the DACL already restricts who can open the pipe at all.
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

    let pipe = format!(r"\\.\pipe\middlewhere-{service_name}-control");
    // A busy pipe means the daemon is up but every instance is momentarily in
    // use; back off briefly and retry rather than failing the command.
    let mut file = None;
    for attempt in 0..10 {
        match OpenOptions::new()
            .access_mode(PIPE_CLIENT_ACCESS)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(&pipe)
        {
            Ok(f) => {
                file = Some(f);
                break;
            }
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                let _ = attempt;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => {
                return Err(CallError::Unreachable(pipe));
            }
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) => {
                return Err(CallError::Failed(anyhow!(
                    "permission denied opening the control pipe (need Administrator \
                     or membership in {ADMIN_GROUP})"
                )));
            }
            Err(e) => {
                return Err(CallError::Failed(
                    anyhow::Error::new(e).context(format!("open control pipe {pipe}")),
                ));
            }
        }
    }
    let Some(mut file) = file else {
        return Err(CallError::Failed(anyhow!(
            "control pipe {pipe} stayed busy; the service is running but overloaded — retry"
        )));
    };
    // Verify before the first byte: requests carry backend and SSH secrets.
    {
        use std::os::windows::io::AsRawHandle;
        if let Err(owner) = pipe_owner_trusted(file.as_raw_handle(), service_name, true) {
            return Err(CallError::Failed(anyhow!(
                "refusing to send to control pipe {pipe}: it is owned by {owner}, not the \
                 middleWHERE service. Another process may be impersonating the service."
            )));
        }
    }
    finish(exchange(&mut file, req))
}

/// Whether the pipe's server side was created by the service. Any local user
/// can create a pipe with this name while the service is down, but only the
/// creator's token owner lands in the pipe's owner field, and an unprivileged
/// token can't claim SYSTEM, Administrators, or `NT SERVICE\<svc>` as owner.
/// `allow_self` also trusts our own user SID (a daemon we ran by hand); same
/// user is not a privilege boundary. `Err` carries the owner SID.
#[cfg(windows)]
fn pipe_owner_trusted(
    pipe: std::os::windows::io::RawHandle,
    service_name: &str,
    allow_self: bool,
) -> Result<(), String> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        EqualSid, IsWellKnownSid, LookupAccountNameW, WinBuiltinAdministratorsSid,
        WinLocalSystemSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };

    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            pipe as _,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 || owner.is_null() {
        return Err(format!("<unreadable owner, error {rc}>"));
    }
    // Free the descriptor (which owns `owner`) on every return below.
    struct FreeSd(PSECURITY_DESCRIPTOR);
    impl Drop for FreeSd {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0 as HLOCAL) };
        }
    }
    let _sd = FreeSd(sd);

    let well_known = unsafe {
        IsWellKnownSid(owner, WinLocalSystemSid) != 0
            || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
    };
    if well_known {
        return Ok(());
    }

    let account: Vec<u16> = format!(r"NT SERVICE\{service_name}")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut sid = vec![0u8; 68]; // SECURITY_MAX_SID_SIZE
    let mut sid_len = sid.len() as u32;
    let mut dom = vec![0u16; 256];
    let mut dom_len = dom.len() as u32;
    let mut sid_use = 0;
    let resolved = unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            account.as_ptr(),
            sid.as_mut_ptr() as *mut c_void,
            &mut sid_len,
            dom.as_mut_ptr(),
            &mut dom_len,
            &mut sid_use,
        )
    } != 0;
    if resolved && unsafe { EqualSid(owner, sid.as_mut_ptr() as PSID) } != 0 {
        return Ok(());
    }
    // SAFETY: GetSecurityInfo returned a valid owner SID, freed with `_sd`.
    let text =
        unsafe { mw_core::winsid::sid_string(owner) }.unwrap_or_else(|| "<unknown SID>".into());
    if allow_self && Some(&text) == mw_core::winsid::process_user_sid().as_ref() {
        return Ok(());
    }
    Err(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::config::{EngineKind, Policy};
    use mw_core::secret::SecretStr;

    /// A pipe this test process creates is owned by our token's default owner:
    /// our own user SID when not elevated (what a squatter from another account
    /// gets, simulated with allow_self=false), or BUILTIN\Administrators when
    /// elevated, which is always trusted.
    #[cfg(windows)]
    #[test]
    fn pipe_owner_check_rejects_unprivileged_creator() {
        use std::ffi::c_void;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
        use windows_sys::Win32::System::Pipes::CreateNamedPipeW;
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let name = format!(r"\\.\pipe\mwsqlctl-owner-test-{}", std::process::id());
        let wname: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let server = unsafe {
            CreateNamedPipeW(
                wname.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                0,
                1,
                512,
                512,
                0,
                std::ptr::null(),
            )
        };
        assert_ne!(server, INVALID_HANDLE_VALUE, "create test pipe");
        let client = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .expect("open test pipe");

        let elevated = unsafe {
            let mut tok: HANDLE = std::ptr::null_mut();
            assert_ne!(
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok),
                0
            );
            let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut n = 0;
            let ok = GetTokenInformation(
                tok,
                TokenElevation,
                &mut e as *mut _ as *mut c_void,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut n,
            );
            CloseHandle(tok);
            ok != 0 && e.TokenIsElevated != 0
        };

        let as_other_user = pipe_owner_trusted(client.as_raw_handle(), "mwsqld", false);
        let as_self = pipe_owner_trusted(client.as_raw_handle(), "mwsqld", true);
        unsafe { CloseHandle(server) };
        assert!(as_self.is_ok(), "own pipe must be trusted: {as_self:?}");
        if elevated {
            assert!(
                as_other_user.is_ok(),
                "admin-owned pipe is trusted: {as_other_user:?}"
            );
        } else {
            let owner = as_other_user.expect_err("another user's pipe must be rejected");
            assert_eq!(
                Some(owner),
                mw_core::winsid::process_user_sid(),
                "owner should be our own user SID"
            );
        }
    }

    fn bastion_input() -> ops::BastionInput {
        ops::BastionInput {
            name: "jump".into(),
            host: "db.example.com".into(),
            port: 2222,
            ssh_user: "ops".into(),
            key_file: None,
            password_stdin: false,
            fingerprints: vec!["ssh-ed25519:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU".into()],
        }
    }

    #[test]
    fn bastion_dto_carries_fields_and_parses_the_fingerprint() {
        let input = bastion_input();
        let dto = bastion_dto(&input, BastionAuthInput::Password(SecretStr::new("pw"))).unwrap();
        assert_eq!(dto.name, "jump");
        assert_eq!(dto.host, "db.example.com");
        assert_eq!(dto.port, 2222);
        assert_eq!(dto.ssh_user, "ops");
        let [fp] = dto.fingerprints.as_slice() else {
            panic!("one fingerprint parsed")
        };
        assert_eq!(fp.algo, "ssh-ed25519");
        assert_eq!(fp.sha256_b64, "+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU");
        assert!(matches!(dto.auth, BastionAuthInput::Password(_)));
    }

    #[test]
    fn bastion_dto_without_fingerprint_is_none() {
        let mut input = bastion_input();
        input.fingerprints.clear();
        let dto = bastion_dto(&input, BastionAuthInput::Password(SecretStr::new("pw"))).unwrap();
        assert!(dto.fingerprints.is_empty());
    }

    #[test]
    fn env_dto_maps_all_fields() {
        let input = ops::EnvInput {
            name: "stage".into(),
            backend_host: "10.0.0.5".into(),
            backend_port: Some(5433),
            engine: EngineKind::Postgres,
            database: Some("orders".into()),
            bastion: Some("jump".into()),
            credential: "ro".into(),
            policy: Policy::ReadOnly,
            listen_port: Some(6055),
            max_pool: Some(12),
            reset_on_release: true,
        };
        let dto = env_dto(&input);
        assert_eq!(dto.name, "stage");
        assert_eq!(dto.backend_host, "10.0.0.5");
        assert_eq!(dto.backend_port, Some(5433));
        assert_eq!(dto.engine, EngineKind::Postgres);
        assert_eq!(dto.database.as_deref(), Some("orders"));
        assert_eq!(dto.bastion.as_deref(), Some("jump"));
        assert_eq!(dto.credential, "ro");
        assert_eq!(dto.listen_port, Some(6055));
        assert_eq!(dto.max_pool, Some(12));
        assert!(dto.reset_on_release);
    }

    #[test]
    fn policy_target_requires_exactly_one_flag() {
        assert_eq!(policy_target(true, false).unwrap(), PolicyTarget::ReadOnly);
        assert_eq!(policy_target(false, true).unwrap(), PolicyTarget::ReadWrite);
        assert!(policy_target(false, false).is_err());
        assert!(policy_target(true, true).is_err());
    }

    #[test]
    fn decide_mode_channel_only_for_flagless_system_target() {
        // (user, offline, state_dir_arg, resolved_state_dir) — the helper derives
        // state_dir_explicit + target_is_system from the last two.
        let sys = mw_core::state::default_state_dir();
        let other = std::path::Path::new("/srv/mw-elsewhere");
        // The ONLY channel case: flagless, no explicit --state-dir, resolves to
        // the system service dir.
        assert_eq!(decide_mode(false, false, None, &sys), Mode::Channel);
        // Flagless but resolved to a legacy per-user dir → direct (edit it in
        // place; there is no system daemon to talk to).
        assert_eq!(decide_mode(false, false, None, other), Mode::Direct);
        // An explicit --state-dir names a specific config → direct, even when it
        // happens to equal the system dir; the channel can't target a dir, so
        // routing it to the channel would silently mutate the daemon's config.
        assert_eq!(decide_mode(false, false, Some(&sys), &sys), Mode::Direct);
        assert_eq!(decide_mode(false, false, Some(other), other), Mode::Direct);
        // The explicit flags force direct.
        assert_eq!(decide_mode(true, false, None, &sys), Mode::Direct); // --user
        assert_eq!(decide_mode(false, true, None, &sys), Mode::Direct); // --offline
    }

    #[test]
    fn direct_mutation_blocked_only_when_reachable_nonuser_mutation() {
        // Reads never touch the daemon's config → always allowed.
        assert!(direct_mutation_ok(false, false, true));
        // A non-user mutation with the service up is the one refused case.
        assert!(!direct_mutation_ok(false, true, true));
        // Same mutation, no daemon up → fine to edit the file directly.
        assert!(direct_mutation_ok(false, true, false));
        // --user targets the per-user dir the daemon never owns → allowed even
        // when a system daemon happens to be reachable.
        assert!(direct_mutation_ok(true, true, true));
    }

    #[test]
    fn offline_against_system_dir_requires_privilege() {
        // Not offline: always fine, privilege irrelevant.
        assert!(offline_privilege_ok(false, true, false));
        // Offline against a user-writable target: fine unprivileged.
        assert!(offline_privilege_ok(true, false, false));
        // Offline against the root-owned system dir: needs privilege.
        assert!(!offline_privilege_ok(true, true, false));
        assert!(offline_privilege_ok(true, true, true));
    }

    #[test]
    fn parse_bastion_row_extracts_name_host_and_pin_count() {
        let info = parse_bastion_row("jump\tops@db.example.com:2222\tkey\tpinned=2").unwrap();
        assert_eq!(
            info,
            BastionInfo {
                name: "jump".into(),
                host: "db.example.com".into(),
                port: 2222,
                pinned: 2,
                keys: vec![],
            }
        );
        let info =
            parse_bastion_row("b	h:22	key	pinned=2	keys=ssh-ed25519:AAA,ssh-rsa:QQQ").unwrap();
        assert_eq!(info.keys, ["AAA", "QQQ"]);
        // No user@ prefix still yields the host.
        let info = parse_bastion_row("b\thost:22\tpassword\tpinned=0").unwrap();
        assert_eq!(info.host, "host");
        assert_eq!(info.pinned, 0);
        assert!(parse_bastion_row("malformed").is_none());
    }

    #[test]
    fn parse_cred_name_takes_first_field() {
        assert_eq!(parse_cred_name("ro\tdbuser").as_deref(), Some("ro"));
        assert_eq!(parse_cred_name("solo").as_deref(), Some("solo"));
    }

    #[test]
    fn probe_render_fails_only_on_supported_failure() {
        let ok = || ProbeResultDto {
            env: "a".into(),
            ok: true,
            supported: true,
            reason: String::new(),
        };
        let unsupported = || ProbeResultDto {
            env: "m".into(),
            ok: false,
            supported: false,
            reason: "engine mssql not supported yet".into(),
        };
        let hard = || ProbeResultDto {
            env: "b".into(),
            ok: false,
            supported: true,
            reason: "connection refused".into(),
        };
        assert!(render_probe_results(&[ok(), unsupported()]).is_ok());
        assert!(render_probe_results(&[]).is_ok());
        let err = render_probe_results(&[ok(), unsupported(), hard()]).unwrap_err();
        assert!(err.to_string().contains("connection failed"), "{err}");
    }
}
