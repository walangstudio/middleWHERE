//! Guided connection configuration (`mwsqlctl wizard` / `setup`).
//!
//! The wizard configures an **already-installed** deployment: it adds bastions,
//! credentials, and envs (secrets prompted in-process, never on argv or disk in
//! cleartext). Installing the service itself (the system account, the unit,
//! `enable --now`) is `mwsqlctl init`'s job — run that first.
//!
//! In service mode the wizard talks to the running daemon over the control
//! channel: it needs no elevation, and each change is applied live by the
//! privileged daemon (no file write + restart). `--user` configures the
//! per-user deployment directly against the sealed config file.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use mw_core::config::{EngineKind, HostKeyFingerprint, Policy};
use mw_core::control::{CredInputDto, NewEnvOutputDto, Request, Response};
use mw_core::secret::SecretStr;
use mw_core::state::resolve_cli_target;

use crate::ops::{self, Target};
use crate::prompt::{
    confirm, prompt_optional_port, prompt_optional_text, prompt_port, prompt_text, select_index,
    select_owned,
};
use crate::{bastion, control_client, cred, envs, service};

/// The raw flags the wizard resolves its mode from.
pub struct WizardOpts {
    pub state_dir: Option<PathBuf>,
    pub user: bool,
    pub file_keystore: bool,
    /// Which service this configures (cosmetic in channel mode — the control
    /// socket is keyed on the fixed daemon name).
    pub service_name: String,
}

/// Where the wizard applies config: the running daemon over the control channel
/// (service mode), or the sealed config file in-process (`--user`).
enum Backend<'a> {
    Direct(Target<'a>),
    Channel(&'a Path),
}

impl Backend<'_> {
    fn bastion_infos(&self) -> Result<Vec<control_client::BastionInfo>> {
        match self {
            Backend::Direct(t) => Ok(bastion::list(t.state_dir, t.ks)?
                .into_iter()
                .map(|b| control_client::BastionInfo {
                    name: b.name,
                    host: b.host,
                    port: b.port,
                    pinned: b.pinned_fingerprints,
                })
                .collect()),
            Backend::Channel(sd) => Ok(control_client::rows(sd, &Request::ListBastions)?
                .iter()
                .filter_map(|r| control_client::parse_bastion_row(r))
                .collect()),
        }
    }

    fn cred_names(&self) -> Result<Vec<String>> {
        match self {
            Backend::Direct(t) => Ok(cred::list(t.state_dir, t.ks)?
                .into_iter()
                .map(|c| c.name)
                .collect()),
            Backend::Channel(sd) => Ok(control_client::rows(sd, &Request::ListCreds)?
                .iter()
                .filter_map(|r| control_client::parse_cred_name(r))
                .collect()),
        }
    }

    fn add_bastion(&self, input: ops::BastionInput) -> Result<()> {
        match self {
            Backend::Direct(t) => ops::add_bastion(*t, input),
            Backend::Channel(sd) => {
                let auth = ops::resolve_bastion_auth(&input)?;
                let dto = control_client::bastion_dto(&input, auth)?;
                control_client::checked_call(sd, &Request::AddBastion(dto)).map(|_| ())
            }
        }
    }

    /// `password` None prompts for it (masked).
    fn add_credential(&self, name: &str, user: &str, password: Option<SecretStr>) -> Result<()> {
        let password = match password {
            Some(pw) => pw,
            None => SecretStr::new(ops::read_secret("backend password: ", false)?),
        };
        match self {
            Backend::Direct(t) => cred::add(t.state_dir, t.ks, name, user, password),
            Backend::Channel(sd) => control_client::checked_call(
                sd,
                &Request::AddCred(CredInputDto {
                    name: name.to_string(),
                    backend_user: user.to_string(),
                    password,
                }),
            )
            .map(|_| ()),
        }
    }

    fn rotate_credential(&self, name: &str, password: SecretStr) -> Result<()> {
        match self {
            Backend::Direct(t) => cred::rotate(t.state_dir, t.ks, name, password),
            Backend::Channel(sd) => control_client::checked_call(
                sd,
                &Request::RotateCred {
                    name: name.to_string(),
                    password,
                },
            )
            .map(|_| ()),
        }
    }

    fn rm_credential(&self, name: &str) -> Result<()> {
        match self {
            Backend::Direct(t) => cred::rm(t.state_dir, t.ks, name),
            Backend::Channel(sd) => control_client::checked_call(
                sd,
                &Request::RmCred {
                    name: name.to_string(),
                },
            )
            .map(|_| ()),
        }
    }

    /// Returns the control-channel DTO so the daemon's persisted-but-not-live
    /// `note` survives to the render (the direct path has no live apply, so its
    /// `From` conversion sets `note = None`).
    fn add_env(&self, input: ops::EnvInput) -> Result<NewEnvOutputDto> {
        match self {
            Backend::Direct(t) => Ok(ops::add_env(*t, input)?.into()),
            Backend::Channel(sd) => {
                let dto = control_client::env_dto(&input);
                match control_client::checked_call(sd, &Request::AddEnv(dto))? {
                    Response::Token(d) => Ok(d),
                    other => bail!("unexpected response from the service: {other:?}"),
                }
            }
        }
    }

    fn rm_env(&self, name: &str) -> Result<()> {
        match self {
            Backend::Direct(t) => envs::rm(t.state_dir, t.ks, name),
            Backend::Channel(sd) => control_client::checked_call(
                sd,
                &Request::RmEnv {
                    name: name.to_string(),
                },
            )
            .map(|_| ()),
        }
    }

    fn set_fingerprint(&self, name: &str, fp: HostKeyFingerprint) -> Result<()> {
        match self {
            Backend::Direct(t) => bastion::set_fingerprint(t.state_dir, t.ks, name, fp),
            Backend::Channel(sd) => control_client::checked_call(
                sd,
                &Request::SetFingerprint {
                    bastion: name.to_string(),
                    fingerprint: fp,
                },
            )
            .map(|_| ()),
        }
    }

    fn validate(&self, env: &str) -> crate::probe::Validation {
        use crate::probe::Validation;
        match self {
            Backend::Direct(t) => crate::probe::validate(t.state_dir, t.ks, Some(env)),
            Backend::Channel(sd) => {
                match control_client::checked_call(
                    sd,
                    &Request::Probe {
                        env: Some(env.to_string()),
                        all: false,
                    },
                ) {
                    Ok(Response::ProbeResults(rs)) => match rs.into_iter().next() {
                        Some(r) if r.ok => Validation::Ok,
                        Some(r) if !r.supported => Validation::Skipped(r.reason),
                        Some(r) => Validation::Failed(if r.reason.is_empty() {
                            "connection failed".to_string()
                        } else {
                            r.reason
                        }),
                        None => Validation::Skipped("no environments configured".to_string()),
                    },
                    Ok(_) => {
                        Validation::Skipped("unexpected response from the service".to_string())
                    }
                    Err(e) => Validation::Skipped(format!("probe could not run: {e}")),
                }
            }
        }
    }

    fn show_current(&self) -> Result<()> {
        match self {
            Backend::Direct(t) => show_current_direct(*t),
            Backend::Channel(sd) => {
                let bastions = control_client::rows(sd, &Request::ListBastions)?;
                let creds = control_client::rows(sd, &Request::ListCreds)?;
                let envs = control_client::rows(sd, &Request::ListEnvs)?;
                println!("  bastions ({}):", bastions.len());
                for b in &bastions {
                    println!("    {b}");
                }
                println!("  credentials ({}):", creds.len());
                for c in &creds {
                    println!("    {c}");
                }
                println!("  envs ({}):", envs.len());
                for e in &envs {
                    println!("    {e}");
                }
                Ok(())
            }
        }
    }
}

pub fn run(opts: WizardOpts) -> Result<()> {
    run_inner(opts)
}

fn run_inner(opts: WizardOpts) -> Result<()> {
    // Interactive-only. Fail before doing anything when there's no terminal.
    if !std::io::stdin().is_terminal() {
        bail!(
            "the wizard is interactive and needs a terminal. Run it in a TTY, \
             or configure with the individual `mwsqlctl` commands."
        );
    }

    let (state_dir, ks) = resolve_cli_target(opts.state_dir.clone(), opts.user, opts.file_keystore);
    // Share the one mode decision with the command router so they can't drift.
    // The wizard has no --offline; channel iff flagless + system-dir target.
    let service =
        control_client::decide_mode(opts.user, false, opts.state_dir.as_deref(), &state_dir)
            == control_client::Mode::Channel;

    if service {
        service::validate_service_name(&opts.service_name)?;
    }

    let backend = if service {
        Backend::Channel(&state_dir)
    } else {
        Backend::Direct(Target::new(&state_dir, &ks))
    };

    // Confirm the deployment is usable before prompting. Direct mode checks the
    // sealed config exists; channel mode probes the daemon — a running daemon has
    // already loaded its config, so reachability doubles as the initialized check.
    match &backend {
        Backend::Direct(t) => {
            if !ops::is_initialized(t.state_dir) {
                bail!(
                    "no config at {} — run `mwsqlctl --user init` first",
                    state_dir.display()
                );
            }
        }
        Backend::Channel(sd) => {
            control_client::checked_call(sd, &Request::ListEnvs)
                .context("configuring needs the running service (run `mwsqlctl init` first)")?;
        }
    }

    intro(service, &state_dir);

    // Re-run menu: this is always an existing config (init seeded it).
    if existing_config_action(&backend)? == Existing::Quit {
        return Ok(());
    }

    let changed = run_config_backend(&backend)?;

    if service {
        // The daemon applied each change live; nothing to chown or restart.
        if changed {
            println!("\nChanges applied to the running service.");
        }
    } else {
        // Repeat any non-default location, or the daemon looks elsewhere.
        let mut flags = String::from("--user");
        if let Some(dir) = &opts.state_dir {
            flags.push_str(&format!(" --state-dir \"{}\"", dir.display()));
        }
        if opts.file_keystore {
            flags.push_str(" --file-keystore");
        }
        println!("\nDone. Run it (no elevation needed):");
        println!("  mwsqld {flags} run");
    }
    Ok(())
}

fn intro(service: bool, state_dir: &Path) {
    if service {
        println!("middleWHERE — configure connections (service deployment)");
        println!("State dir: {} (root-owned)\n", state_dir.display());
    } else {
        println!("middleWHERE — configure connections (per-user deployment)");
        println!("State dir: {}\n", state_dir.display());
    }
}

/// After config is written as root in service mode: hand the new files back to
/// the service account and restart so the daemon binds the new listeners. Only
/// used by `init`'s already-elevated "configure now" path — the standalone
/// wizard applies changes live over the control channel and never lands here.
pub(crate) fn finalize_service_config(
    service_name: &str,
    state_dir: &Path,
    changed: bool,
) -> Result<()> {
    if cfg!(target_os = "linux") && service::is_root() {
        service::chown_state_dir(state_dir, service_name)?;
        if changed {
            service::restart_service(service_name)?;
        }
    } else if cfg!(windows) && service::is_admin() {
        // Elevated (UAC relaunch / admin shell): restart for real.
        if changed {
            service::restart_service(service_name)?;
        }
    } else if changed {
        println!("\nRestart the service to apply the new configuration:");
        if cfg!(windows) {
            println!("  Restart-Service {service_name}   # run elevated");
        } else if cfg!(target_os = "macos") {
            println!("  sudo launchctl kickstart -k system/com.middlewhere.{service_name}");
        } else {
            println!("  sudo systemctl restart {service_name}");
        }
    }
    Ok(())
}

// ---- existing-config branch -------------------------------------------

#[derive(PartialEq, Eq)]
enum Existing {
    AddMore,
    Quit,
}

fn existing_config_action(backend: &Backend) -> Result<Existing> {
    loop {
        match select_index("What now?", &["Add more", "Show current", "Quit"])? {
            1 => backend.show_current()?,
            2 => return Ok(Existing::Quit),
            _ => return Ok(Existing::AddMore),
        }
    }
}

fn show_current_direct(t: Target) -> Result<()> {
    // Unseal the config once (one OS-keychain unlock in --user mode) and build
    // all three lists from it, rather than unsealing per list.
    let cfg = mw_core::state::load_config(t.state_dir, t.ks)?;
    let bastions = bastion::rows(&cfg);
    let creds = cred::rows(&cfg);
    let envs = envs::rows(&cfg);
    println!("  bastions ({}):", bastions.len());
    for b in &bastions {
        println!(
            "    {} {}:{} user={} auth={}",
            b.name, b.host, b.port, b.ssh_user, b.auth_kind
        );
    }
    println!("  credentials ({}):", creds.len());
    for c in &creds {
        println!("    {} user={}", c.name, c.backend_user);
    }
    println!("  envs ({}):", envs.len());
    for e in &envs {
        println!(
            "    {} {} engine={} cred={} policy={} port={}",
            e.name, e.backend, e.engine, e.credential, e.policy, e.listen_port
        );
    }
    Ok(())
}

// ---- add loops ---------------------------------------------------------

/// The interactive add-bastions/credentials/envs flow. Assumes the deployment is
/// already initialized. Returns whether anything was added. Called both by the
/// standalone `wizard` (over whichever backend) and inline by `init`'s
/// "configure now" prompt (direct, already elevated).
pub(crate) fn run_config(t: Target) -> Result<bool> {
    run_config_backend(&Backend::Direct(t))
}

fn run_config_backend(b: &Backend) -> Result<bool> {
    let bastions = add_bastions_loop(b)?;
    let creds = add_credentials_loop(b)?;
    let envs = add_envs_loop(b)?;
    Ok(bastions || creds || envs)
}

fn add_bastions_loop(b: &Backend) -> Result<bool> {
    let mut added = false;
    while confirm("Add a bastion (an SSH jump host)?", false)? {
        let name = prompt_name("bastion", "Bastion name:")?;
        let host = prompt_text("SSH host:")?;
        let port = prompt_port("SSH port:", 22)?;
        let ssh_user = prompt_text("SSH user:")?;
        let key_file = match select_index("Auth method:", &["private key file", "password"])? {
            0 => Some(PathBuf::from(prompt_text(
                "Private key path (OpenSSH or PEM):",
            )?)),
            _ => None,
        };
        let fingerprints = match prompt_optional_text(
            "Host-key fingerprint (blank to fetch it from the server):",
        )? {
            Some(fp) => vec![fp],
            None => match trust_host_key(&host, port)? {
                Some(fp) => vec![format!("{}:{}", fp.algo, fp.sha256_b64)],
                None => vec![],
            },
        };
        let unpinned = fingerprints.is_empty();
        // add_bastion prompts the password / passphrase in-process (masked).
        match b.add_bastion(ops::BastionInput {
            name: name.clone(),
            host,
            port,
            ssh_user,
            key_file,
            password_stdin: false,
            fingerprints,
        }) {
            Ok(()) => {
                println!("  added bastion {name}");
                if unpinned {
                    println!("{}", unpinned_bastion_warning(&name));
                }
                added = true;
            }
            Err(e) => eprintln!("  ! {e:#}"),
        }
    }
    Ok(added)
}

/// Trust on first use: fetch the server's host key, show it, and return it to
/// pin if the operator accepts it. None if they decline or it can't be read.
fn trust_host_key(host: &str, port: u16) -> Result<Option<HostKeyFingerprint>> {
    let fp = match ops::fetch_host_key(host, port) {
        Ok(fp) => fp,
        Err(e) => {
            eprintln!("  ! {e:#}");
            return Ok(None);
        }
    };
    println!("  {host}:{port} presents this host key:");
    println!("      {} SHA256:{}", fp.algo, fp.sha256_b64);
    println!(
        "  Compare it with the server's own (run `ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub`"
    );
    println!("  there, or check your provider's console) before you trust it.");
    // Default no: trusting a host key must be a deliberate yes.
    Ok(confirm("Trust and pin this key?", false)?.then_some(fp))
}

fn add_credentials_loop(b: &Backend) -> Result<bool> {
    let mut added = false;
    // Envs can create their own login from a URL or inline, so this step is
    // only for logins shared between several envs.
    while confirm(
        "Add a shared credential (a database login several envs reuse)?",
        false,
    )? {
        let name = prompt_name("credential", "Credential name:")?;
        let user = prompt_text("Backend DB user:")?;
        match b.add_credential(&name, &user, None) {
            Ok(()) => {
                println!("  added credential {name}");
                added = true;
            }
            Err(e) => eprintln!("  ! {e:#}"),
        }
    }
    Ok(added)
}

/// An env ready to add, and the credential made for it here (if any), which
/// goes away with it when the env is discarded or fails to add.
struct PendingEnv {
    input: ops::EnvInput,
    /// A login to create just before the env, so an abort mid-prompt leaves
    /// nothing behind.
    new_login: Option<NewLogin>,
    created_cred: Option<String>,
}

struct NewLogin {
    name: String,
    user: String,
    password: SecretStr,
}

impl PendingEnv {
    fn drop_created_cred(&mut self, b: &Backend, creds: &mut Vec<String>) {
        if let Some(name) = self.created_cred.take() {
            match b.rm_credential(&name) {
                Ok(()) => creds.retain(|c| *c != name),
                Err(e) => eprintln!("  ! could not remove credential {name}: {e:#}"),
            }
        }
    }
}

fn add_envs_loop(b: &Backend) -> Result<bool> {
    let mut added = false;
    let mut creds = b.cred_names()?;
    let bastions: Vec<String> = b.bastion_infos()?.into_iter().map(|i| i.name).collect();
    while confirm("Add an environment (a database clients connect to)?", true)? {
        let mut pending = prompt_env_input(&creds, &bastions)?;
        'add: loop {
            let name = pending.input.name.clone();
            if let Some(login) = pending.new_login.take() {
                if let Err(e) = b.add_credential(&login.name, &login.user, Some(login.password)) {
                    eprintln!("  ! {e:#}");
                    break;
                }
                creds.push(login.name.clone());
                pending.created_cred = Some(login.name);
            }
            let out = match b.add_env(pending.input.clone()) {
                Ok(out) => out,
                Err(e) => {
                    eprintln!("  ! {e:#}");
                    pending.drop_created_cred(b, &mut creds);
                    break;
                }
            };
            let print_block = |o: &NewEnvOutputDto| crate::render_new_env(&name, o, false);
            // Validate the live connection; on failure the operator picks
            // what to fix, and the check runs again.
            loop {
                match b.validate(&name) {
                    crate::probe::Validation::Ok => {
                        println!("  ✓ connected");
                        print_block(&out);
                        added = true;
                        break 'add;
                    }
                    crate::probe::Validation::Skipped(note) => {
                        println!("  (validation skipped: {note})");
                        print_block(&out);
                        added = true;
                        break 'add;
                    }
                    crate::probe::Validation::Failed(reason) => {
                        println!("  ✗ could not connect: {reason}");
                        // Only a login made for this env: changing a shared
                        // one would break the other envs that use it.
                        const REENTER: &str = "re-enter the password";
                        let mut options =
                            vec!["edit the details & retry", "keep it anyway", "discard"];
                        if pending.created_cred.is_some() {
                            options.insert(0, REENTER);
                        }
                        let choice = options[select_index("What now?", &options)?];
                        match choice {
                            REENTER => {
                                // A failure here returns to this menu: leaving
                                // the wizard would lose the env's one-time token.
                                let rotated = ops::read_secret("backend password: ", false)
                                    .and_then(|pw| {
                                        b.rotate_credential(
                                            &pending.input.credential,
                                            SecretStr::new(pw),
                                        )
                                    });
                                if let Err(e) = rotated {
                                    println!("  ✗ {e:#}");
                                }
                            }
                            "edit the details & retry" => {
                                b.rm_env(&name)?;
                                pending.drop_created_cred(b, &mut creds);
                                pending = prompt_env_input(&creds, &bastions)?;
                                ensure_bastion_pinned(b, pending.input.bastion.as_deref())?;
                                continue 'add;
                            }
                            "keep it anyway" => {
                                print_block(&out);
                                println!(
                                    "  ! saved without a working connection. Fix it and re-test:"
                                );
                                println!("      mwsqlctl env test {name}");
                                added = true;
                                break 'add;
                            }
                            _ => {
                                b.rm_env(&name)?;
                                pending.drop_created_cred(b, &mut creds);
                                println!("  discarded {name}");
                                break 'add;
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(added)
}

/// Prompt an env: from a pasted connection URL (what hosted databases and
/// docker-compose files give you) or field by field. Either way the login can
/// be created right here; no separate credential step needed.
fn prompt_env_input(creds: &[String], bastions: &[String]) -> Result<PendingEnv> {
    let name = prompt_name("env", "Env name:")?;
    let how = select_index(
        "Connection details:",
        &["paste a connection URL", "enter them one by one"],
    )?;
    let mut new_login = None;
    let (backend_host, backend_port, engine, database, credential) = if how == 0 {
        let parsed = loop {
            let raw = prompt_text(
                "URL, e.g. postgresql://user@host:5432/db (leave the password out; you'll be asked):",
            )?;
            match ops::parse_connection_url(&raw) {
                Ok(p) => break p,
                Err(e) => eprintln!("  ! {e:#}"),
            }
        };
        let cred_name = new_cred_name(&name, creds)?;
        let password = match parsed.password {
            Some(pw) => pw,
            None => SecretStr::new(ops::read_secret("backend password: ", false)?),
        };
        new_login = Some(NewLogin {
            name: cred_name.clone(),
            user: parsed.db_user,
            password,
        });
        (
            parsed.host,
            parsed.port,
            parsed.engine,
            parsed.database,
            cred_name,
        )
    } else {
        let backend_host = prompt_text("Backend DB host:")?;
        let engine = match select_index("Engine:", &["mysql", "postgres"])? {
            1 => EngineKind::Postgres,
            _ => EngineKind::MySql,
        };
        let backend_port = prompt_optional_port("Backend port (blank = engine default):")?;
        let database = prompt_optional_text("Default database (blank = none):")?;
        const NEW: &str = "(new login)";
        let mut options = vec![NEW.to_string()];
        options.extend(creds.iter().cloned());
        let pick = if creds.is_empty() {
            NEW.to_string()
        } else {
            select_owned("Database login:", &options)?
        };
        let credential = if pick == NEW {
            let cred_name = new_cred_name(&name, creds)?;
            let user = prompt_text("Backend DB user:")?;
            let password = SecretStr::new(ops::read_secret("backend password: ", false)?);
            new_login = Some(NewLogin {
                name: cred_name.clone(),
                user,
                password,
            });
            cred_name
        } else {
            pick
        };
        (backend_host, backend_port, engine, database, credential)
    };
    let bastion = pick_optional("Bastion (reuse or none):", bastions.to_vec())?;
    let policy = match select_index("Policy:", &["read-only", "read-write"])? {
        1 => Policy::ReadWrite,
        _ => Policy::ReadOnly,
    };
    Ok(PendingEnv {
        input: ops::EnvInput {
            name,
            backend_host,
            backend_port,
            engine,
            database,
            bastion,
            credential,
            policy,
            listen_port: None,
            max_pool: None,
        },
        new_login,
        created_cred: None,
    })
}

/// A name, re-asked until it meets the naming rule.
fn prompt_name(kind: &str, label: &str) -> Result<String> {
    loop {
        let n = prompt_text(label)?;
        match mw_core::mutate::check_name(kind, &n) {
            Ok(()) => return Ok(n),
            Err(e) => eprintln!("  ! {e}"),
        }
    }
}

/// A credential named after the env, unless that name is taken.
fn new_cred_name(env: &str, creds: &[String]) -> Result<String> {
    if !creds.iter().any(|c| c == env) {
        return Ok(env.to_string());
    }
    loop {
        let n = prompt_name("login", &format!("Login name (\"{env}\" is taken):"))?;
        if !creds.contains(&n) {
            return Ok(n);
        }
        eprintln!("  ! {n:?} is taken too");
    }
}

fn pick_optional(msg: &str, names: Vec<String>) -> Result<Option<String>> {
    if names.is_empty() {
        return Ok(None);
    }
    let mut opts = vec!["(none)".to_string()];
    opts.extend(names);
    let pick = select_owned(msg, &opts)?;
    Ok(if pick == "(none)" { None } else { Some(pick) })
}

/// Warning shown when a bastion is left without a pinned host key. The daemon
/// refuses every connection through an unpinned bastion (and so do the probes
/// and service units), so the env can never validate until one is pinned.
fn unpinned_bastion_warning(name: &str) -> String {
    let name = mw_core::mutate::paste_safe(name, "<name>");
    format!(
        "  ! no host-key fingerprint pinned. Connections through this bastion WILL be\n\
         \x20   refused until one is. Pin it later (fetches the key and shows it):\n\
         \x20     mwsqlctl bastion pin {name} --trust-host-key\n\
         \x20   or pin a known SHA256:<b64> fingerprint with --fingerprint."
    )
}

/// After a failed env validation, if the chosen bastion has no pinned host key
/// the connection can never succeed. Offer to fetch and pin one so the retry
/// can work.
fn ensure_bastion_pinned(b: &Backend, bastion: Option<&str>) -> Result<()> {
    let Some(name) = bastion else { return Ok(()) };
    let Some(info) = b.bastion_infos()?.into_iter().find(|i| i.name == name) else {
        return Ok(());
    };
    if info.pinned > 0 {
        return Ok(());
    }
    println!("  bastion {name} has no pinned host key, so connections through it are refused.");
    if let Some(fp) = trust_host_key(&info.host, info.port)? {
        b.set_fingerprint(name, fp)?;
        println!("  pinned {name}");
    } else {
        println!("{}", unpinned_bastion_warning(name));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpinned_warning_states_refusal_and_how_to_obtain() {
        let w = unpinned_bastion_warning("jump");
        assert!(w.contains("refused"), "must say connections are refused");
        assert!(
            w.contains("mwsqlctl bastion pin jump --trust-host-key"),
            "must say how to pin it later"
        );
        assert!(
            w.contains("SHA256:<b64>"),
            "must state the expected pin format"
        );
    }
}
