//! `mwsqlctl` library. All real work lives here so tests can drive each
//! mutation without spawning a subprocess. The bin is a thin clap wrapper.
//!
//! Two ways to reach the sealed config: the synchronous `ops`/`envs`/… modules
//! read + write the config file in-process (per-user, or the privileged
//! `--offline` path); [`control_client`] speaks to a running daemon over the
//! local control channel so service-mode config commands need no elevation.

pub mod apply;
pub mod audit_tail;
pub mod backend;
pub mod bastion;
pub mod control_client;
pub mod cred;
pub mod doctor;
pub mod envs;
pub(crate) mod exec_path;
pub mod import_poc;
pub mod init;
pub mod installer;
pub mod ops;
pub mod policy;
pub mod probe;
pub(crate) mod prompt;
pub(crate) mod service;
pub mod store;
pub mod uninstall;
pub mod wizard;

use mw_core::config::EngineKind;

/// Where a freshly minted token goes besides the banner.
pub enum TokenSink {
    /// One line on stdout, so `token=$(mwsqlctl grant ...)` captures only it.
    Stdout,
    /// `--token-file`: opened before the token was minted, so a bad path
    /// fails before the old token dies.
    File(std::path::PathBuf, std::fs::File),
    /// Interactive callers (the wizard): the banner is enough.
    Banner,
}

/// Open `path` for writing, readable by its owner only on unix (a file that
/// already exists is narrowed too). Refused: a symlink, and anything but a
/// regular file this user owns, since another owner could still read it. On
/// Windows it takes its directory's ACL. Not truncated: the caller empties it
/// right before writing, so a failure before then keeps the old contents.
pub fn open_private(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true);
    #[cfg(unix)]
    {
        use std::io::{Error, ErrorKind};
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        // O_NONBLOCK: a FIFO planted at the path must not hang the open.
        o.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let f = o.open(path).map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                Error::new(
                    ErrorKind::InvalidInput,
                    "it is a symlink; give the real path",
                )
            } else if e.raw_os_error() == Some(libc::ENXIO) {
                // A FIFO with no reader.
                Error::new(ErrorKind::InvalidInput, "it is not a regular file")
            } else {
                e
            }
        })?;
        let md = f.metadata()?;
        // SAFETY: geteuid has no preconditions and cannot fail.
        if !md.file_type().is_file() || md.uid() != unsafe { libc::geteuid() } {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "it exists and is not a regular file you own; remove it or pick another path",
            ));
        }
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        Ok(f)
    }
    #[cfg(not(unix))]
    o.open(path)
}

/// Replace the whole contents of a file from [`open_private`].
pub fn write_private(mut f: &std::fs::File, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    f.set_len(0)?;
    f.write_all(text.as_bytes())?;
    f.flush()
}

pub fn open_token_file(path: &std::path::Path) -> anyhow::Result<TokenSink> {
    let f = open_private(path)
        .map_err(|e| anyhow::anyhow!("open --token-file {}: {e}", path.display()))?;
    Ok(TokenSink::File(path.to_path_buf(), f))
}

/// Print the per-env client token as an unmissable block. The token is shown
/// **once** (only its hash is stored), so it must be impossible to scroll past
/// unnoticed. Includes a DBeaver-style field list and a paste-ready engine URI
/// so a non-technical operator never has to translate a terse one-liner into a
/// client's connection dialog. The banner goes to stderr, and shows the token
/// only when stderr is a terminal: in CI, stderr is the job log. The token
/// itself goes to `sink`.
pub fn print_token_block(
    env: &str,
    port: u16,
    token: &str,
    engine: EngineKind,
    database: Option<&str>,
    sink: TokenSink,
) -> anyhow::Result<()> {
    use std::io::IsTerminal;
    let where_to = match &sink {
        TokenSink::File(p, _) => format!("(written to {})", p.display()),
        _ => "(on stdout)".to_string(),
    };
    // The banner is the only copy for `Banner`, so it always shows the token.
    let visible = match sink {
        TokenSink::Banner => true,
        TokenSink::File(..) => false,
        TokenSink::Stdout => std::io::stderr().is_terminal(),
    };
    let (shown, in_fields) = if visible {
        (token, token)
    } else {
        (where_to.as_str(), "<token>")
    };
    let bar = "=".repeat(70);
    eprintln!("\n{bar}");
    eprintln!("  CLIENT TOKEN  —  SAVE NOW (shown only once)");
    eprintln!("{bar}");
    eprintln!("  env:     {env}");
    eprintln!("  token:   {shown}");
    // `mwsql` wraps the MySQL client; Postgres users have psql.
    let cmd_env = mw_core::mutate::paste_safe(env, "<env>");
    match engine {
        EngineKind::Postgres => eprintln!(
            "  connect: psql -h 127.0.0.1 -p {port} -U {cmd_env}{}   (password: the token)",
            database
                .map(|d| format!(" -d {}", mw_core::mutate::paste_safe(d, "<database>")))
                .unwrap_or_default()
        ),
        _ => eprintln!("  connect: mwsql login {cmd_env} --port {port}"),
    }
    eprintln!();
    eprintln!("  DBeaver / any SQL client — enter these fields:");
    eprintln!("    Host:      127.0.0.1");
    eprintln!("    Port:      {port}");
    eprintln!(
        "    Database:  {}",
        database.unwrap_or("(none — pick in client)")
    );
    eprintln!("    Username:  {env}");
    eprintln!("    Password:  {in_fields}");
    eprintln!("    SSL:       off / disable");
    if let Some(uri) = engine_uri(engine, env, in_fields, port, database) {
        eprintln!();
        eprintln!("  paste-ready URL (embeds the token — treat it like the password):");
        eprintln!("    {uri}");
    }
    eprintln!("{bar}\n");
    write_token(env, token, sink)
}

/// The token alone, to stdout or the `--token-file`.
pub fn write_token(env: &str, token: &str, sink: TokenSink) -> anyhow::Result<()> {
    match sink {
        TokenSink::Stdout => println!("{token}"),
        TokenSink::File(p, f) => {
            write_private(&f, &format!("{token}\n")).map_err(|e| {
                anyhow::anyhow!(
                    "write the token to {}: {e}. It is lost: run `mwsqlctl grant {}` again",
                    p.display(),
                    mw_core::mutate::paste_safe(env, "<env>")
                )
            })?;
        }
        TokenSink::Banner => {}
    }
    Ok(())
}

/// Render a freshly minted env token from a control-channel [`NewEnvOutputDto`]:
/// the standard token block, then — via [`render_token_note`] — the daemon's
/// persisted-but-not-live WARNING when present. The single render point for
/// `env add`, `grant`, `rotate-token` and the wizard, so every path surfaces
/// the note the same way.
pub fn render_new_env(
    env: &str,
    out: &mw_core::control::NewEnvOutputDto,
    sink: TokenSink,
) -> anyhow::Result<()> {
    let printed = print_token_block(
        env,
        out.listen_port,
        out.token.expose(),
        out.engine,
        out.database.as_deref(),
        sink,
    );
    render_token_note(&out.note);
    printed
}

/// Print the daemon's persisted-but-not-live warning to stderr when present
/// (`note` is `Some` only on the online path, when the env was saved but the live
/// bind failed and a restart is needed). The single note-render point shared by
/// [`render_new_env`] and the `rotate-token` arm, so the warning surfaces
/// identically wherever a token is minted. `None` (clean success, or any
/// direct/offline write) prints nothing.
pub fn render_token_note(note: &Option<String>) {
    if let Some(note) = note {
        eprintln!("⚠ {note}");
    }
}

/// A paste-ready client connection URI for the local proxy listener, or `None`
/// for engines without one (MsSql). The token is the password, so a persisted
/// URI persists the secret — the same exposure as the password field above.
/// All user-supplied components are percent-encoded.
pub fn engine_uri(
    engine: EngineKind,
    env: &str,
    token: &str,
    port: u16,
    database: Option<&str>,
) -> Option<String> {
    let authority = format!("{}:{}@127.0.0.1:{port}", pct(env), pct(token));
    let path = match database {
        Some(db) if !db.is_empty() => format!("/{}", pct(db)),
        _ => String::new(),
    };
    match engine {
        EngineKind::Postgres => Some(format!("postgresql://{authority}{path}?sslmode=disable")),
        EngineKind::MySql => Some(format!("mysql://{authority}{path}")),
        EngineKind::MsSql => None,
    }
}

/// Percent-encode everything outside the RFC 3986 unreserved set. Works byte-wise
/// so multi-byte UTF-8 is encoded correctly.
fn pct(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                o.push(b as char)
            }
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

/// Whether this process is already privileged (root on unix, Administrator on
/// Windows). The `--offline` config path edits the root/service-owned sealed
/// config directly, so it requires this — the CLI no longer auto-elevates for
/// config commands.
pub fn is_privileged() -> bool {
    crate::service::is_root() || crate::service::is_admin()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_file_keeps_old_contents_until_written_and_is_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("tok");
        std::fs::write(&p, "old-token-and-more\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let f = open_private(&p).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "old-token-and-more\n");
        write_private(&f, "new\n").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "new\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&p, &link).unwrap();
            assert!(open_private(&link).is_err(), "a symlink is refused");
            let fifo = dir.path().join("fifo");
            let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
            assert!(open_private(&fifo).is_err(), "a FIFO is refused");
        }
    }

    #[test]
    fn postgres_uri_has_sslmode_disable_and_db_path() {
        let u = engine_uri(
            EngineKind::Postgres,
            "dev",
            "TOK_en-1",
            6033,
            Some("orders"),
        )
        .unwrap();
        assert_eq!(
            u,
            "postgresql://dev:TOK_en-1@127.0.0.1:6033/orders?sslmode=disable"
        );
    }

    #[test]
    fn mysql_uri_has_no_sslmode() {
        let u = engine_uri(EngineKind::MySql, "dev", "tok", 6040, Some("app")).unwrap();
        assert_eq!(u, "mysql://dev:tok@127.0.0.1:6040/app");
    }

    #[test]
    fn none_database_omits_path_segment() {
        let pg = engine_uri(EngineKind::Postgres, "dev", "tok", 6033, None).unwrap();
        assert_eq!(pg, "postgresql://dev:tok@127.0.0.1:6033?sslmode=disable");
        let my = engine_uri(EngineKind::MySql, "dev", "tok", 6033, None).unwrap();
        assert_eq!(my, "mysql://dev:tok@127.0.0.1:6033");
    }

    #[test]
    fn mssql_has_no_uri() {
        assert!(engine_uri(EngineKind::MsSql, "dev", "tok", 6033, Some("db")).is_none());
    }

    #[test]
    fn special_chars_are_percent_encoded() {
        // A database name with a space and an '@' must not break the authority.
        let u = engine_uri(EngineKind::Postgres, "dev", "p@ss/w", 6033, Some("my db")).unwrap();
        assert_eq!(
            u,
            "postgresql://dev:p%40ss%2Fw@127.0.0.1:6033/my%20db?sslmode=disable"
        );
    }
}
