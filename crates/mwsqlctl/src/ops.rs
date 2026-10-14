//! Shared command logic for the `mwsqlctl` bin and the `wizard`.
//!
//! Each clap subcommand arm and each wizard step funnels through one function
//! here, so secret prompting, argument assembly, and the CRUD call live in a
//! single place. Functions stay quiet — they return data/strings and let the
//! caller print — so they're driveable from tests and from the wizard without
//! duplicating `main`'s glue.

use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};

use mw_core::config::{EngineKind, HostKeyFingerprint, Policy};
use mw_core::secret::{SecretBytes, SecretStr};
use mw_core::state::{init as state_init, KeystoreChoice, CONFIG_FILE_NAME};

use crate::installer::{self, InstallParams};
use crate::{bastion, cred, envs};

/// The (state dir, keystore) pair every op needs. Built once per session.
#[derive(Clone, Copy)]
pub struct Target<'a> {
    pub state_dir: &'a Path,
    pub ks: &'a KeystoreChoice,
}

impl<'a> Target<'a> {
    pub fn new(state_dir: &'a Path, ks: &'a KeystoreChoice) -> Self {
        Self { state_dir, ks }
    }
}

/// True once `init` has sealed a config in this state dir. The signal the
/// wizard uses to decide between first-run and add-more.
pub fn is_initialized(state_dir: &Path) -> bool {
    state_dir.join(CONFIG_FILE_NAME).exists()
}

/// First-time setup. Wraps [`mw_core::state::init`], which creates the dirs and
/// refuses to overwrite an existing sealed config.
pub fn init(t: Target) -> Result<()> {
    state_init(t.state_dir, t.ks)
}

/// Non-secret inputs for adding a bastion; the secret (password or key
/// passphrase) is prompted in-process by [`add_bastion`].
pub struct BastionInput {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub ssh_user: String,
    /// PEM private key path; when set, key auth is used instead of a password.
    pub key_file: Option<PathBuf>,
    /// Read the bastion password from stdin instead of prompting.
    pub password_stdin: bool,
    pub fingerprints: Vec<String>,
}

/// Only one pinned key per bastion is wired end to end today: the mutation and
/// the control DTO both carry a single fingerprint. Accepting several and
/// keeping `.first()` would silently drop the rest, and the drop only surfaces
/// much later as a hard connection refusal when the unpinned host answers.
pub fn single_fingerprint(fingerprints: &[String]) -> Result<Option<HostKeyFingerprint>> {
    if fingerprints.len() > 1 {
        bail!(
            "only one --fingerprint is supported per bastion (got {}); \
             pin the key the bastion presents today",
            fingerprints.len()
        );
    }
    fingerprints
        .first()
        .map(|s| parse_fingerprint(s))
        .transpose()
}

/// Resolve a bastion's auth secret in-process: read the PEM key file (prompting
/// for a passphrase) or prompt for the SSH password. Shared by the offline
/// [`add_bastion`] and the online control-channel path so both prompt
/// identically before the secret is sealed / sent.
pub fn resolve_bastion_auth(input: &BastionInput) -> Result<bastion::BastionAuthInput> {
    if let Some(path) = &input.key_file {
        let pem = std::fs::read(path).with_context(|| format!("read key {}", path.display()))?;
        // With a key, --password-stdin carries its passphrase.
        let passphrase = if input.password_stdin {
            Some(SecretStr::new(read_secret("key passphrase: ", true)?))
        } else if read_yes_no("key has a passphrase? [y/N]: ")? {
            Some(SecretStr::new(read_secret("key passphrase: ", false)?))
        } else {
            None
        };
        // Catch a wrong passphrase or a non-key file now, not at first connect.
        check_key(path, passphrase.as_ref())?;
        Ok(bastion::BastionAuthInput::Key {
            pem: SecretBytes::new(pem),
            passphrase,
        })
    } else {
        let pw = read_secret("bastion password: ", input.password_stdin)?;
        Ok(bastion::BastionAuthInput::Password(SecretStr::new(pw)))
    }
}

pub fn add_bastion(t: Target, input: BastionInput) -> Result<()> {
    let auth = resolve_bastion_auth(&input)?;
    let fingerprint = single_fingerprint(&input.fingerprints)?;
    bastion::add(
        t.state_dir,
        t.ks,
        bastion::BastionAddArgs {
            name: &input.name,
            host: &input.host,
            port: input.port,
            ssh_user: &input.ssh_user,
            auth,
            fingerprint,
        },
    )
}

pub fn add_credential(t: Target, name: &str, user: &str, password_stdin: bool) -> Result<()> {
    let pw = read_secret("backend password: ", password_stdin)?;
    cred::add(t.state_dir, t.ks, name, user, SecretStr::new(pw))
}

pub fn rotate_credential(t: Target, name: &str, password_stdin: bool) -> Result<()> {
    let pw = read_secret("new backend password: ", password_stdin)?;
    cred::rotate(t.state_dir, t.ks, name, SecretStr::new(pw))
}

/// A backend connection string, split into the pieces `env add` needs.
/// Everything a hosted database hands you (Supabase, Neon, RDS, a
/// docker-compose file) is already in this shape, so accepting it directly
/// saves inventing a credential name and retyping five flags.
#[derive(Debug)]
pub struct ParsedUrl {
    pub engine: EngineKind,
    pub host: String,
    pub port: Option<u16>,
    pub database: Option<String>,
    pub db_user: String,
    /// Present only when the URL carried one. Prompted for otherwise, which is
    /// the better habit: a password in the URL lands in shell history and, on
    /// most systems, the process table.
    pub password: Option<SecretStr>,
}

/// Parse `postgres://user:pass@host:5432/db` (or `mysql://…`) into env fields.
/// Percent-encoded userinfo is decoded, so a password with `@` or `/` in it
/// survives the round trip.
pub fn parse_connection_url(raw: &str) -> Result<ParsedUrl> {
    // Not the url itself: it may hold the password.
    let url = url::Url::parse(raw).context("parse connection url")?;
    let engine = match url.scheme() {
        "postgres" | "postgresql" => EngineKind::Postgres,
        "mysql" | "mariadb" => EngineKind::MySql,
        other => bail!(
            "unsupported url scheme {other:?}; use postgres:// or mysql:// \
             (mssql is not implemented yet)"
        ),
    };
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| anyhow!("connection url has no host"))?
        .to_string();
    let db_user = percent_decode(url.username());
    if db_user.is_empty() {
        bail!(
            "connection url has no username; add one (postgres://<user>@host/db) \
             or use --credential to reuse a login you already added"
        );
    }
    let database = match url.path().trim_start_matches('/') {
        "" => None,
        db => Some(percent_decode(db)),
    };
    // Dropping a TLS requirement would silently downgrade to plaintext (or
    // fail later with a generic connect error on hosts that enforce TLS).
    // A CA or cert is refused even next to a TLS-off switch: which switch a
    // client honours varies by driver, and a wrong guess drops verification.
    for (k, v) in url.query_pairs() {
        let key = k.to_ascii_lowercase().replace(['-', '_'], "");
        let val = v.to_ascii_lowercase();
        // useSSL and tls are MySQL-only: a Postgres client ignores them.
        if matches!(engine, EngineKind::Postgres) && matches!(key.as_str(), "usessl" | "tls") {
            continue;
        }
        let requires_tls = match key.as_str() {
            "sslmode" | "ssl" | "usessl" | "requiressl" | "tls" => !matches!(
                val.as_str(),
                "disable" | "disabled" | "allow" | "prefer" | "preferred" | "false" | "0" | "off"
            ),
            // Tuning only, no TLS of their own.
            "sslcompression" | "sslsni" => false,
            "sslnegotiation" => val != "postgres",
            "sslcertmode" => val == "require",
            // Any other ssl*/tls* parameter (ssl-ca, sslcert, sslrootcert, ...).
            k => k.starts_with("ssl") || k.starts_with("tls"),
        };
        if requires_tls {
            bail!(
                "the url asks for TLS ({k}), but middleWHERE does not support TLS to \
                 the backend yet. Reach the database through a --bastion (the SSH tunnel \
                 encrypts it) or over a trusted network, and drop it from the url."
            );
        }
    }
    Ok(ParsedUrl {
        engine,
        host,
        port: url.port(),
        database,
        db_user,
        password: url.password().map(|p| SecretStr::new(percent_decode(p))),
    })
}

/// `url` only percent-decodes lazily, and its decoder yields bytes; userinfo is
/// UTF-8 in practice, so a lossy decode is enough and cannot fail on input.
fn percent_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}

/// Non-secret inputs for adding an env. `backend_port` defaults to the engine's
/// conventional port when `None`.
#[derive(Clone)]
pub struct EnvInput {
    pub name: String,
    pub backend_host: String,
    pub backend_port: Option<u16>,
    pub engine: EngineKind,
    pub database: Option<String>,
    pub bastion: Option<String>,
    pub credential: String,
    pub policy: Policy,
    pub listen_port: Option<u16>,
    pub max_pool: Option<u32>,
}

pub fn add_env(t: Target, input: EnvInput) -> Result<envs::NewEnvOutput> {
    let engine = input.engine;
    envs::add(
        t.state_dir,
        t.ks,
        envs::EnvAddArgs {
            name: &input.name,
            backend_host: &input.backend_host,
            backend_port: input.backend_port.unwrap_or_else(|| engine.default_port()),
            default_database: input.database.as_deref(),
            bastion: input.bastion.as_deref(),
            credential: &input.credential,
            policy: input.policy,
            listen_port: input.listen_port,
            max_pool: input.max_pool,
            engine,
        },
    )
}

pub fn grant(t: Target, env: &str) -> Result<envs::NewEnvOutput> {
    envs::grant(t.state_dir, t.ks, env)
}

/// A rendered service-manager artifact plus the operator steps that apply it.
pub struct ServiceArtifact {
    pub artifact: String,
    pub steps: String,
}

/// Render the platform's service artifact. `fixed_user` selects the
/// named-system-user systemd unit (the wizard's model) over the `DynamicUser`
/// default; it has no effect on macOS/Windows, whose account models are fixed.
pub fn build_service_artifact(params: &InstallParams, fixed_user: bool) -> Result<ServiceArtifact> {
    let (artifact, steps) = if cfg!(target_os = "linux") {
        if fixed_user {
            (
                installer::systemd_unit_fixed_user(params),
                installer::linux_operator_steps_fixed_user(params),
            )
        } else {
            (
                installer::systemd_unit(params),
                installer::linux_operator_steps(params),
            )
        }
    } else if cfg!(target_os = "macos") {
        (
            installer::launchd_plist(params),
            installer::macos_account_steps(params),
        )
    } else if cfg!(windows) {
        (
            installer::windows_install_ps1(params),
            "# Windows — run the generated script elevated (Administrator).".to_string(),
        )
    } else {
        bail!("unsupported platform for install-service");
    };
    Ok(ServiceArtifact { artifact, steps })
}

pub fn write_service_artifact(path: &Path, artifact: &str, force: bool) -> Result<()> {
    if path.exists() && !force {
        bail!("{} exists; pass --force to overwrite", path.display());
    }
    std::fs::write(path, artifact).with_context(|| format!("write {}", path.display()))
}

/// The mwsqld binary that should run as the service: a sibling of the running
/// mwsqlctl executable. Absolute (via `current_exe`), so it survives `sudo`.
pub fn default_daemon_path() -> Result<PathBuf> {
    let me = std::env::current_exe().context("resolve current exe")?;
    let dir = me
        .parent()
        .ok_or_else(|| anyhow!("exe has no parent dir"))?;
    let name = if cfg!(windows) {
        "mwsqld.exe"
    } else {
        "mwsqld"
    };
    Ok(dir.join(name))
}

pub fn read_secret(prompt: &str, from_stdin: bool) -> Result<String> {
    if from_stdin {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        Ok(s.trim_end_matches(['\n', '\r']).to_string())
    } else if std::io::stdin().is_terminal() {
        Ok(rpassword::prompt_password(prompt)?)
    } else {
        bail!("stdin is not a terminal; pass --password-stdin");
    }
}

pub fn read_yes_no(prompt: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() {
        return Ok(false);
    }
    eprint!("{prompt}");
    use std::io::BufRead;
    let stdin = std::io::stdin();
    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// A host-key pin, as `mwsqld hostkey` prints it (`<algo>:<sha256_b64>`) or
/// as `ssh-keygen -l` does: `SHA256:<b64>`, or that whole line
/// (`256 SHA256:<b64> host (ED25519)`). The hash must be a SHA-256.
pub fn parse_fingerprint(s: &str) -> Result<HostKeyFingerprint> {
    use base64::Engine;
    const FORMAT: &str =
        "fingerprint must be <algo>:<sha256_b64>, or SHA256:<b64> as `ssh-keygen -l` prints it";
    // One key per pin: a pasted multi-line `ssh-keygen -lf` takes the first.
    let s = s.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let token = s
        .split_whitespace()
        .find(|t| t.contains(':'))
        .ok_or_else(|| anyhow!(FORMAT))?;
    let (algo, b64) = token.split_once(':').ok_or_else(|| anyhow!(FORMAT))?;
    let b64 = b64.trim_end_matches('=');
    let digest = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(b64)
        .map_err(|_| anyhow!(FORMAT))?;
    if digest.len() != 32 {
        bail!("{FORMAT} (this is not a SHA-256 hash)");
    }
    // `ssh-keygen -l` names the key type last, in parentheses. It's only a
    // label: the daemon matches on the hash.
    let algo = if algo.eq_ignore_ascii_case("sha256") {
        s.rsplit_once('(')
            .and_then(|(_, t)| t.trim().strip_suffix(')'))
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| "sha256".to_string())
    } else {
        algo.to_string()
    };
    Ok(HostKeyFingerprint {
        algo,
        sha256_b64: b64.to_string(),
    })
}

/// Check that a private key reads with this passphrase, through the daemon
/// binary's `check-key` (which links the SSH stack). The passphrase goes over
/// stdin, never argv. Without the daemon binary the check is skipped.
pub fn check_key(path: &Path, passphrase: Option<&SecretStr>) -> Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let daemon = default_daemon_path()?;
    if !daemon.exists() {
        eprintln!(
            "warning: {} not found; the key is not checked",
            daemon.display()
        );
        return Ok(());
    }
    let mut child = Command::new(&daemon)
        .args(["check-key", "--"])
        .arg(path)
        // Plain stderr: the version check below matches clap's wording.
        .env("NO_COLOR", "1")
        .env_remove("CLICOLOR_FORCE")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("run {} check-key", daemon.display()))?;
    // A daemon that exits early closes the pipe, so a write error is judged
    // only after it exits: its status and stderr say why.
    let written = child
        .stdin
        .take()
        .map(|mut stdin| writeln!(stdin, "{}", passphrase.map(SecretStr::expose).unwrap_or("")));
    let out = child.wait_with_output()?;
    let err = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() && err.contains("unrecognized subcommand 'check-key'") {
        bail!(
            "{} is older than this mwsqlctl and can't check keys; update it to the same version",
            daemon.display()
        );
    }
    if let Some(Err(e)) = written {
        if out.status.success() {
            // The daemon passed a key it may never have got the passphrase for.
            return Err(anyhow!(e).context("send the key passphrase to the check"));
        }
    }
    if !out.status.success() {
        bail!(
            "{}: {}",
            path.display(),
            err.trim().trim_start_matches("Error: ")
        );
    }
    Ok(())
}

/// Ask an SSH server for its host key without logging in (trust on first
/// use), through the daemon binary's `hostkey` subcommand.
pub fn fetch_host_key(host: &str, port: u16) -> Result<HostKeyFingerprint> {
    let daemon = default_daemon_path()?;
    let out = std::process::Command::new(&daemon)
        .args(["hostkey", "--port", &port.to_string(), "--", host])
        .output()
        .with_context(|| format!("run {} hostkey", daemon.display()))?;
    if !out.status.success() {
        bail!(
            "could not read the host key of {host}:{port}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    parse_fingerprint(String::from_utf8_lossy(&out.stdout).trim())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::secret::SecretStr;
    use mw_core::state::KeystoreChoice;
    use tempfile::TempDir;

    /// Real SHA-256 host-key hashes (github.com's ed25519 key, and another).
    const GH: &str = "+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU";
    const OTHER: &str = "nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8";

    fn target_dir() -> (TempDir, KeystoreChoice) {
        let tmp = TempDir::new().unwrap();
        let ks = KeystoreChoice::default_file(tmp.path());
        (tmp, ks)
    }

    #[test]
    fn parse_connection_url_splits_a_postgres_url() {
        let p = parse_connection_url("postgresql://appuser@db.internal:5432/app").unwrap();
        assert!(matches!(p.engine, EngineKind::Postgres));
        assert_eq!(p.host, "db.internal");
        assert_eq!(p.port, Some(5432));
        assert_eq!(p.database.as_deref(), Some("app"));
        assert_eq!(p.db_user, "appuser");
        assert!(p.password.is_none(), "no password means prompt for one");
    }

    /// The reason this uses a real url parser: a password with reserved
    /// characters must survive, or the daemon authenticates with the wrong one.
    #[test]
    fn parse_connection_url_decodes_percent_encoded_userinfo() {
        let p = parse_connection_url("mysql://a%40b:p%2Fw%40rd@h:3307/d").unwrap();
        assert!(matches!(p.engine, EngineKind::MySql));
        assert_eq!(p.db_user, "a@b");
        assert_eq!(p.password.unwrap().expose(), "p/w@rd");
        assert_eq!(p.port, Some(3307));
    }

    #[test]
    fn parse_connection_url_defaults_and_rejections() {
        // No port and no database: both optional, filled in downstream.
        let p = parse_connection_url("mysql://u@h").unwrap();
        assert_eq!(p.port, None);
        assert_eq!(p.database, None);
        for ok in [
            "postgres://u@h/d?sslmode=disable",
            "postgres://u@h/d?sslmode=prefer",
            "mysql://u@h/d?ssl-mode=PREFERRED",
            "mysql://u@h/d?tls=false",
            "postgres://u@h/d?sslmode=disable&sslcompression=0",
            "postgres://u@h/d?sslnegotiation=postgres&sslsni=0",
            "postgres://u@h/d?tls=false",
            "postgres://u@h/d?sslmode=prefer&sslcertmode=disable",
        ] {
            assert!(parse_connection_url(ok).is_ok(), "{ok}");
        }

        for (raw, want) in [
            ("mssql://u@h/d", "unsupported url scheme"),
            ("postgres://h/d", "no username"),
            ("not a url", "parse connection url"),
            ("postgres://u@h/d?sslmode=require", "does not support TLS"),
            (
                "postgres://u@h/d?sslmode=verify-full",
                "does not support TLS",
            ),
            ("mysql://u@h/d?ssl-mode=REQUIRED", "does not support TLS"),
            ("mysql://u@h/d?useSSL=true", "does not support TLS"),
            ("mysql://u@h/d?tls=true", "does not support TLS"),
            ("postgres://u@h/d?ssl=require", "does not support TLS"),
            ("postgres://u@h/d?ssl=on", "does not support TLS"),
            ("postgres://u@h/d?sslaccept=strict", "does not support TLS"),
            ("mysql://u@h/d?ssl-ca=/etc/ca.pem", "does not support TLS"),
            ("postgres://u@h/d?sslcert=/c.pem", "does not support TLS"),
            (
                "postgres://u@h/d?sslmode=prefer&sslrootcert=/ca.pem",
                "does not support TLS",
            ),
            (
                "postgres://u@h/d?useSSL=false&sslrootcert=/ca.pem",
                "does not support TLS",
            ),
            (
                "postgres://u@h/d?requiressl=0&sslrootcert=/ca.pem",
                "does not support TLS",
            ),
            (
                "mysql://u@h/d?ssl-mode=PREFERRED&ssl-ca=/ca.pem&useSSL=false",
                "does not support TLS",
            ),
        ] {
            let err = parse_connection_url(raw).unwrap_err().to_string();
            assert!(err.contains(want), "{raw}: got {err}");
        }
        for raw in [
            "postgres://u:S3cret@h:99999/d",
            "postgres://u@h/d?sslpassword=S3cret",
        ] {
            let err = format!("{:#}", parse_connection_url(raw).unwrap_err());
            assert!(!err.contains("S3cret"), "secret leaked: {err}");
        }
    }

    /// Silently keeping only the first pin is the dangerous outcome: the drop
    /// surfaces later as an unexplained connection refusal.
    #[test]
    fn single_fingerprint_rejects_a_second_pin() {
        assert!(single_fingerprint(&[]).unwrap().is_none());

        let one = [format!("ssh-ed25519:{GH}")];
        assert_eq!(single_fingerprint(&one).unwrap().unwrap().sha256_b64, GH);

        let two = [format!("ssh-ed25519:{GH}"), format!("ssh-ed25519:{OTHER}")];
        let err = single_fingerprint(&two).unwrap_err().to_string();
        assert!(err.contains("only one --fingerprint"), "{err}");
    }

    #[test]
    fn is_initialized_tracks_init() {
        let (tmp, ks) = target_dir();
        let t = Target::new(tmp.path(), &ks);
        assert!(!is_initialized(tmp.path()));
        init(t).unwrap();
        assert!(is_initialized(tmp.path()));
    }

    #[test]
    fn add_round_trip_via_ops() {
        let (tmp, ks) = target_dir();
        let t = Target::new(tmp.path(), &ks);
        init(t).unwrap();

        // Drive ops::add_bastion via a key file: no stdin read, and a
        // non-terminal stdin makes the passphrase prompt return false.
        let key = tmp.path().join("id_ed25519");
        // A real (test-only) key: adding a bastion now checks that it reads.
        std::fs::write(
            &key,
            "-----BEGIN OPENSSH PRIVATE KEY-----\n\
             b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n\
             QyNTUxOQAAACBjYB3+5hdIxwZUQWix9vH/LSQ2C+nvZaftFvADx4FEMgAAAJDWMN3Q1jDd\n\
             0AAAAAtzc2gtZWQyNTUxOQAAACBjYB3+5hdIxwZUQWix9vH/LSQ2C+nvZaftFvADx4FEMg\n\
             AAAEBc1+jlhd4Rab8V08LKYQ66QNsuuZIn9lArqKEKd08EUGNgHf7mF0jHBlRBaLH28f8t\n\
             JDYL6e9lp+0W8APHgUQyAAAACXRlc3Qtb25seQECAwQ=\n\
             -----END OPENSSH PRIVATE KEY-----\n",
        )
        .unwrap();
        add_bastion(
            t,
            BastionInput {
                name: "jump".into(),
                host: "h".into(),
                port: 22,
                ssh_user: "u".into(),
                key_file: Some(key),
                password_stdin: false,
                fingerprints: vec![],
            },
        )
        .unwrap();

        // The credential carries a secret, so seed it directly rather than
        // through the prompting wrapper.
        cred::add(tmp.path(), &ks, "ro", "dbuser", SecretStr::new("pw")).unwrap();

        let out = add_env(
            t,
            EnvInput {
                name: "stage".into(),
                backend_host: "db".into(),
                backend_port: None,
                engine: EngineKind::MySql,
                database: None,
                bastion: Some("jump".into()),
                credential: "ro".into(),
                policy: Policy::ReadOnly,
                listen_port: None,
                max_pool: None,
            },
        )
        .unwrap();

        assert!(!out.token.expose().is_empty());
        // NewEnvOutput carries engine + database so callers can render an
        // engine-correct connection URI without re-reading the config.
        assert_eq!(out.engine, EngineKind::MySql);
        assert_eq!(out.database, None);
        let envs = envs::list(tmp.path(), &ks).unwrap();
        assert_eq!(envs.len(), 1);
        assert_eq!(envs[0].name, "stage");
        assert_eq!(envs[0].bastion.as_deref(), Some("jump"));
        // default backend port followed the engine.
        assert_eq!(envs[0].backend, "db:3306");

        // Single-unseal path (what the wizard's "show current" uses): all three
        // lists built from one loaded config match the per-list unseals.
        let cfg = mw_core::state::load_config(tmp.path(), &ks).unwrap();
        let (br, cr, er) = (bastion::rows(&cfg), cred::rows(&cfg), envs::rows(&cfg));
        assert_eq!(br.len(), 1);
        assert_eq!(br[0].name, "jump");
        assert_eq!(cr.len(), 1);
        assert_eq!(cr[0].name, "ro");
        assert_eq!(er.len(), 1);
        assert_eq!(er[0].name, "stage");
    }

    #[test]
    fn default_daemon_path_is_absolute() {
        // Sibling of the test binary — always an absolute path.
        assert!(default_daemon_path().unwrap().is_absolute());
    }

    #[test]
    fn parse_fingerprint_accepts_our_and_ssh_keygen_forms() {
        let fp = parse_fingerprint(&format!("ssh-ed25519:{GH}")).unwrap();
        assert_eq!(
            (fp.algo.as_str(), fp.sha256_b64.as_str()),
            ("ssh-ed25519", GH)
        );
        // ssh-keygen -l output, padded or not, bare or the whole line.
        let fp = parse_fingerprint(&format!("SHA256:{GH}=")).unwrap();
        assert_eq!(fp.sha256_b64, GH);
        let fp = parse_fingerprint(&format!("256 SHA256:{GH} github.com (ED25519)")).unwrap();
        assert_eq!((fp.algo.as_str(), fp.sha256_b64.as_str()), ("ed25519", GH));
        for bad in [
            "nocolon",
            "ssh-ed25519:AAAA",
            "MD5:16:27:ac:a5",
            "SHA256:not base64!",
        ] {
            assert!(parse_fingerprint(bad).is_err(), "{bad}");
        }
    }
}
