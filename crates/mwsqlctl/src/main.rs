use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};

use mw_core::config::{EngineKind, HostKeyFingerprint, Policy};
use mw_core::control::{CredInputDto, NewEnvOutputDto, Request, Response};
use mw_core::secret::SecretStr;
use mw_core::state::{default_state_dir, env_flag, resolve_cli_target};

use mwsqlctl::backend::Backend;
use mwsqlctl::ops::{self, Target};
use mwsqlctl::TokenSink;
use mwsqlctl::{audit_tail, bastion, control_client, cred, doctor, envs, init, uninstall, wizard};

#[derive(Parser)]
#[command(name = "mwsqlctl", version, about = "middleWHERE admin CLI")]
struct Cli {
    /// State directory (config.sealed + audit/). Defaults to the system
    /// service dir; `--user` switches to the per-user dir.
    #[arg(long, global = true, env = "MW_STATE_DIR")]
    state_dir: Option<PathBuf>,

    /// Per-user deployment: store under the home dir and use the OS keychain.
    /// Without it, the default targets the system service dir + file keystore.
    /// Also set by MW_USER=1.
    #[arg(long, global = true)]
    user: bool,

    /// Use a file-backed master key instead of the OS keystore. Also set by
    /// MW_FILE_KEYSTORE=1.
    #[arg(long, global = true)]
    file_keystore: bool,

    /// Internal: set on the Windows UAC-relaunched child so it does not
    /// re-elevate and pauses before its console closes.
    #[arg(long, global = true, hide = true)]
    uac: bool,

    /// Edit the sealed config file directly instead of asking the running
    /// service. Against the system deployment this needs an already-elevated
    /// process (root / Administrator); the default talks to the service and
    /// needs no elevation. `--user` deployments are always direct.
    #[arg(long, global = true)]
    offline: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Install middleWHERE as a managed service: self-elevates, creates the
    /// system account, seeds the sealed config, writes the hardened unit, and
    /// starts it, then offers to configure connections. Pass `--user` to seed a
    /// per-user config instead (no service, no elevation).
    Init(InitArgs),
    /// Remove a deployment (the inverse of `init`): self-elevates, stops and
    /// deletes the service, and wipes the sealed config, master key, and audit
    /// log. Destructive and irreversible — confirms first unless `--yes`. Pass
    /// `--user` to remove the per-user deployment (no service, no elevation).
    Uninstall(UninstallArgs),
    /// Manage bastions.
    #[command(subcommand)]
    Bastion(BastionCmd),
    /// Manage credentials.
    #[command(subcommand)]
    Cred(CredCmd),
    /// Manage envs (the client-facing listeners).
    #[command(subcommand)]
    Env(EnvCmd),
    /// Change an env's policy.
    Policy(PolicyArgs),
    /// Print the last N audit events.
    AuditTail(AuditTailArgs),
    /// Generate the OS service-manager artifact (systemd / launchd /
    /// Windows) plus the privileged operator steps. Never escalates or
    /// creates accounts itself.
    InstallService(InstallServiceArgs),
    /// Mint a token and print everything a client identity needs to run
    /// `mwsql login`. With --to, for that client only; without, the env's
    /// unnamed token is rotated.
    Grant(GrantArgs),
    /// Remove one client's token (from `grant --to`) and end its sessions.
    Revoke(RevokeArgs),
    /// Import an existing `.env` + `secrets/` deployment into the sealed config.
    Import(ImportArgs),
    /// Look for ways around middleWHERE. Run it as the account the AI agent
    /// uses. Changes nothing. Exit code: 0 nothing unsafe found, 1 unsafe, 2
    /// something could not be checked.
    Doctor(DoctorArgs),
    /// Show what the running mwsqld is serving: each env's listener, backend
    /// connections, bastion state, and last backend error.
    Status,
    /// Write the config as a TOML file with no secret in it: each password or
    /// key names a variable to set before `apply`. Tokens are never included.
    Export(ExportArgs),
    /// Make the config match a file from `export`: add what is missing and
    /// change what differs. Never removes anything. Reads each new secret from
    /// the variable or file the file names.
    Apply(ApplyArgs),
    /// Configure connections (bastions, credentials, envs) on an
    /// already-installed deployment. Run `init` first. Service mode talks to the
    /// running service over its control channel (no elevation, changes applied
    /// live); `--user` configures the per-user deployment directly.
    #[command(alias = "setup")]
    Wizard(WizardArgs),
}

#[derive(Args)]
struct InitArgs {
    /// Service name for the generated systemd unit + system account.
    #[arg(long, default_value = "mwsqld")]
    service_name: String,
    /// Path to the mwsqld binary baked into the unit. Defaults to a `mwsqld`
    /// sibling of this executable. Refused if anyone but root can replace it.
    #[arg(long)]
    exec_path: Option<PathBuf>,
    /// Let this account administer middleWHERE without sudo. It can then turn
    /// read-only off and redirect the logins: never the one an AI agent runs as.
    #[arg(long, value_name = "USER")]
    admin: Option<String>,
}

#[derive(Args)]
struct DoctorArgs {
    /// The service to check.
    #[arg(long, default_value = "mwsqld")]
    service_name: String,
}

#[derive(Args)]
struct WizardArgs {
    /// Service to restart after applying config (service mode).
    #[arg(long, default_value = "mwsqld")]
    service_name: String,
}

#[derive(Args)]
struct UninstallArgs {
    /// Service name to stop and remove (service mode).
    #[arg(long, default_value = "mwsqld")]
    service_name: String,
    /// Skip the "are you sure?" prompt. Required for non-interactive runs.
    #[arg(long, short = 'y')]
    yes: bool,
    /// Also delete the append-only audit log. Off by default: uninstall
    /// preserves `<state_dir>/audit` for compliance / forensics.
    #[arg(long)]
    purge_audit: bool,
}

#[derive(Args)]
struct ImportArgs {
    /// Path to a directory containing `.env` and `secrets/`.
    #[arg(long)]
    from_dir: PathBuf,
    /// First client port; imported envs take consecutive ports from here.
    #[arg(long, default_value_t = mwsqlctl::import_poc::DEFAULT_PORT_BASE)]
    port_base: u16,
    /// Per-statement timeout for the imported envs, in seconds (0 = none).
    #[arg(long, default_value_t = mwsqlctl::import_poc::DEFAULT_QUERY_TIMEOUT_SECS)]
    query_timeout_secs: u32,
}

#[derive(Args)]
struct GrantArgs {
    env: String,
    /// The client this token is for (a-z, 0-9, '_', '-'; up to 32). It gets
    /// its own token, named in the audit log, which `revoke` removes; other
    /// clients' tokens keep working. Granting a client again replaces its
    /// token: new logins need the new one, open sessions continue.
    #[arg(long)]
    to: Option<String>,
    #[command(flatten)]
    token: TokenArgs,
    /// Print only the token (to stdout, or the --token-file): no banner.
    #[arg(long, short = 'q')]
    quiet: bool,
    /// Don't ask before the current token stops working.
    #[arg(long, short = 'y')]
    yes: bool,
}

#[derive(Args)]
struct RevokeArgs {
    env: String,
    /// The client, as given to `grant --to`.
    client: String,
    /// Don't ask first.
    #[arg(long, short = 'y')]
    yes: bool,
}

#[derive(Args)]
struct TokenArgs {
    /// Write the new token to this file (owner-only on unix) instead of stdout,
    /// and keep it out of the banner. For CI, where stdout is the job log.
    #[arg(long)]
    token_file: Option<PathBuf>,
}

impl TokenArgs {
    /// Opened before the token is minted, so a bad path costs nothing.
    fn sink(&self) -> Result<TokenSink> {
        match &self.token_file {
            Some(p) => mwsqlctl::open_token_file(p),
            None => Ok(TokenSink::Stdout),
        }
    }
}

#[derive(Args)]
struct ExportArgs {
    /// Write to this file instead of stdout.
    #[arg(long, short = 'o')]
    output: Option<PathBuf>,
}

#[derive(Args)]
struct ApplyArgs {
    /// The file to apply, as `export` writes it.
    #[arg(long, short = 'f')]
    file: PathBuf,
    /// Show the changes and stop. Reads no secret.
    #[arg(long)]
    dry_run: bool,
    /// Allow a policy that lets clients write.
    #[arg(long, alias = "i-know-what-im-doing")]
    yolo: bool,
    /// Allow replacing a bastion's pinned host keys.
    #[arg(long)]
    replace_host_keys: bool,
}

#[derive(Args)]
struct InstallServiceArgs {
    /// Service name.
    #[arg(long, default_value = "mwsqld")]
    service_name: String,
    /// Path to the mwsqld binary baked into the unit. Defaults to a
    /// `mwsqld` sibling of this executable. Refused if anyone but root can
    /// replace it.
    #[arg(long)]
    exec_path: Option<PathBuf>,
    /// Write the artifact here instead of printing it. Caller must already
    /// be elevated; this does no escalation.
    #[arg(long)]
    write: Option<PathBuf>,
    /// Overwrite an existing file when used with --write.
    #[arg(long)]
    force: bool,
}

#[derive(Subcommand)]
enum BastionCmd {
    Add(BastionAddArgs),
    /// Pin a bastion's host key: one you give, or fetched from the server.
    Pin {
        name: String,
        /// `<algo>:<sha256_b64>`, or `SHA256:<b64>` as `ssh-keygen -l` prints it.
        /// Repeat for each key the bastion presents (one per algorithm).
        #[arg(long = "fingerprint", required_unless_present = "trust_host_key")]
        fingerprints: Vec<String>,
        /// Fetch the server's current host key and pin it (trust on first use).
        /// Check the printed fingerprint against the server's own.
        #[arg(long, conflicts_with = "fingerprints")]
        trust_host_key: bool,
        /// Replace a key that is already pinned. A changed host key means the
        /// server was rebuilt, or someone is intercepting the connection:
        /// confirm the new fingerprint with the server's owner first.
        #[arg(long)]
        replace: bool,
    },
    /// Change a bastion's address, SSH user or pinned host keys. Its envs
    /// reconnect.
    Set {
        name: String,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        ssh_user: Option<String>,
        /// Pin these host keys instead, as with `bastion pin`. Give them with a
        /// new --host when the bastion moves, so it is dialed with its new keys.
        #[arg(long = "fingerprint")]
        fingerprints: Vec<String>,
        /// Replace keys that are already pinned (see `bastion pin --replace`).
        #[arg(long, requires = "fingerprints")]
        replace: bool,
    },
    /// Replace a bastion's password, or switch it to a key with --key-file.
    Rotate {
        name: String,
        /// Read the password (or, with --key-file, the key's passphrase) from
        /// stdin, one line. Otherwise prompt interactively.
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
    Rm {
        name: String,
    },
    List,
}

#[derive(Args)]
struct BastionAddArgs {
    name: String,
    #[arg(long)]
    host: String,
    #[arg(long, default_value_t = 22)]
    port: u16,
    #[arg(long)]
    ssh_user: String,
    /// Read the password (or, with --key-file, the key's passphrase) from
    /// stdin, one line. Otherwise prompt interactively.
    #[arg(long)]
    password_stdin: bool,
    /// Authenticate with this private key (OpenSSH or PEM) instead of a
    /// password.
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// Pinned host-key fingerprint: `<algo>:<sha256_b64>`, or `SHA256:<b64>` as
    /// `ssh-keygen -l` prints it. Repeat for each key the bastion presents
    /// (one per host-key algorithm).
    #[arg(long = "fingerprint")]
    fingerprints: Vec<String>,
    /// Fetch the server's current host key and pin it (trust on first use).
    /// Check the printed fingerprint against the server's own.
    #[arg(long, conflicts_with = "fingerprints")]
    trust_host_key: bool,
}

#[derive(Subcommand)]
enum CredCmd {
    Add {
        name: String,
        /// Backend database username this credential logs in as. Named
        /// `--db-user` (not `--user`) to avoid the global `--user` deployment
        /// flag.
        #[arg(long = "db-user")]
        db_user: String,
        #[arg(long)]
        password_stdin: bool,
    },
    Rotate {
        name: String,
        #[arg(long)]
        password_stdin: bool,
    },
    /// Change the backend user a credential logs in as. Its envs reconnect.
    Set {
        name: String,
        #[arg(long = "db-user")]
        db_user: String,
    },
    Rm {
        name: String,
    },
    List,
}

#[derive(Subcommand)]
enum EnvCmd {
    Add(EnvAddArgs),
    Rm {
        name: String,
        /// Don't ask before the env's clients lose access.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Change an env's settings, keeping its token. Only the flags given
    /// change. A new --listen-port ends the env's open client sessions.
    Set(EnvSetArgs),
    RotateToken {
        name: String,
        #[command(flatten)]
        token: TokenArgs,
        /// Don't ask before the current token stops working.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    List,
    /// Probe an env's live connectivity (bastion + backend connect/auth) and
    /// report. Validates an existing env after the fact; `env add` already
    /// validates on creation.
    Test {
        /// Probe this env. Omit with --all to probe every env.
        name: Option<String>,
        /// Probe every configured env.
        #[arg(long)]
        all: bool,
    },
}

#[derive(Args)]
struct EnvSetArgs {
    name: String,
    #[arg(long)]
    listen_port: Option<u16>,
    #[arg(long)]
    max_pool: Option<u32>,
    /// Close a client session idle this long (0 = never).
    #[arg(long)]
    idle_timeout_secs: Option<u32>,
    /// Cancel a statement still running after this long (0 = never). Each
    /// MySQL cancel briefly uses one more backend login.
    #[arg(long)]
    query_timeout_secs: Option<u32>,
    /// MySQL: reset every session's connection before the next session, as
    /// before 0.6.2 (`--reset-on-release` or `=on`/`=off`). Off (the default),
    /// a session that only read or picked a database hands it back unreset; see
    /// README.
    #[arg(long, value_name = "on|off", num_args = 0..=1, require_equals = true,
          default_missing_value = "on", value_parser = clap::builder::BoolishValueParser::new())]
    reset_on_release: Option<bool>,
    #[arg(long)]
    database: Option<String>,
    /// Drop the default database: the client picks one.
    #[arg(long, conflicts_with = "database")]
    no_database: bool,
    #[arg(long)]
    backend_host: Option<String>,
    #[arg(long)]
    backend_port: Option<u16>,
    #[arg(long)]
    credential: Option<String>,
    #[arg(long)]
    bastion: Option<String>,
    /// Connect directly, without a bastion.
    #[arg(long, conflicts_with = "bastion")]
    no_bastion: bool,
}

#[derive(Args)]
struct EnvAddArgs {
    name: String,
    /// Whole connection in one flag: `postgres://user@host:5432/db` (or
    /// `mysql://…`). Fills in engine, host, port, database, and the backend
    /// login, creating a credential named after this env. Leave the password
    /// out and it is prompted; putting it in the URL exposes it to your shell
    /// history. Use --credential instead to reuse a login you already added.
    #[arg(long, conflicts_with_all = ["backend_host", "credential", "engine", "database"])]
    url: Option<String>,
    #[arg(long, required_unless_present = "url")]
    backend_host: Option<String>,
    /// Backend port. Defaults to the engine's conventional port
    /// (mysql 3306, postgres 5432, mssql 1433).
    #[arg(long)]
    backend_port: Option<u16>,
    #[arg(long, value_enum)]
    engine: Option<EngineKindArg>,
    #[arg(long)]
    database: Option<String>,
    #[arg(long)]
    bastion: Option<String>,
    #[arg(long, required_unless_present = "url")]
    credential: Option<String>,
    /// With --url: read the backend password from stdin instead of prompting,
    /// so an unattended run can supply it without putting it in the URL.
    #[arg(long, requires = "url")]
    password_stdin: bool,
    #[arg(long, value_enum, default_value_t = PolicyKindArg::ReadOnly)]
    policy: PolicyKindArg,
    #[arg(long)]
    listen_port: Option<u16>,
    #[arg(long)]
    max_pool: Option<u32>,
    /// MySQL: reset every session's connection, not only one that may have
    /// left state behind. See `env set --reset-on-release`.
    #[arg(long)]
    reset_on_release: bool,
    /// Skip the post-add connectivity probe. By default `env add` validates the
    /// new connection and exits non-zero if it can't reach the backend.
    #[arg(long)]
    no_validate: bool,
    #[command(flatten)]
    token: TokenArgs,
}

#[derive(Copy, Clone, ValueEnum)]
enum EngineKindArg {
    Mysql,
    Postgres,
    Mssql,
}

impl From<EngineKindArg> for EngineKind {
    fn from(e: EngineKindArg) -> Self {
        match e {
            EngineKindArg::Mysql => EngineKind::MySql,
            EngineKindArg::Postgres => EngineKind::Postgres,
            EngineKindArg::Mssql => EngineKind::MsSql,
        }
    }
}

#[derive(Copy, Clone, ValueEnum)]
enum PolicyKindArg {
    ReadOnly,
    ReadWrite,
}

impl From<PolicyKindArg> for Policy {
    fn from(p: PolicyKindArg) -> Self {
        match p {
            PolicyKindArg::ReadOnly => Policy::ReadOnly,
            PolicyKindArg::ReadWrite => Policy::ReadWrite,
        }
    }
}

#[derive(Args)]
struct PolicyArgs {
    env: String,
    #[arg(long, group = "target")]
    read_only: bool,
    #[arg(long, group = "target")]
    read_write: bool,
    /// Allow only these statement classes, comma-separated from dml, ddl and
    /// admin (`none` allows reads only).
    #[arg(long, group = "target", value_name = "LIST")]
    custom: Option<String>,
    /// Allow a policy that lets clients write.
    #[arg(long, alias = "i-know-what-im-doing")]
    yolo: bool,
}

#[derive(Args)]
struct AuditTailArgs {
    #[arg(short = 'n', long, default_value_t = 20)]
    n: usize,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();

    // The bool flags also honor MW_USER / MW_FILE_KEYSTORE (truthy), which a
    // clap bool + env can't express ("1" wouldn't parse as a bool).
    let user = cli.user || env_flag("MW_USER");
    let file_keystore = cli.file_keystore || env_flag("MW_FILE_KEYSTORE");

    // init and the wizard own their own mode/elevation resolution from the raw
    // flags, so dispatch them before resolving a single Target.
    if let Cmd::Wizard(w) = &cli.cmd {
        return wizard::run(wizard::WizardOpts {
            state_dir: cli.state_dir.clone(),
            user,
            file_keystore,
            service_name: w.service_name.clone(),
        });
    }
    if let Cmd::Init(a) = &cli.cmd {
        return init::run(init::InitOpts {
            state_dir: cli.state_dir.clone(),
            user,
            file_keystore,
            service_name: a.service_name.clone(),
            exec_path: a.exec_path.clone(),
            admin: a.admin.clone(),
            uac: cli.uac,
        });
    }
    if let Cmd::Uninstall(a) = &cli.cmd {
        return uninstall::run(uninstall::UninstallOpts {
            state_dir: cli.state_dir.clone(),
            user,
            file_keystore,
            service_name: a.service_name.clone(),
            yes: a.yes,
            purge_audit: a.purge_audit,
            uac: cli.uac,
        });
    }
    if let Cmd::Doctor(a) = &cli.cmd {
        let dir = cli.state_dir.clone().unwrap_or_else(default_state_dir);
        std::process::exit(doctor::run(&a.service_name, &dir));
    }
    // install-service only renders an artifact from its args (it never reads the
    // sealed config), so it's dispatched directly, no mode/privilege gate.
    if let Cmd::InstallService(a) = &cli.cmd {
        return run_install_service(a, cli.state_dir.clone());
    }

    // Every remaining command reads/writes the sealed config. In service mode we
    // ask the running daemon over the control channel (no elevation); `--user`
    // and `--offline` edit the config file in-process. `--offline` against the
    // root/service-owned system dir needs an already-privileged process — the CLI
    // no longer auto-elevates for config.
    let (state_dir, ks) = resolve_cli_target(cli.state_dir.clone(), user, file_keystore);
    let target_needs_root = state_dir == default_state_dir();
    if !control_client::offline_privilege_ok(
        cli.offline,
        target_needs_root,
        mwsqlctl::is_privileged(),
    ) {
        if cfg!(windows) {
            bail!(
                "--offline edits the root/service-owned sealed config directly, which \
                 needs Administrator. Re-run `mwsqlctl --offline …` from an elevated \
                 terminal, or drop --offline to use the running service."
            );
        }
        bail!(
            "--offline edits the root/service-owned sealed config directly, which needs \
             root. Re-run under `sudo mwsqlctl --offline …`, or drop --offline to use \
             the running service."
        );
    }
    // Only a flagless command targeting the system service dir talks to the
    // running daemon over the control channel. An explicit `--state-dir`, a
    // legacy per-user resolution, `--user`, or `--offline` edit a config file
    // directly — the channel always mutates the daemon's own loaded config, so
    // routing an explicit `--state-dir` there would silently hit the wrong one.
    let use_channel =
        control_client::decide_mode(user, cli.offline, cli.state_dir.as_deref(), &state_dir)
            == control_client::Mode::Channel;

    // Guard the Direct write path against a running daemon. A non-`--user` Direct
    // config MUTATION (`--offline`, or an explicit `--state-dir` routed to Direct)
    // edits the sealed config file the service owns: the daemon keeps serving the
    // old config (no live apply) and, with no cross-process lock, a concurrent
    // channel write can be lost. Refuse when the service is reachable; reads and
    // `--user` (the per-user dir the daemon never owns) stay allowed. Only probe
    // when it could matter, so reads never pay for a connect.
    if !use_channel {
        let is_mutation = cmd_is_mutation(&cli.cmd);
        let reachable = is_mutation && !user && control_client::is_reachable(&state_dir);
        if !control_client::direct_mutation_ok(user, is_mutation, reachable) {
            bail!(
                "the middleWHERE service is running and owns its config; drop \
                 --state-dir/--offline to configure it over the service, or stop \
                 the service first to edit a config file directly."
            );
        }
    }
    // A direct command against a dir with no config yet: say what to do, not
    // the raw "file not found" from reading it. (`import` creates one;
    // `audit-tail` reads only the audit log, which outlives an uninstall.)
    if !use_channel
        && !matches!(cli.cmd, Cmd::Import(_) | Cmd::AuditTail(_))
        && !ops::is_initialized(&state_dir)
    {
        let mut flags = String::new();
        if user {
            flags.push_str(" --user");
        }
        if let Some(dir) = &cli.state_dir {
            flags.push_str(&format!(" --state-dir \"{}\"", dir.display()));
        }
        if cli.file_keystore {
            flags.push_str(" --file-keystore");
        }
        bail!(
            "no middleWHERE config in {} yet. Run `mwsqlctl{flags} init` first.",
            state_dir.display()
        );
    }
    let t = Target::new(&state_dir, &ks);
    let backend = if use_channel {
        Backend::Channel(&state_dir)
    } else {
        Backend::Direct(t)
    };
    // A daemon reads its config once at start, so a direct edit is invisible
    // to one already running.
    let mut restart_hint = !use_channel && cmd_is_mutation(&cli.cmd);

    match cli.cmd {
        Cmd::Wizard(_)
        | Cmd::Init(_)
        | Cmd::Uninstall(_)
        | Cmd::InstallService(_)
        | Cmd::Doctor(_) => {
            unreachable!("handled above")
        }
        Cmd::Bastion(BastionCmd::Add(mut a)) => {
            let name = a.name.clone();
            if a.trust_host_key {
                let fp = trusted_host_key(&a.host, a.port)?;
                a.fingerprints = vec![format!("{}:{}", fp.algo, fp.sha256_b64)];
            }
            let input = ops::BastionInput {
                name: a.name,
                host: a.host,
                port: a.port,
                ssh_user: a.ssh_user,
                key_file: a.key_file,
                password_stdin: a.password_stdin,
                fingerprints: a.fingerprints,
            };
            if use_channel {
                // Resolve the secret locally, then send only the sealed DTO.
                let auth = ops::resolve_bastion_auth(&input)?;
                let dto = control_client::bastion_dto(&input, auth)?;
                expect_ok(&state_dir, Request::AddBastion(dto))?;
            } else {
                ops::add_bastion(t, input)?;
            }
            eprintln!("bastion {name:?} added");
        }
        Cmd::Bastion(BastionCmd::Pin {
            name,
            fingerprints,
            trust_host_key,
            replace,
        }) => {
            let info = bastion_info(&backend, &name)?;
            let fps = if trust_host_key {
                vec![trusted_host_key(&info.host, info.port)?]
            } else {
                ops::parse_fingerprints(&fingerprints)?
            };
            check_replace(&name, &info, &fps, replace, "pin")?;
            backend.set_fingerprints(&name, fps)?;
            eprintln!("bastion {name:?} host key pinned");
        }
        Cmd::Bastion(BastionCmd::Set {
            name,
            host,
            port,
            ssh_user,
            fingerprints,
            replace,
        }) => {
            let fingerprints = if fingerprints.is_empty() {
                None
            } else {
                let fps = ops::parse_fingerprints(&fingerprints)?;
                check_replace(&name, &bastion_info(&backend, &name)?, &fps, replace, "set")?;
                Some(fps)
            };
            let patch = mw_core::mutate::BastionPatch {
                host,
                port,
                ssh_user,
                fingerprints,
            };
            backend.set_bastion(&name, patch)?;
            eprintln!("bastion {name:?} updated");
        }
        Cmd::Bastion(BastionCmd::Rotate {
            name,
            password_stdin,
            key_file,
        }) => {
            let input = ops::BastionInput {
                name: name.clone(),
                host: String::new(),
                port: 0,
                ssh_user: String::new(),
                key_file,
                password_stdin,
                fingerprints: Vec::new(),
            };
            backend.rotate_bastion(&name, ops::resolve_bastion_auth(&input)?)?;
            eprintln!("bastion {name:?} secret replaced");
        }
        Cmd::Bastion(BastionCmd::Rm { name }) => {
            if use_channel {
                expect_ok(&state_dir, Request::RmBastion { name: name.clone() })?;
            } else {
                bastion::rm(&state_dir, &ks, &name)?;
            }
            eprintln!("bastion {:?} removed", name);
        }
        Cmd::Bastion(BastionCmd::List) => print_rows(&backend, 0)?,
        Cmd::Cred(CredCmd::Add {
            name,
            db_user,
            password_stdin,
        }) => {
            if use_channel {
                let pw = ops::read_secret("backend password: ", password_stdin)?;
                expect_ok(
                    &state_dir,
                    Request::AddCred(CredInputDto {
                        name: name.clone(),
                        backend_user: db_user,
                        password: SecretStr::new(pw),
                    }),
                )?;
            } else {
                ops::add_credential(t, &name, &db_user, password_stdin)?;
            }
            eprintln!("credential {name:?} added");
        }
        Cmd::Cred(CredCmd::Rotate {
            name,
            password_stdin,
        }) => {
            if use_channel {
                let pw = ops::read_secret("new backend password: ", password_stdin)?;
                expect_ok(
                    &state_dir,
                    Request::RotateCred {
                        name: name.clone(),
                        password: SecretStr::new(pw),
                    },
                )?;
            } else {
                ops::rotate_credential(t, &name, password_stdin)?;
            }
            eprintln!("credential {name:?} rotated");
        }
        Cmd::Cred(CredCmd::Set { name, db_user }) => {
            backend.set_cred_user(&name, &db_user)?;
            eprintln!("credential {name:?} now logs in as {db_user:?}");
        }
        Cmd::Cred(CredCmd::Rm { name }) => {
            if use_channel {
                expect_ok(&state_dir, Request::RmCred { name: name.clone() })?;
            } else {
                cred::rm(&state_dir, &ks, &name)?;
            }
            eprintln!("credential {:?} removed", name);
        }
        Cmd::Cred(CredCmd::List) => print_rows(&backend, 1)?,
        Cmd::Env(EnvCmd::Add(a)) => {
            let name = a.name.clone();
            let no_validate = a.no_validate;
            let sink = a.token.sink()?;
            // `--url` carries the login too, so it creates the credential first
            // and the env then names it. Without it the caller supplied the
            // pieces (and an existing --credential) the long way.
            let (backend_host, backend_port, engine, database, credential) = match &a.url {
                Some(raw) => {
                    // Before the credential named after it is created.
                    mw_core::mutate::check_name("env", &name)?;
                    let p = ops::parse_connection_url(raw)?;
                    let cred_name = name.clone();
                    add_credential_for_url(
                        use_channel,
                        &state_dir,
                        t,
                        &cred_name,
                        &p,
                        a.password_stdin,
                    )?;
                    eprintln!("credential {cred_name:?} added from url");
                    (
                        p.host,
                        a.backend_port.or(p.port),
                        p.engine,
                        a.database.clone().or(p.database),
                        cred_name,
                    )
                }
                None => (
                    a.backend_host
                        .clone()
                        .expect("clap requires it without --url"),
                    a.backend_port,
                    a.engine.unwrap_or(EngineKindArg::Mysql).into(),
                    a.database.clone(),
                    a.credential
                        .clone()
                        .expect("clap requires it without --url"),
                ),
            };
            let input = ops::EnvInput {
                name: a.name,
                backend_host,
                backend_port,
                engine,
                database,
                bastion: a.bastion,
                credential,
                policy: a.policy.into(),
                listen_port: a.listen_port,
                max_pool: a.max_pool,
                reset_on_release: a.reset_on_release,
            };
            let added: anyhow::Result<NewEnvOutputDto> = if use_channel {
                let dto = control_client::env_dto(&input);
                expect_token(&state_dir, Request::AddEnv(dto))
            } else {
                ops::add_env(t, input).map(Into::into)
            };
            let out = match added {
                Ok(out) => out,
                Err(e) => {
                    // All or nothing: don't leave the login made for this env.
                    if a.url.is_some() {
                        let rm = if use_channel {
                            expect_ok(&state_dir, Request::RmCred { name: name.clone() })
                        } else {
                            cred::rm(&state_dir, &ks, &name)
                        };
                        if let Err(rm) = rm {
                            eprintln!("warning: could not remove credential {name:?}: {rm:#}");
                        }
                    }
                    return Err(e);
                }
            };
            eprintln!("env {name:?} added.");
            // The token is one-time — always print it, even if validation then
            // fails (the env is kept; the operator fixes and re-tests). A
            // persisted-but-not-live note (online apply failure) is surfaced too.
            mwsqlctl::render_new_env(&name, &out, sink)?;
            if !no_validate {
                // Validation may fail after the env is persisted: hint first.
                if std::mem::take(&mut restart_hint) {
                    eprintln!("note: restart mwsqld to apply this change if it is running.");
                }
                validate_after_add(use_channel, &state_dir, &ks, &name)?;
            }
        }
        Cmd::Env(EnvCmd::Set(a)) => {
            let name = a.name;
            let patch = mw_core::mutate::EnvPatch {
                listen_port: a.listen_port,
                max_pool: a.max_pool,
                idle_timeout_secs: a.idle_timeout_secs,
                query_timeout_secs: a.query_timeout_secs,
                reset_on_release: a.reset_on_release,
                database: a.database,
                backend_host: a.backend_host,
                backend_port: a.backend_port,
                credential: a.credential,
                bastion: a.bastion,
                clear_bastion: a.no_bastion,
                clear_database: a.no_database,
            };
            backend.set_env(&name, patch)?;
            eprintln!("env {name:?} updated; its token is unchanged");
        }
        Cmd::Env(EnvCmd::Rm { name, yes }) => {
            confirm(
                yes,
                &format!("Remove env {name:?}? Its clients lose access"),
            )?;
            if use_channel {
                expect_ok(&state_dir, Request::RmEnv { name: name.clone() })?;
            } else {
                envs::rm(&state_dir, &ks, &name)?;
            }
            eprintln!("env {:?} removed", name);
        }
        Cmd::Env(EnvCmd::RotateToken { name, token, yes }) => {
            confirm(
                yes,
                &format!("Rotate env {name:?}'s token? The current one stops working"),
            )?;
            let sink = token.sink()?;
            // rotate-token IS grant; take the full DTO from both paths so the
            // daemon's persisted-but-not-live note reaches the operator.
            let out: NewEnvOutputDto = if use_channel {
                expect_token(
                    &state_dir,
                    Request::Grant {
                        env: name.clone(),
                        label: None,
                    },
                )?
            } else {
                ops::grant(t, &name, None)?.into()
            };
            eprintln!("env {:?} token rotated.", name);
            mwsqlctl::render_new_env(&name, &out, sink)?;
        }
        Cmd::Env(EnvCmd::List) => print_rows(&backend, 2)?,
        Cmd::Env(EnvCmd::Test { name, all }) => {
            let target = match (&name, all) {
                (Some(_), false) => name.as_deref(),
                (None, true) => None,
                (None, false) => bail!("specify an env name or --all"),
                (Some(_), true) => bail!("specify an env name or --all, not both"),
            };
            if use_channel {
                match control_client::checked_call(
                    &state_dir,
                    &Request::Probe {
                        env: target.map(|s| s.to_string()),
                        all,
                    },
                )? {
                    Response::ProbeResults(rs) => control_client::render_probe_results(&rs)?,
                    other => bail!("unexpected response from the service: {other:?}"),
                }
            } else {
                use mwsqlctl::probe::Validation;
                match mwsqlctl::probe::validate(&state_dir, &ks, target) {
                    Validation::Ok => {
                        eprintln!("✓ {} connected.", name.as_deref().unwrap_or("all envs"))
                    }
                    Validation::Skipped(note) => eprintln!("validation skipped: {note}"),
                    Validation::Failed(reason) => bail!("connection failed: {reason}"),
                }
            }
        }
        Cmd::Policy(p) => {
            let target = match &p.custom {
                Some(list) => control_client::custom_policy(list)?,
                None => control_client::policy_target(p.read_only, p.read_write)?,
            };
            backend.set_policy(&p.env, target, p.yolo)?;
            eprintln!(
                "env {:?} policy is now {}",
                p.env,
                mw_core::manifest::policy_text(target)
            );
        }
        // Live state exists only in the service. A per-user daemon's control
        // channel is not reachable this way (the client would find the
        // service's socket or pipe instead), so say so rather than answer for
        // a different daemon.
        Cmd::Status => {
            if !use_channel {
                bail!(
                    "status reads the running service, so it does not work with --user, \
                     --state-dir or --offline. A per-user daemon reports its state in its \
                     own log."
                );
            }
            let rows = match control_client::call(
                control_client::CONTROL_SERVICE_NAME,
                &state_dir,
                &Request::Status,
            ) {
                Ok(Response::Rows(rows)) => rows,
                Ok(other) => bail!("unexpected response from the service: {other:?}"),
                Err(control_client::CallError::Unreachable(_)) => {
                    bail!("the middleWHERE service is not running; status shows a running service")
                }
                Err(
                    control_client::CallError::Denied(e) | control_client::CallError::Failed(e),
                ) => return Err(e),
            };
            for row in rows {
                println!("{row}");
            }
        }
        Cmd::Export(a) => {
            let text = mwsqlctl::apply::export_toml(&backend)?;
            match &a.output {
                Some(path) => {
                    mwsqlctl::open_private(path)
                        .and_then(|f| mwsqlctl::write_private(&f, &text))
                        .map_err(|e| anyhow!("write {}: {e}", path.display()))?;
                    eprintln!("wrote {}", path.display());
                }
                None => print!("{text}"),
            }
        }
        Cmd::Apply(a) => {
            let text = std::fs::read_to_string(&a.file)
                .map_err(|e| anyhow!("read {}: {e}", a.file.display()))?;
            let mut desired = mwsqlctl::apply::parse(&text)
                .map_err(|e| anyhow!("{}: {e:#}", a.file.display()))?;
            if let Some(dir) = a.file.parent() {
                mwsqlctl::apply::resolve_files(&mut desired, dir);
            }
            let changed = mwsqlctl::apply::apply(
                &backend,
                &desired,
                mwsqlctl::apply::ApplyOpts {
                    dry_run: a.dry_run,
                    confirm_writes: a.yolo,
                    replace_host_keys: a.replace_host_keys,
                },
            )?;
            restart_hint &= changed;
        }
        Cmd::AuditTail(a) => {
            let lines = if use_channel {
                match control_client::checked_call(&state_dir, &Request::AuditTail { n: a.n })? {
                    Response::AuditLines(v) => v,
                    other => bail!("unexpected response from the service: {other:?}"),
                }
            } else {
                audit_tail::tail(&state_dir, a.n)?
            };
            for line in lines {
                println!("{line}");
            }
        }
        Cmd::Grant(g) => {
            let question = match &g.to {
                Some(to) => format!(
                    "Mint a token for {to} on env {:?}? A token {to} already has stops working",
                    g.env
                ),
                None => format!(
                    "Rotate env {:?}'s unnamed token? It stops working for everyone using it",
                    g.env
                ),
            };
            confirm(g.yes, &question)?;
            let sink = g.token.sink()?;
            let req = Request::Grant {
                env: g.env.clone(),
                label: g.to.clone(),
            };
            let out: NewEnvOutputDto = if use_channel {
                expect_token(&state_dir, req)?
            } else {
                ops::grant(t, &g.env, g.to.as_deref())?.into()
            };
            if g.quiet {
                mwsqlctl::render_token_note(&out.note);
                mwsqlctl::write_token(&g.env, out.token.expose(), sink)?;
                return Ok(());
            }
            match &g.to {
                Some(to) => eprintln!(
                    "env {:?}: new token for {to}; its previous one, if any, is dead",
                    g.env
                ),
                None => eprintln!("env {:?} token rotated; any prior token is now dead", g.env),
            }
            eprintln!("env {:?} listens on 127.0.0.1:{}", g.env, out.listen_port);
            eprintln!("Deliver the token below to that identity over a secure channel.");
            mwsqlctl::render_new_env(&g.env, &out, sink)?;
        }
        Cmd::Revoke(r) => {
            confirm(
                r.yes,
                &format!(
                    "Revoke {}'s token on env {:?}? Its sessions end now",
                    r.client, r.env
                ),
            )?;
            if use_channel {
                expect_ok(
                    &state_dir,
                    Request::Revoke {
                        env: r.env.clone(),
                        label: r.client.clone(),
                    },
                )?;
            } else {
                envs::revoke(&state_dir, &ks, &r.env, &r.client)?;
            }
            eprintln!("env {:?}: {}'s token revoked", r.env, r.client);
        }
        Cmd::Import(i) => {
            let report = if use_channel {
                // Parse the legacy source locally; the daemon merges the fragment.
                let (fragment, mut report) = mwsqlctl::import_poc::build_from_dir(
                    &i.from_dir,
                    i.port_base,
                    i.query_timeout_secs,
                )?;
                // One "name<TAB>port" row per env: the ports it really got.
                let rows = control_client::rows(&state_dir, &Request::Import(Box::new(fragment)))?;
                report.envs = rows
                    .iter()
                    .filter_map(|r| {
                        let (n, p) = r.split_once('\t')?;
                        Some((n.to_string(), p.parse().ok()?))
                    })
                    .collect();
                report
            } else {
                mwsqlctl::import_poc::import(
                    &state_dir,
                    &ks,
                    &i.from_dir,
                    i.port_base,
                    i.query_timeout_secs,
                )?
            };
            print_import_report(&report);
        }
    }
    if restart_hint {
        eprintln!("note: restart mwsqld to apply this change if it is running.");
    }
    Ok(())
}

/// Whether a command mutates the sealed config (vs a read-only listing/probe).
/// Drives the "don't Direct-edit a running service's config" guard: only
/// mutations can cause the lost-update race, so reads stay allowed in Direct
/// mode. Wizard/Init/Uninstall/InstallService are dispatched before the guard
/// and classified as non-mutating so they never trip it; a newly added command
/// defaults to a mutation (the safe side of the guard).
fn cmd_is_mutation(cmd: &Cmd) -> bool {
    match cmd {
        Cmd::Bastion(BastionCmd::List)
        | Cmd::Cred(CredCmd::List)
        | Cmd::Env(EnvCmd::List)
        | Cmd::Env(EnvCmd::Test { .. })
        | Cmd::AuditTail(_)
        | Cmd::Status
        | Cmd::Export(_)
        | Cmd::Wizard(_)
        | Cmd::Init(_)
        | Cmd::Uninstall(_)
        | Cmd::InstallService(_)
        | Cmd::Doctor(_) => false,
        Cmd::Bastion(_)
        | Cmd::Cred(_)
        | Cmd::Env(_)
        | Cmd::Policy(_)
        | Cmd::Grant(_)
        | Cmd::Revoke(_)
        | Cmd::Import(_) => true,
        Cmd::Apply(a) => !a.dry_run,
    }
}

fn bastion_info(backend: &Backend, name: &str) -> Result<control_client::BastionInfo> {
    backend
        .bastion_infos()?
        .into_iter()
        .find(|b| b.name == name)
        .ok_or_else(|| anyhow!("no bastion named {name:?}"))
}

/// Replacing pins needs `--replace`: a changed host key means the server was
/// rebuilt, or someone is intercepting the connection. Giving exactly the
/// keys already pinned replaces nothing.
fn check_replace(
    name: &str,
    info: &control_client::BastionInfo,
    fps: &[HostKeyFingerprint],
    replace: bool,
    cmd: &str,
) -> Result<()> {
    let given: std::collections::BTreeSet<&String> = fps.iter().map(|f| &f.sha256_b64).collect();
    let same = info.keys.len() == info.pinned
        && info.keys.iter().collect::<std::collections::BTreeSet<_>>() == given;
    if info.pinned == 0 || replace || same {
        return Ok(());
    }
    let list: Vec<String> = fps
        .iter()
        .map(|f| format!("SHA256:{}", f.sha256_b64))
        .collect();
    let warning = format!(
        "bastion {name:?} already has a pinned host key. A changed key means the server \
         was rebuilt, or someone is intercepting the connection. Confirm {} with the \
         server's owner, then pin exactly that (not whatever answers next time)",
        list.join(", ")
    );
    // `set` may also move the bastion: a hint with only the keys would pin
    // them against the old address, so it points back at the full command.
    if cmd == "set" {
        bail!("{warning}: run the same `bastion set` again with --replace");
    }
    let flags: String = fps
        .iter()
        .map(|f| format!(" --fingerprint SHA256:{}", f.sha256_b64))
        .collect();
    bail!(
        "{warning}:\n  mwsqlctl bastion pin {}{flags} --replace",
        mw_core::mutate::paste_safe(name, "<bastion>"),
    )
}

/// Print one of the bastion (0), credential (1) or env (2) listings.
fn print_rows(backend: &Backend, which: usize) -> Result<()> {
    for row in &backend.rows(which)? {
        println!("{row}");
    }
    Ok(())
}

/// Ask before a change that cuts off clients, unless `--yes`. With no
/// terminal to ask on, refuse: a script must say `--yes`.
fn confirm(yes: bool, question: &str) -> Result<()> {
    use std::io::IsTerminal;
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        bail!("{question}. Pass --yes to confirm (no terminal to ask on).");
    }
    if !ops::read_yes_no(&format!("{question} [y/N]: "))? {
        bail!("cancelled");
    }
    Ok(())
}

/// Send a request that must return [`Response::Ok`], surfacing any other reply
/// as an error. Wraps the not-reachable case in the "start the service" hint.
fn expect_ok(state_dir: &Path, req: Request) -> Result<()> {
    match control_client::checked_call(state_dir, &req)? {
        Response::Ok => Ok(()),
        other => bail!("unexpected response from the service: {other:?}"),
    }
}

/// Send a request that must return a [`Response::Token`] (env add / grant).
fn expect_token(state_dir: &Path, req: Request) -> Result<NewEnvOutputDto> {
    match control_client::checked_call(state_dir, &req)? {
        Response::Token(dto) => Ok(dto),
        other => bail!("unexpected response from the service: {other:?}"),
    }
}

/// Fetch a server's host key for `--trust-host-key`, showing it so the operator
/// can compare it with the server's own.
fn trusted_host_key(host: &str, port: u16) -> anyhow::Result<mw_core::config::HostKeyFingerprint> {
    let fp = ops::fetch_host_key(host, port)?;
    eprintln!(
        "{host}:{port} host key: {} SHA256:{} (compare it with the server's own)",
        fp.algo, fp.sha256_b64
    );
    Ok(fp)
}

/// Store the login carried by `env add --url` as a credential named after the
/// env. Mirrors the `cred add` arm across both modes. A password in the URL is
/// used as-is but called out: it is already in the shell history by then, and
/// the operator should know to rotate it.
fn add_credential_for_url(
    use_channel: bool,
    state_dir: &std::path::Path,
    t: ops::Target<'_>,
    cred_name: &str,
    parsed: &ops::ParsedUrl,
    password_stdin: bool,
) -> anyhow::Result<()> {
    let password = match &parsed.password {
        Some(pw) => {
            eprintln!(
                "warning: the password came from the url, so it is in your shell \
                 history and may be visible in the process table - rotate it, or \
                 omit it from the url next time and let it be prompted"
            );
            pw.clone()
        }
        None => SecretStr::new(ops::read_secret("backend password: ", password_stdin)?),
    };
    if use_channel {
        expect_ok(
            state_dir,
            Request::AddCred(CredInputDto {
                name: cred_name.to_string(),
                backend_user: parsed.db_user.clone(),
                password,
            }),
        )
    } else {
        cred::add(t.state_dir, t.ks, cred_name, &parsed.db_user, password)
    }
}

/// Post-`env add` connectivity check. Service mode probes through the daemon;
/// direct mode shells out to `mwsqld test`. Both keep the env on failure and
/// exit non-zero so CI/scripts notice.
fn validate_after_add(
    use_channel: bool,
    state_dir: &Path,
    ks: &mw_core::state::KeystoreChoice,
    name: &str,
) -> Result<()> {
    if use_channel {
        match control_client::checked_call(
            state_dir,
            &Request::Probe {
                env: Some(name.to_string()),
                all: false,
            },
        )? {
            Response::ProbeResults(rs) => control_client::render_probe_results(&rs)
                .map_err(|e| anyhow!("env {name:?} added but could not connect: {e}"))?,
            other => bail!("unexpected response from the service: {other:?}"),
        }
    } else {
        use mwsqlctl::probe::Validation;
        match mwsqlctl::probe::validate(state_dir, ks, Some(name)) {
            Validation::Ok => eprintln!("✓ connected."),
            Validation::Skipped(note) => eprintln!("validation skipped: {note}"),
            Validation::Failed(reason) => {
                bail!("env {name:?} added but could not connect: {reason}")
            }
        }
    }
    Ok(())
}

/// Render an import report — the same output whether the merge happened
/// in-process (`--user`/`--offline`) or through the daemon.
fn print_import_report(report: &mwsqlctl::import_poc::ImportReport) {
    eprintln!(
        "imported {} bastion(s), {} credential(s), {} env(s):",
        report.bastions.len(),
        report.credentials.len(),
        report.envs.len()
    );
    for (name, port) in &report.envs {
        eprintln!("  env {name} -> 127.0.0.1:{port}");
    }
    if !report.warnings.is_empty() {
        eprintln!("\nwarnings:");
        for w in &report.warnings {
            eprintln!("  ! {w}");
        }
    }
    let unpinned = report.warnings.iter().any(|w| w.contains("UNPINNED"));
    eprintln!(
        "\n{}",
        mwsqlctl::import_poc::decommission_checklist(unpinned)
    );
}

/// Render the service artifact for the current platform from `install-service`'s
/// args. Never reads config or elevates; the caller applies the printed steps.
fn run_install_service(a: &InstallServiceArgs, state_dir: Option<PathBuf>) -> Result<()> {
    // A generated service unit runs as a dedicated account, so it always targets
    // the system state dir regardless of --user. An explicit --state-dir still
    // wins. This keeps the DynamicUser unit; the wizard generates the fixed-user
    // variant.
    let svc_state_dir = state_dir.unwrap_or_else(default_state_dir);
    let params = ops::service_params(&a.service_name, a.exec_path.as_deref(), &svc_state_dir)?;
    let art = ops::build_service_artifact(&params, false)?;
    if let Some(path) = a.write.clone() {
        ops::write_service_artifact(&path, &art.artifact, a.force)?;
        eprintln!("wrote {}", path.display());
        eprintln!(
            "\nNext steps (run with the privileges they require):\n{}",
            art.steps
        );
    } else {
        print!("{}", art.artifact);
        eprintln!("\n# ---- operator steps ----\n{}", art.steps);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    // Serializes tests that set process-global env so they never race.
    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    // Catches arg-definition conflicts (e.g. a subcommand flag colliding with a
    // global one) at test time instead of panicking at runtime on parse.
    #[test]
    fn cli_definition_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    // Regression: the global `--user` deployment flag (bool) must not collide
    // with `cred add`'s backend-user flag (String) — that paniced with a clap
    // downcast error. The latter is `--db-user`.
    #[test]
    fn cred_add_db_user_parses_without_global_user_collision() {
        let cli =
            Cli::try_parse_from(["mwsqlctl", "cred", "add", "local", "--db-user", "root"]).unwrap();
        assert!(!cli.user, "global --user must default off here");
        match cli.cmd {
            Cmd::Cred(CredCmd::Add { name, db_user, .. }) => {
                assert_eq!(name, "local");
                assert_eq!(db_user, "root");
            }
            _ => panic!("expected cred add"),
        }
    }

    #[test]
    fn yolo_flag_and_its_old_name_confirm_writes() {
        let confirmed = |args: &[&str]| match Cli::try_parse_from(args).unwrap().cmd {
            Cmd::Policy(p) => p.yolo,
            Cmd::Apply(a) => a.yolo,
            _ => panic!("expected policy or apply"),
        };
        for cmd in [
            &["mwsqlctl", "policy", "e", "--read-write"][..],
            &["mwsqlctl", "apply", "-f", "x.toml"],
        ] {
            assert!(!confirmed(cmd));
            for flag in ["--yolo", "--i-know-what-im-doing"] {
                assert!(confirmed(&[cmd, &[flag]].concat()), "{cmd:?} {flag}");
            }
        }
    }

    #[test]
    fn reset_on_release_flag_parses() {
        let set = |extra: &[&str]| {
            let args = [&["mwsqlctl", "env", "set", "e"], extra].concat();
            match Cli::try_parse_from(args).unwrap().cmd {
                Cmd::Env(EnvCmd::Set(a)) => a.reset_on_release,
                _ => panic!("expected env set"),
            }
        };
        assert_eq!(set(&["--max-pool", "2"]), None);
        assert_eq!(set(&["--reset-on-release"]), Some(true));
        assert_eq!(set(&["--reset-on-release=on"]), Some(true));
        assert_eq!(set(&["--reset-on-release=off"]), Some(false));
        let cli =
            Cli::try_parse_from(["mwsqlctl", "env", "set", "--reset-on-release", "e"]).unwrap();
        assert!(
            matches!(cli.cmd, Cmd::Env(EnvCmd::Set(a)) if a.name == "e" && a.reset_on_release == Some(true)),
            "a value needs `=`, so the env name is not taken for one"
        );
        assert!(
            Cli::try_parse_from(["mwsqlctl", "env", "set", "e", "--reset-on-release=maybe"])
                .is_err()
        );

        let add = |extra: &[&str]| {
            let base = [
                "mwsqlctl",
                "env",
                "add",
                "e",
                "--backend-host",
                "h",
                "--credential",
                "c",
            ];
            match Cli::try_parse_from([&base[..], extra].concat())
                .unwrap()
                .cmd
            {
                Cmd::Env(EnvCmd::Add(a)) => a.reset_on_release,
                _ => panic!("expected env add"),
            }
        };
        assert!(!add(&[]));
        assert!(add(&["--reset-on-release"]));
    }

    #[test]
    fn uninstall_parses_yes_and_defaults_service_name() {
        let cli = Cli::try_parse_from(["mwsqlctl", "uninstall", "--yes"]).unwrap();
        match cli.cmd {
            Cmd::Uninstall(a) => {
                assert!(a.yes, "--yes must set yes");
                assert_eq!(a.service_name, "mwsqld");
                assert!(!a.purge_audit, "audit is preserved unless --purge-audit");
            }
            _ => panic!("expected uninstall"),
        }
        let cli = Cli::try_parse_from(["mwsqlctl", "uninstall", "-y", "--purge-audit"]).unwrap();
        match cli.cmd {
            Cmd::Uninstall(a) => assert!(a.purge_audit, "--purge-audit must set purge_audit"),
            _ => panic!("expected uninstall"),
        }
        // Short form and a custom service name also parse.
        let cli =
            Cli::try_parse_from(["mwsqlctl", "uninstall", "-y", "--service-name", "mw2"]).unwrap();
        match cli.cmd {
            Cmd::Uninstall(a) => {
                assert!(a.yes);
                assert_eq!(a.service_name, "mw2");
            }
            _ => panic!("expected uninstall"),
        }
    }

    #[test]
    fn env_supplies_state_dir_and_truthy_file_keystore() {
        let _g = env_lock();
        let prev_sd = std::env::var_os("MW_STATE_DIR");
        let prev_fk = std::env::var_os("MW_FILE_KEYSTORE");
        std::env::set_var("MW_STATE_DIR", "/tmp/mw-env-test");
        std::env::set_var("MW_FILE_KEYSTORE", "1");

        // MW_STATE_DIR flows through clap's `env` on the value arg.
        let cli = Cli::try_parse_from(["mwsqlctl", "init"]).unwrap();
        // MW_FILE_KEYSTORE="1" is OR'd in via env_flag (a clap bool+env would
        // reject "1"); the effective flag is what main computes.
        let file_keystore = cli.file_keystore || env_flag("MW_FILE_KEYSTORE");

        let restore = |k: &str, v: Option<std::ffi::OsString>| match v {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        };
        restore("MW_STATE_DIR", prev_sd);
        restore("MW_FILE_KEYSTORE", prev_fk);

        assert_eq!(
            cli.state_dir.as_deref(),
            Some(std::path::Path::new("/tmp/mw-env-test"))
        );
        assert!(
            file_keystore,
            "MW_FILE_KEYSTORE=1 must enable the file keystore"
        );
    }

    #[test]
    fn defaults_are_service_first_when_no_flags() {
        let _g = env_lock();
        // Clear env that could leak in from the host/CI.
        let prev_sd = std::env::var_os("MW_STATE_DIR");
        let prev_fk = std::env::var_os("MW_FILE_KEYSTORE");
        let prev_u = std::env::var_os("MW_USER");
        std::env::remove_var("MW_STATE_DIR");
        std::env::remove_var("MW_FILE_KEYSTORE");
        std::env::remove_var("MW_USER");

        let cli = Cli::try_parse_from(["mwsqlctl", "init"]).unwrap();

        let restore = |k: &str, v: Option<std::ffi::OsString>| match v {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        };
        restore("MW_STATE_DIR", prev_sd);
        restore("MW_FILE_KEYSTORE", prev_fk);
        restore("MW_USER", prev_u);

        assert!(cli.state_dir.is_none());
        assert!(!cli.user);
        let (dir, ks) = resolve_cli_target(cli.state_dir, cli.user, cli.file_keystore);
        assert_eq!(
            dir,
            default_state_dir(),
            "flagless default must be the service dir"
        );
        assert!(
            matches!(ks, mw_core::state::KeystoreChoice::File { .. }),
            "service-mode keystore must be file-backed"
        );
    }
}
