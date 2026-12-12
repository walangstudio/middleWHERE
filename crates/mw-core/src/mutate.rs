//! Pure config transforms shared by the CLI (offline, sync) and the daemon
//! (online, async). Each function takes `&mut Config` plus owned/borrowed args
//! and performs exactly one validated mutation; persistence (load → seal →
//! save) stays in the caller via [`crate::state::with_config`]. Extracted so a
//! single implementation of "add an env", "rotate a token", etc. serves both
//! the unprivileged CLI and the privileged daemon.

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};

use crate::config::{
    Bastion, BastionAuth, ClientAuth, Config, Credential, EngineKind, Env, HostKeyFingerprint,
    Policy, PoolSettings,
};
use crate::secret::{SecretBytes, SecretStr};
use crate::token::{double_sha1, generate_token, sha256};

const CLIENT_PORT_BASE: u16 = 6033;
const CLIENT_PORT_END: u16 = 6064;

// ---------------------------------------------------------------------------
// bastion
// ---------------------------------------------------------------------------

/// The secret half of a bastion's SSH auth, already resolved (password entered
/// or key bytes read). `Serialize`/`Deserialize` so it can ride the control
/// channel unchanged.
#[derive(Debug, Serialize, Deserialize)]
pub enum BastionAuthInput {
    Password(SecretStr),
    Key {
        pem: SecretBytes,
        passphrase: Option<SecretStr>,
    },
}

pub struct BastionAddArgs<'a> {
    pub name: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub ssh_user: &'a str,
    pub auth: BastionAuthInput,
    pub fingerprints: Vec<HostKeyFingerprint>,
}

/// Names show up in commands the CLI prints for pasting (`mwsql login <env>`,
/// `bastion pin <name>`), so they stay shell-safe: letters, digits, `-`, `_`,
/// `.`, starting with a letter or digit.
pub fn check_name(kind: &str, name: &str) -> Result<()> {
    if !is_valid_name(name) {
        bail!(
            "{kind} name {name:?} must be letters, digits, '-', '_' or '.', start with a letter or digit, and be at most 64 characters"
        );
    }
    Ok(())
}

fn is_valid_name(name: &str) -> bool {
    name.len() <= 64 && name.starts_with(|c: char| c.is_ascii_alphanumeric()) && plain_word(name)
}

/// Letters, digits, `-`, `_` and `.` only: one word to any shell.
fn plain_word(s: &str) -> bool {
    s.bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}

/// `s` if it can go into a command printed for pasting as one plain word
/// (letters, digits, `-`, `_`, `.`, not starting with `-`), else
/// `placeholder`. Names added before the naming rule, and database names,
/// may not.
pub fn paste_safe<'a>(s: &'a str, placeholder: &'a str) -> &'a str {
    let safe = !s.is_empty() && !s.starts_with('-') && plain_word(s);
    if safe {
        s
    } else {
        placeholder
    }
}

impl From<BastionAuthInput> for BastionAuth {
    fn from(a: BastionAuthInput) -> Self {
        match a {
            BastionAuthInput::Password(p) => BastionAuth::Password { password: p },
            BastionAuthInput::Key { pem, passphrase } => BastionAuth::Key {
                private_key_pem: pem,
                passphrase,
            },
        }
    }
}

pub fn add_bastion(cfg: &mut Config, args: BastionAddArgs<'_>) -> Result<()> {
    check_name("bastion", args.name)?;
    if cfg.bastions.contains_key(args.name) {
        bail!("bastion {:?} already exists", args.name);
    }
    check_not_blank("--host", Some(args.host))?;
    check_not_blank("--ssh-user", Some(args.ssh_user))?;
    cfg.bastions.insert(
        args.name.to_string(),
        Bastion {
            host: args.host.to_string(),
            port: args.port,
            ssh_user: args.ssh_user.to_string(),
            auth: args.auth.into(),
            pinned_host_keys: args.fingerprints,
        },
    );
    Ok(())
}

fn bastion_mut<'a>(cfg: &'a mut Config, name: &str) -> Result<&'a mut Bastion> {
    cfg.bastions
        .get_mut(name)
        .ok_or_else(|| anyhow!("bastion {name:?} not found"))
}

/// Replace a bastion's pinned host keys, one per host-key algorithm, without
/// re-entering its secret.
pub fn set_fingerprints(
    cfg: &mut Config,
    name: &str,
    fingerprints: Vec<HostKeyFingerprint>,
) -> Result<()> {
    if fingerprints.is_empty() {
        bail!("pin at least one host key");
    }
    bastion_mut(cfg, name)?.pinned_host_keys = fingerprints;
    Ok(())
}

/// Settings `bastion set` changes; `None` keeps the current value. The
/// secret has its own command. New pins ride along with a new address, so a
/// moved bastion is dialed once, with the keys it now has.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BastionPatch {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub ssh_user: Option<String>,
    #[serde(default)]
    pub fingerprints: Option<Vec<HostKeyFingerprint>>,
}

pub fn set_bastion(cfg: &mut Config, name: &str, patch: BastionPatch) -> Result<()> {
    if patch.host.is_none()
        && patch.port.is_none()
        && patch.ssh_user.is_none()
        && patch.fingerprints.is_none()
    {
        bail!("nothing to change: pass at least one setting");
    }
    check_not_blank("--host", patch.host.as_deref())?;
    check_not_blank("--ssh-user", patch.ssh_user.as_deref())?;
    if let Some(fps) = patch.fingerprints {
        set_fingerprints(cfg, name, fps)?;
    }
    let b = bastion_mut(cfg, name)?;
    if let Some(h) = patch.host {
        b.host = h;
    }
    if let Some(p) = patch.port {
        b.port = p;
    }
    if let Some(u) = patch.ssh_user {
        b.ssh_user = u;
    }
    Ok(())
}

/// Replace a bastion's SSH secret (password, or key and passphrase).
pub fn rotate_bastion(cfg: &mut Config, name: &str, auth: BastionAuthInput) -> Result<()> {
    bastion_mut(cfg, name)?.auth = auth.into();
    Ok(())
}

pub fn rm_bastion(cfg: &mut Config, name: &str) -> Result<()> {
    let users: Vec<&str> = cfg
        .envs
        .iter()
        .filter(|(_, e)| e.bastion.as_deref() == Some(name))
        .map(|(n, _)| n.as_str())
        .collect();
    if !users.is_empty() {
        return Err(anyhow!(
            "bastion {:?} is still referenced by env(s): {}",
            name,
            users.join(", ")
        ));
    }
    if cfg.bastions.remove(name).is_none() {
        bail!("bastion {:?} not found", name);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// credential
// ---------------------------------------------------------------------------

pub fn add_cred(
    cfg: &mut Config,
    name: &str,
    backend_user: &str,
    password: SecretStr,
) -> Result<()> {
    check_name("credential", name)?;
    if cfg.credentials.contains_key(name) {
        bail!("credential {:?} already exists", name);
    }
    cfg.credentials.insert(
        name.to_string(),
        Credential {
            backend_user: backend_user.to_string(),
            backend_password: password,
        },
    );
    Ok(())
}

pub fn set_cred_user(cfg: &mut Config, name: &str, backend_user: &str) -> Result<()> {
    check_not_blank("--db-user", Some(backend_user))?;
    cfg.credentials
        .get_mut(name)
        .ok_or_else(|| anyhow!("credential {name:?} not found"))?
        .backend_user = backend_user.to_string();
    Ok(())
}

pub fn rotate_cred(cfg: &mut Config, name: &str, new_password: SecretStr) -> Result<()> {
    let cred = cfg
        .credentials
        .get_mut(name)
        .ok_or_else(|| anyhow!("credential {:?} not found", name))?;
    cred.backend_password = new_password;
    Ok(())
}

pub fn rm_cred(cfg: &mut Config, name: &str) -> Result<()> {
    let users: Vec<&str> = cfg
        .envs
        .iter()
        .filter(|(_, e)| e.credential == name)
        .map(|(n, _)| n.as_str())
        .collect();
    if !users.is_empty() {
        return Err(anyhow!(
            "credential {:?} is still referenced by env(s): {}",
            name,
            users.join(", ")
        ));
    }
    if cfg.credentials.remove(name).is_none() {
        bail!("credential {:?} not found", name);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// env + token lifecycle
// ---------------------------------------------------------------------------

/// The client token minted by [`add_env`]/[`grant_env`], returned once. The
/// token's hash is what lands in the config; the cleartext never reaches disk.
#[derive(Debug)]
pub struct NewEnvOutput {
    pub token: SecretStr,
    pub listen_port: u16,
    /// Engine + database, so the caller can render an engine-correct,
    /// paste-ready connection URI without re-reading the config.
    pub engine: EngineKind,
    pub database: Option<String>,
}

pub struct EnvAddArgs<'a> {
    pub name: &'a str,
    pub backend_host: &'a str,
    pub backend_port: u16,
    pub default_database: Option<&'a str>,
    pub bastion: Option<&'a str>,
    pub credential: &'a str,
    pub policy: Policy,
    pub listen_port: Option<u16>,
    pub max_pool: Option<u32>,
    pub reset_on_release: bool,
    pub engine: EngineKind,
}

pub fn add_env(cfg: &mut Config, args: EnvAddArgs<'_>) -> Result<NewEnvOutput> {
    if args.engine == EngineKind::MsSql {
        bail!(
            "engine 'mssql' is not implemented yet (TDS protocol stub); \
               supported engines: mysql, postgres"
        );
    }
    check_name("env", args.name)?;
    if cfg.envs.contains_key(args.name) {
        bail!("env {:?} already exists", args.name);
    }
    check_not_blank("--backend-host", Some(args.backend_host))?;
    check_not_blank("--database", args.default_database)?;
    if args.reset_on_release && args.engine != EngineKind::MySql {
        bail!("--reset-on-release applies to mysql envs only");
    }
    if !cfg.credentials.contains_key(args.credential) {
        bail!("credential {:?} not found", args.credential);
    }
    if let Some(b) = args.bastion {
        if !cfg.bastions.contains_key(b) {
            bail!("bastion {:?} not found", b);
        }
    }
    let listen_port = match args.listen_port {
        Some(p) => {
            if cfg.envs.values().any(|e| e.listen_port == p) {
                bail!("port {p} is already in use by another env");
            }
            p
        }
        None => pick_free_port(cfg).ok_or_else(|| anyhow!("no free listen port in 6033..=6064"))?,
    };
    let mut pool = PoolSettings::default();
    if let Some(n) = args.max_pool {
        check_max_pool(n)?;
        pool.max_size = n;
    }
    pool.reset_on_release = args.reset_on_release;

    let token = generate_token();
    let token_for_return = SecretStr::new(token.expose());
    cfg.envs.insert(
        args.name.to_string(),
        Env {
            backend_host: args.backend_host.to_string(),
            backend_port: args.backend_port,
            default_database: args.default_database.map(|s| s.to_string()),
            bastion: args.bastion.map(|s| s.to_string()),
            credential: args.credential.to_string(),
            policy: args.policy,
            client_auth: client_auth_for(args.engine, token.expose()),
            listen_port,
            pool,
            engine: args.engine,
            client_auths: Default::default(),
        },
    );
    Ok(NewEnvOutput {
        token: token_for_return,
        listen_port,
        engine: args.engine,
        database: args.default_database.map(|s| s.to_string()),
    })
}

/// Settings `env set` changes; `None` keeps the current value. The token and
/// the policy are not here: `grant` and `policy` own those (policy has its own
/// confirmation for writes).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EnvPatch {
    pub listen_port: Option<u16>,
    pub max_pool: Option<u32>,
    pub idle_timeout_secs: Option<u32>,
    pub query_timeout_secs: Option<u32>,
    pub reset_on_release: Option<bool>,
    pub database: Option<String>,
    pub backend_host: Option<String>,
    pub backend_port: Option<u16>,
    pub credential: Option<String>,
    pub bastion: Option<String>,
    /// Connect directly, without a bastion.
    pub clear_bastion: bool,
    /// No default database: the client picks one.
    pub clear_database: bool,
}

impl EnvPatch {
    pub fn is_empty(&self) -> bool {
        self.listen_port.is_none()
            && self.max_pool.is_none()
            && self.idle_timeout_secs.is_none()
            && self.query_timeout_secs.is_none()
            && self.reset_on_release.is_none()
            && self.database.is_none()
            && self.backend_host.is_none()
            && self.backend_port.is_none()
            && self.credential.is_none()
            && self.bastion.is_none()
            && !self.clear_bastion
            && !self.clear_database
    }
}

/// An empty or padded database, host or user is stored, then fails much
/// later (a MySQL connection with an empty default database is never reused).
pub fn check_not_blank(flag: &str, v: Option<&str>) -> Result<()> {
    match v {
        Some(v) if v.trim().is_empty() => bail!("{flag} cannot be empty"),
        Some(v) if v.trim() != v => bail!("{flag} cannot start or end with whitespace"),
        _ => Ok(()),
    }
}

/// A pool of 0 would leave every session waiting for a connection.
fn check_max_pool(n: u32) -> Result<()> {
    if n == 0 {
        bail!("--max-pool must be at least 1");
    }
    Ok(())
}

/// Change an env's settings in place, keeping its token.
pub fn set_env(cfg: &mut Config, name: &str, patch: EnvPatch) -> Result<()> {
    if patch.is_empty() {
        bail!("nothing to change: pass at least one setting");
    }
    if let Some(n) = patch.max_pool {
        check_max_pool(n)?;
    }
    check_not_blank("--database", patch.database.as_deref())?;
    check_not_blank("--backend-host", patch.backend_host.as_deref())?;
    if patch.clear_bastion && patch.bastion.is_some() {
        bail!("pass a bastion or clear it, not both");
    }
    if patch.clear_database && patch.database.is_some() {
        bail!("pass a database or clear it, not both");
    }
    if let Some(c) = &patch.credential {
        if !cfg.credentials.contains_key(c) {
            bail!("credential {c:?} not found");
        }
    }
    if let Some(b) = &patch.bastion {
        if !cfg.bastions.contains_key(b) {
            bail!("bastion {b:?} not found");
        }
    }
    if let Some(p) = patch.listen_port {
        if cfg
            .envs
            .iter()
            .any(|(n, e)| n != name && e.listen_port == p)
        {
            bail!("port {p} is already in use by another env");
        }
    }
    let env = cfg
        .envs
        .get_mut(name)
        .ok_or_else(|| anyhow!("env {name:?} not found"))?;
    if patch.reset_on_release.is_some() && env.engine != EngineKind::MySql {
        bail!("--reset-on-release applies to mysql envs only");
    }
    if let Some(p) = patch.listen_port {
        env.listen_port = p;
    }
    if let Some(n) = patch.max_pool {
        env.pool.max_size = n;
    }
    if let Some(s) = patch.idle_timeout_secs {
        env.pool.idle_timeout_secs = s;
    }
    if let Some(s) = patch.query_timeout_secs {
        env.pool.query_timeout_secs = s;
    }
    if let Some(f) = patch.reset_on_release {
        env.pool.reset_on_release = f;
    }
    if let Some(d) = patch.database {
        env.default_database = Some(d);
    }
    if let Some(h) = patch.backend_host {
        env.backend_host = h;
    }
    if let Some(p) = patch.backend_port {
        env.backend_port = p;
    }
    if let Some(c) = patch.credential {
        env.credential = c;
    }
    if let Some(b) = patch.bastion {
        env.bastion = Some(b);
    }
    if patch.clear_bastion {
        env.bastion = None;
    }
    if patch.clear_database {
        env.default_database = None;
    }
    Ok(())
}

pub fn rm_env(cfg: &mut Config, name: &str) -> Result<()> {
    if cfg.envs.remove(name).is_none() {
        bail!("env {:?} not found", name);
    }
    Ok(())
}

/// Mint a token and return it together with the env's listen port, so the
/// caller can hand a client identity everything `mwsql login` needs. With a
/// label, that client's token is added or replaced and the others stay; without
/// one, the unnamed token is rotated.
pub fn grant_env(cfg: &mut Config, name: &str, label: Option<&str>) -> Result<NewEnvOutput> {
    let token = generate_token();
    let token_for_return = SecretStr::new(token.expose());
    let env = cfg
        .envs
        .get_mut(name)
        .ok_or_else(|| anyhow!("env {:?} not found", name))?;
    let auth = client_auth_for(env.engine, token.expose());
    match label {
        None => env.client_auth = auth,
        Some(l) => {
            if !crate::config::is_client_label(l) {
                bail!("client label {l:?} must be 1 to 32 of a-z, 0-9, '_' or '-'");
            }
            if !env.client_auths.contains_key(l)
                && env.client_auths.len() >= crate::config::MAX_CLIENT_LABELS
            {
                bail!(
                    "env {name:?} already has {} client labels; revoke one first",
                    crate::config::MAX_CLIENT_LABELS
                );
            }
            env.client_auths.insert(l.to_string(), auth);
        }
    }
    Ok(NewEnvOutput {
        token: token_for_return,
        listen_port: env.listen_port,
        engine: env.engine,
        database: env.default_database.clone(),
    })
}

/// Remove a client label's token.
pub fn revoke_env(cfg: &mut Config, name: &str, label: &str) -> Result<()> {
    let env = cfg
        .envs
        .get_mut(name)
        .ok_or_else(|| anyhow!("env {:?} not found", name))?;
    if env.client_auths.remove(label).is_none() {
        bail!("env {name:?} has no client {label:?}");
    }
    Ok(())
}

/// Verification material the proxy stores for an env, derived from the token
/// according to the engine's front-side auth scheme.
fn client_auth_for(engine: EngineKind, token: &str) -> ClientAuth {
    match engine {
        EngineKind::Postgres => ClientAuth::PgCleartext {
            sha256: sha256(token.as_bytes()),
        },
        // MsSql is a daemon-side stub; store native_password as a placeholder
        // so config round-trips. It is never used (bind refuses MsSql).
        EngineKind::MySql | EngineKind::MsSql => ClientAuth::NativePassword {
            double_sha1: double_sha1(token.as_bytes()),
        },
    }
}

fn pick_free_port(cfg: &Config) -> Option<u16> {
    let used: std::collections::HashSet<u16> = cfg.envs.values().map(|e| e.listen_port).collect();
    (CLIENT_PORT_BASE..=CLIENT_PORT_END).find(|p| !used.contains(p))
}

// ---------------------------------------------------------------------------
// policy
// ---------------------------------------------------------------------------

/// Target posture for [`set_policy`]. The ReadOnly → ReadWrite confirmation
/// gate lives in the caller (the CLI's `--yolo` flag / the
/// daemon's request check); this transform only rewrites the field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyTarget {
    ReadOnly,
    ReadWrite,
    Custom {
        allow_dml: bool,
        allow_ddl: bool,
        allow_admin: bool,
    },
}

impl PolicyTarget {
    /// Any posture that lets clients write needs the caller's confirmation.
    pub fn allows_writes(self) -> bool {
        match self {
            PolicyTarget::ReadOnly => false,
            PolicyTarget::ReadWrite => true,
            PolicyTarget::Custom {
                allow_dml,
                allow_ddl,
                allow_admin,
            } => allow_dml || allow_ddl || allow_admin,
        }
    }
}

impl From<PolicyTarget> for Policy {
    fn from(t: PolicyTarget) -> Self {
        match t {
            PolicyTarget::ReadOnly => Policy::ReadOnly,
            PolicyTarget::ReadWrite => Policy::ReadWrite,
            PolicyTarget::Custom {
                allow_dml,
                allow_ddl,
                allow_admin,
            } => Policy::Custom {
                allow_dml,
                allow_ddl,
                allow_admin,
            },
        }
    }
}

impl From<&Policy> for PolicyTarget {
    fn from(p: &Policy) -> Self {
        match *p {
            Policy::ReadOnly => PolicyTarget::ReadOnly,
            Policy::ReadWrite => PolicyTarget::ReadWrite,
            Policy::Custom {
                allow_dml,
                allow_ddl,
                allow_admin,
            } => PolicyTarget::Custom {
                allow_dml,
                allow_ddl,
                allow_admin,
            },
        }
    }
}

pub fn set_policy(cfg: &mut Config, env_name: &str, target: PolicyTarget) -> Result<()> {
    let env = cfg
        .envs
        .get_mut(env_name)
        .ok_or_else(|| anyhow!("env {:?} not found", env_name))?;
    env.policy = target.into();
    Ok(())
}

// ---------------------------------------------------------------------------
// import merge
// ---------------------------------------------------------------------------

/// Merge a parsed import `fragment` into `existing`; returns each imported
/// env's listen port. Refuses if any imported name already exists; an env
/// whose port is taken moves to the next free one above it. The source
/// directory is parsed by the (unprivileged) caller; only this validated
/// merge touches the live config.
pub fn merge_import(existing: &mut Config, mut fragment: Config) -> Result<Vec<(String, u16)>> {
    for n in fragment.bastions.keys() {
        check_name("bastion", n)?;
        if existing.bastions.contains_key(n) {
            bail!("bastion {n:?} already exists in target config");
        }
    }
    for n in fragment.credentials.keys() {
        check_name("credential", n)?;
        if existing.credentials.contains_key(n) {
            bail!("credential {n:?} already exists in target config");
        }
    }
    for n in fragment.envs.keys() {
        check_name("env", n)?;
        if existing.envs.contains_key(n) {
            bail!("env {n:?} already exists in target config");
        }
    }
    let mut used: std::collections::HashSet<u16> =
        existing.envs.values().map(|e| e.listen_port).collect();
    let mut order: Vec<&mut Env> = fragment.envs.values_mut().collect();
    order.sort_by_key(|e| e.listen_port);
    for e in order {
        let mut p = e.listen_port;
        while used.contains(&p) {
            p = p.checked_add(1).ok_or_else(|| {
                anyhow!(
                    "no free listen port above {}; import with a lower --port-base",
                    e.listen_port
                )
            })?;
        }
        e.listen_port = p;
        used.insert(p);
    }
    let ports = fragment
        .envs
        .iter()
        .map(|(n, e)| (n.clone(), e.listen_port))
        .collect();
    existing.bastions.extend(fragment.bastions);
    existing.credentials.extend(fragment.credentials);
    existing.envs.extend(fragment.envs);
    Ok(ports)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paste_safe_keeps_plain_words_only() {
        for ok in ["jump", "_analytics", "prod-db.1"] {
            assert_eq!(paste_safe(ok, "<x>"), ok);
        }
        for bad in ["", "-x", "a b", "$(id)", "a;b", "a'b"] {
            assert_eq!(paste_safe(bad, "<x>"), "<x>", "{bad}");
        }
    }

    #[test]
    fn import_rejects_unsafe_names() {
        let mut existing = Config::default();
        let mut fragment = Config::default();
        fragment.credentials.insert(
            "$(id)".into(),
            Credential {
                backend_user: "u".into(),
                backend_password: SecretStr::new("p"),
            },
        );
        let err = merge_import(&mut existing, fragment)
            .unwrap_err()
            .to_string();
        assert!(err.contains("credential name"), "{err}");
    }

    #[test]
    fn names_stay_shell_safe() {
        for ok in ["jump", "prod-db.1", "a_b", "X9"] {
            assert!(check_name("env", ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-x",
            "--fingerprint",
            ".hidden",
            "a b",
            "$(id)",
            "a\"b",
            "a;b",
            &"x".repeat(65),
        ] {
            assert!(check_name("env", bad).is_err(), "{bad}");
        }
    }

    fn cfg_with_cred() -> Config {
        let mut cfg = Config::default();
        cfg.credentials.insert(
            "c".into(),
            Credential {
                backend_user: "u".into(),
                backend_password: SecretStr::new("p"),
            },
        );
        cfg
    }

    fn env_args<'a>(name: &'a str, credential: &'a str) -> EnvAddArgs<'a> {
        EnvAddArgs {
            name,
            backend_host: "h",
            backend_port: 3306,
            default_database: None,
            bastion: None,
            credential,
            policy: Policy::ReadOnly,
            listen_port: None,
            max_pool: None,
            reset_on_release: false,
            engine: EngineKind::MySql,
        }
    }

    /// Off unless asked for; `env set` changes it only when given.
    #[test]
    fn reset_on_release_is_off_by_default_and_set_only_when_given() {
        let mut cfg = cfg_with_cred();
        add_env(&mut cfg, env_args("off", "c")).unwrap();
        assert!(!cfg.envs["off"].pool.reset_on_release);
        let mut args = env_args("on", "c");
        args.reset_on_release = true;
        add_env(&mut cfg, args).unwrap();
        assert!(cfg.envs["on"].pool.reset_on_release);

        let set = |cfg: &mut Config, f| {
            let patch = EnvPatch {
                reset_on_release: f,
                max_pool: Some(3),
                ..Default::default()
            };
            set_env(cfg, "on", patch).unwrap();
            cfg.envs["on"].pool.reset_on_release
        };
        assert!(set(&mut cfg, None), "omitted keeps it");
        assert!(!set(&mut cfg, Some(false)));
        assert!(!set(&mut cfg, None));
        assert!(set(&mut cfg, Some(true)));
        let only = EnvPatch {
            reset_on_release: Some(false),
            ..Default::default()
        };
        assert!(!only.is_empty(), "a patch of just this is a change");
    }

    #[test]
    fn reset_on_release_is_mysql_only() {
        let mut cfg = cfg_with_cred();
        let mut args = env_args("pg", "c");
        args.engine = EngineKind::Postgres;
        args.reset_on_release = true;
        let err = add_env(&mut cfg, args).unwrap_err().to_string();
        assert!(err.contains("mysql envs only"), "{err}");
        let mut args = env_args("pg", "c");
        args.engine = EngineKind::Postgres;
        add_env(&mut cfg, args).unwrap();
        for f in [true, false] {
            let patch = EnvPatch {
                reset_on_release: Some(f),
                ..Default::default()
            };
            let err = set_env(&mut cfg, "pg", patch).unwrap_err().to_string();
            assert!(err.contains("mysql envs only"), "{err}");
        }
    }

    #[test]
    fn set_env_changes_settings_and_keeps_the_token() {
        let mut cfg = cfg_with_cred();
        add_env(&mut cfg, env_args("e", "c")).unwrap();
        add_env(&mut cfg, env_args("f", "c")).unwrap();
        let auth = format!("{:?}", cfg.envs["e"].client_auth);
        let taken = cfg.envs["f"].listen_port;

        let patch = EnvPatch {
            listen_port: Some(7000),
            idle_timeout_secs: Some(0),
            database: Some("app".into()),
            ..Default::default()
        };
        set_env(&mut cfg, "e", patch).unwrap();
        let e = &cfg.envs["e"];
        assert_eq!(e.listen_port, 7000);
        assert_eq!(e.pool.idle_timeout_secs, 0);
        assert_eq!(e.default_database.as_deref(), Some("app"));
        assert_eq!(format!("{:?}", e.client_auth), auth, "token unchanged");

        // Its own port is fine; another env's is not.
        let same = EnvPatch {
            listen_port: Some(7000),
            ..Default::default()
        };
        assert!(set_env(&mut cfg, "e", same).is_ok());
        for (patch, why) in [
            (
                EnvPatch {
                    listen_port: Some(taken),
                    ..Default::default()
                },
                "already in use",
            ),
            (
                EnvPatch {
                    credential: Some("nope".into()),
                    ..Default::default()
                },
                "credential",
            ),
            (
                EnvPatch {
                    bastion: Some("nope".into()),
                    ..Default::default()
                },
                "bastion",
            ),
            (EnvPatch::default(), "nothing to change"),
            (
                EnvPatch {
                    max_pool: Some(0),
                    ..Default::default()
                },
                "at least 1",
            ),
            (
                EnvPatch {
                    database: Some(String::new()),
                    ..Default::default()
                },
                "cannot be empty",
            ),
            (
                EnvPatch {
                    backend_host: Some(" db".into()),
                    ..Default::default()
                },
                "whitespace",
            ),
            (
                EnvPatch {
                    bastion: Some("b".into()),
                    clear_bastion: true,
                    ..Default::default()
                },
                "not both",
            ),
        ] {
            let err = set_env(&mut cfg, "e", patch).unwrap_err().to_string();
            assert!(err.contains(why), "{err}");
        }
        assert_eq!(
            cfg.envs["e"].listen_port, 7000,
            "a refused patch changes nothing"
        );
        cfg.envs.get_mut("e").unwrap().default_database = Some("d".into());
        let clear = EnvPatch {
            clear_database: true,
            ..Default::default()
        };
        set_env(&mut cfg, "e", clear).unwrap();
        assert_eq!(cfg.envs["e"].default_database, None);
    }

    #[test]
    fn add_env_mints_token_and_stores_matching_hash() {
        let mut cfg = cfg_with_cred();
        let out = add_env(&mut cfg, env_args("e", "c")).unwrap();
        assert!(!out.token.expose().is_empty());
        match &cfg.envs["e"].client_auth {
            ClientAuth::NativePassword {
                double_sha1: stored,
            } => {
                assert_eq!(stored, &double_sha1(out.token.expose().as_bytes()));
            }
            other => panic!("expected native password, got {other:?}"),
        }
    }

    #[test]
    fn add_env_picks_distinct_free_ports_in_range() {
        let mut cfg = cfg_with_cred();
        let a = add_env(&mut cfg, env_args("a", "c")).unwrap();
        let b = add_env(&mut cfg, env_args("b", "c")).unwrap();
        assert_ne!(a.listen_port, b.listen_port);
        assert!((6033..=6064).contains(&a.listen_port));
        assert!((6033..=6064).contains(&b.listen_port));
    }

    #[test]
    fn add_env_rejects_duplicate_and_unknown_refs() {
        let mut cfg = cfg_with_cred();
        add_env(&mut cfg, env_args("e", "c")).unwrap();
        assert!(add_env(&mut cfg, env_args("e", "c"))
            .unwrap_err()
            .to_string()
            .contains("already exists"));
        assert!(add_env(&mut cfg, env_args("x", "ghost"))
            .unwrap_err()
            .to_string()
            .contains("credential"));
        let mut a = env_args("y", "c");
        a.bastion = Some("nope");
        assert!(add_env(&mut cfg, a)
            .unwrap_err()
            .to_string()
            .contains("bastion"));
    }

    #[test]
    fn add_env_rejects_explicit_port_collision() {
        let mut cfg = cfg_with_cred();
        let mut a = env_args("a", "c");
        a.listen_port = Some(6040);
        add_env(&mut cfg, a).unwrap();
        let mut b = env_args("b", "c");
        b.listen_port = Some(6040);
        assert!(add_env(&mut cfg, b)
            .unwrap_err()
            .to_string()
            .contains("already in use"));
    }

    #[test]
    fn add_env_refuses_mssql() {
        let mut cfg = cfg_with_cred();
        let mut a = env_args("e", "c");
        a.engine = EngineKind::MsSql;
        assert!(add_env(&mut cfg, a)
            .unwrap_err()
            .to_string()
            .contains("mssql"));
    }

    #[test]
    fn grant_to_a_label_keeps_the_others_and_revoke_removes_it() {
        let mut cfg = cfg_with_cred();
        add_env(&mut cfg, env_args("e", "c")).unwrap();
        let unnamed = cfg.envs["e"].client_auth.clone();
        grant_env(&mut cfg, "e", Some("ci")).unwrap();
        let ci = cfg.envs["e"].client_auths["ci"].clone();
        grant_env(&mut cfg, "e", Some("dev")).unwrap();
        assert_eq!(cfg.envs["e"].client_auth, unnamed);
        assert_eq!(cfg.envs["e"].client_auths["ci"], ci);
        grant_env(&mut cfg, "e", Some("ci")).unwrap();
        assert_ne!(cfg.envs["e"].client_auths["ci"], ci, "re-grant replaces");
        assert!(grant_env(&mut cfg, "e", Some("Bad")).is_err());
        revoke_env(&mut cfg, "e", "ci").unwrap();
        assert!(!cfg.envs["e"].client_auths.contains_key("ci"));
        assert!(revoke_env(&mut cfg, "e", "ci").is_err(), "unknown label");
        for i in 0..crate::config::MAX_CLIENT_LABELS - 1 {
            grant_env(&mut cfg, "e", Some(&format!("c{i}"))).unwrap();
        }
        assert!(grant_env(&mut cfg, "e", Some("one-too-many")).is_err());
        grant_env(&mut cfg, "e", Some("dev")).unwrap();
        cfg.validate().unwrap();
    }

    #[test]
    fn grant_env_rotates_and_invalidates_old_token() {
        let mut cfg = cfg_with_cred();
        let old = add_env(&mut cfg, env_args("e", "c")).unwrap();
        let new = grant_env(&mut cfg, "e", None).unwrap();
        assert_ne!(new.token.expose(), old.token.expose());
        assert_eq!(new.listen_port, old.listen_port);
        match &cfg.envs["e"].client_auth {
            ClientAuth::NativePassword {
                double_sha1: stored,
            } => {
                assert_eq!(stored, &double_sha1(new.token.expose().as_bytes()));
                assert_ne!(stored, &double_sha1(old.token.expose().as_bytes()));
            }
            other => panic!("expected native password, got {other:?}"),
        }
        assert!(grant_env(&mut cfg, "ghost", None)
            .unwrap_err()
            .to_string()
            .contains("not found"));
    }

    #[test]
    fn env_add_postgres_stores_pg_cleartext() {
        let mut cfg = cfg_with_cred();
        let mut a = env_args("e", "c");
        a.engine = EngineKind::Postgres;
        let out = add_env(&mut cfg, a).unwrap();
        match &cfg.envs["e"].client_auth {
            ClientAuth::PgCleartext { sha256: stored } => {
                assert_eq!(stored, &sha256(out.token.expose().as_bytes()));
            }
            other => panic!("expected pg cleartext, got {other:?}"),
        }
    }

    #[test]
    fn rm_env_reports_missing() {
        let mut cfg = cfg_with_cred();
        add_env(&mut cfg, env_args("e", "c")).unwrap();
        rm_env(&mut cfg, "e").unwrap();
        assert!(cfg.envs.is_empty());
        assert!(rm_env(&mut cfg, "e")
            .unwrap_err()
            .to_string()
            .contains("not found"));
    }

    #[test]
    fn cred_add_rotate_and_referenced_rm_refusal() {
        let mut cfg = Config::default();
        add_cred(&mut cfg, "c", "u", SecretStr::new("p1")).unwrap();
        assert!(add_cred(&mut cfg, "c", "u", SecretStr::new("p"))
            .unwrap_err()
            .to_string()
            .contains("already exists"));
        rotate_cred(&mut cfg, "c", SecretStr::new("p2")).unwrap();
        assert_eq!(cfg.credentials["c"].backend_password.expose(), "p2");
        assert!(rotate_cred(&mut cfg, "ghost", SecretStr::new("x"))
            .unwrap_err()
            .to_string()
            .contains("not found"));

        add_env(&mut cfg, env_args("e", "c")).unwrap();
        assert!(rm_cred(&mut cfg, "c")
            .unwrap_err()
            .to_string()
            .contains("still referenced"));
        rm_env(&mut cfg, "e").unwrap();
        rm_cred(&mut cfg, "c").unwrap();
        assert!(cfg.credentials.is_empty());
    }

    #[test]
    fn bastion_add_pin_and_referenced_rm_refusal() {
        let mut cfg = cfg_with_cred();
        add_bastion(
            &mut cfg,
            BastionAddArgs {
                name: "b",
                host: "h",
                port: 22,
                ssh_user: "u",
                auth: BastionAuthInput::Password(SecretStr::new("pw")),
                fingerprints: Vec::new(),
            },
        )
        .unwrap();
        assert!(add_bastion(
            &mut cfg,
            BastionAddArgs {
                name: "b",
                host: "h",
                port: 22,
                ssh_user: "u",
                auth: BastionAuthInput::Password(SecretStr::new("pw")),
                fingerprints: Vec::new(),
            },
        )
        .unwrap_err()
        .to_string()
        .contains("already exists"));

        let fp = |b: &str| HostKeyFingerprint {
            algo: "ssh-ed25519".into(),
            sha256_b64: b.into(),
        };
        set_fingerprints(&mut cfg, "b", vec![fp("AAAA"), fp("BBBB")]).unwrap();
        assert_eq!(cfg.bastions["b"].pinned_host_keys.len(), 2);
        assert!(set_fingerprints(&mut cfg, "b", Vec::new()).is_err());

        set_bastion(
            &mut cfg,
            "b",
            BastionPatch {
                host: Some("h2".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(cfg.bastions["b"].host, "h2");
        assert_eq!(cfg.bastions["b"].ssh_user, "u", "unset fields kept");
        assert!(set_bastion(&mut cfg, "b", BastionPatch::default()).is_err());
        rotate_bastion(
            &mut cfg,
            "b",
            BastionAuthInput::Key {
                pem: SecretBytes::new(b"k".to_vec()),
                passphrase: None,
            },
        )
        .unwrap();
        assert!(matches!(cfg.bastions["b"].auth, BastionAuth::Key { .. }));

        let mut a = env_args("e", "c");
        a.bastion = Some("b");
        add_env(&mut cfg, a).unwrap();
        assert!(rm_bastion(&mut cfg, "b")
            .unwrap_err()
            .to_string()
            .contains("still referenced"));
    }

    #[test]
    fn set_policy_flips_posture() {
        let mut cfg = cfg_with_cred();
        add_env(&mut cfg, env_args("e", "c")).unwrap();
        set_policy(&mut cfg, "e", PolicyTarget::ReadWrite).unwrap();
        assert!(matches!(cfg.envs["e"].policy, Policy::ReadWrite));
        set_policy(&mut cfg, "e", PolicyTarget::ReadOnly).unwrap();
        assert!(matches!(cfg.envs["e"].policy, Policy::ReadOnly));
        assert!(set_policy(&mut cfg, "ghost", PolicyTarget::ReadOnly)
            .unwrap_err()
            .to_string()
            .contains("not found"));
    }

    #[test]
    fn merge_import_rejects_name_and_port_collisions() {
        let mut existing = cfg_with_cred();
        add_env(&mut existing, {
            let mut a = env_args("e", "c");
            a.listen_port = Some(6033);
            a
        })
        .unwrap();

        // Name collision on env.
        let mut frag = cfg_with_cred();
        add_env(&mut frag, {
            let mut a = env_args("e", "c");
            a.listen_port = Some(6050);
            a
        })
        .unwrap();
        // frag shares credential name "c" too — that trips first.
        assert!(merge_import(&mut existing, frag)
            .unwrap_err()
            .to_string()
            .contains("already exists"));

        // A taken port moves to the next free one, and so does the env
        // after it that wanted that one.
        let taken = existing.envs.values().next().unwrap().listen_port;
        let mut frag2 = Config::default();
        add_cred(&mut frag2, "c2", "u", SecretStr::new("p")).unwrap();
        for (name, port) in [("e2", taken), ("e3", taken + 1)] {
            add_env(&mut frag2, {
                let mut a = env_args(name, "c2");
                a.listen_port = Some(port);
                a
            })
            .unwrap();
        }
        let ports = merge_import(&mut existing, frag2).unwrap();
        assert_eq!(
            ports,
            vec![("e2".to_string(), taken + 1), ("e3".to_string(), taken + 2)]
        );
    }

    #[test]
    fn merge_import_extends_on_clean_fragment() {
        let mut existing = cfg_with_cred();
        add_env(&mut existing, {
            let mut a = env_args("e", "c");
            a.listen_port = Some(6033);
            a
        })
        .unwrap();

        let mut frag = Config::default();
        add_cred(&mut frag, "c2", "u", SecretStr::new("p")).unwrap();
        add_env(&mut frag, {
            let mut a = env_args("e2", "c2");
            a.listen_port = Some(6050);
            a
        })
        .unwrap();

        merge_import(&mut existing, frag).unwrap();
        assert!(existing.envs.contains_key("e"));
        assert!(existing.envs.contains_key("e2"));
        assert!(existing.credentials.contains_key("c2"));
        existing.validate().unwrap();
    }
}
