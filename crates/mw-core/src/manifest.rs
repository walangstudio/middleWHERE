//! The config file `mwsqlctl export` writes and `apply` reads. It holds no
//! secret: a password or key is a reference to an environment variable or a
//! file, read by the CLI at apply time, and client tokens are never in it.
//! The sealed config stays the only state; this is input and a review aid.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

use crate::config::{BastionAuth, Config, EngineKind, PoolSettings};
use crate::mutate::{check_name, BastionPatch, EnvPatch, PolicyTarget};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bastions: BTreeMap<String, BastionSpec>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub credentials: BTreeMap<String, CredSpec>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub envs: BTreeMap<String, EnvSpec>,
}

/// Where a secret comes from. A literal string is not a `SecretRef`, so a
/// password typed into the file fails to parse instead of being stored, and
/// the error never repeats what was typed.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretRef {
    Env(String),
    File(PathBuf),
}

impl<'de> Deserialize<'de> for SecretRef {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case", deny_unknown_fields)]
        enum Tagged {
            Env(String),
            File(PathBuf),
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Any {
            Ref(Tagged),
            // Anything else, swallowed unread so the error cannot echo it.
            Other(serde::de::IgnoredAny),
        }
        match Any::deserialize(d)? {
            Any::Ref(Tagged::Env(v)) => Ok(SecretRef::Env(v)),
            Any::Ref(Tagged::File(p)) => Ok(SecretRef::File(p)),
            Any::Other(_) => Err(serde::de::Error::custom(
                "a secret is { env = \"VAR\" } or { file = \"path\" }, never the value itself",
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BastionSpec {
    pub host: String,
    #[serde(default = "ssh_port")]
    pub port: u16,
    pub ssh_user: String,
    /// `<algo>:<sha256_b64>`, one per host-key algorithm the server offers.
    pub fingerprints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<SecretRef>,
    /// The private key (OpenSSH or PEM).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<SecretRef>,
}

fn ssh_port() -> u16 {
    22
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredSpec {
    pub db_user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<SecretRef>,
}

/// An absent setting means its default, so deleting a line resets it. The
/// one exception is `listen_port`: absent keeps the env's current port, or
/// picks a free one for a new env.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvSpec {
    #[serde(with = "engine_name")]
    pub engine: EngineKind,
    pub backend_host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bastion: Option<String>,
    pub credential: String,
    #[serde(default)]
    pub policy: PolicySpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_pool: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_timeout_secs: Option<u32>,
}

/// `"read-only"`, `"read-write"`, or a table of what is allowed.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PolicySpec {
    Named(PolicyName),
    Custom {
        allow_dml: bool,
        allow_ddl: bool,
        allow_admin: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyName {
    ReadOnly,
    ReadWrite,
}

impl Default for PolicySpec {
    fn default() -> Self {
        PolicySpec::Named(PolicyName::ReadOnly)
    }
}

impl From<PolicySpec> for PolicyTarget {
    fn from(p: PolicySpec) -> Self {
        match p {
            PolicySpec::Named(PolicyName::ReadOnly) => PolicyTarget::ReadOnly,
            PolicySpec::Named(PolicyName::ReadWrite) => PolicyTarget::ReadWrite,
            PolicySpec::Custom {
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

impl From<PolicyTarget> for PolicySpec {
    fn from(p: PolicyTarget) -> Self {
        match p {
            PolicyTarget::ReadOnly => PolicySpec::Named(PolicyName::ReadOnly),
            PolicyTarget::ReadWrite => PolicySpec::Named(PolicyName::ReadWrite),
            PolicyTarget::Custom {
                allow_dml,
                allow_ddl,
                allow_admin,
            } => PolicySpec::Custom {
                allow_dml,
                allow_ddl,
                allow_admin,
            },
        }
    }
}

mod engine_name {
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::config::EngineKind;

    pub fn serialize<S: Serializer>(e: &EngineKind, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(match e {
            EngineKind::MySql => "mysql",
            EngineKind::Postgres => "postgres",
            EngineKind::MsSql => "mssql",
        })
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<EngineKind, D::Error> {
        match String::deserialize(d)?.as_str() {
            "mysql" => Ok(EngineKind::MySql),
            "postgres" => Ok(EngineKind::Postgres),
            other => Err(serde::de::Error::custom(format!(
                "engine {other:?}: expected \"mysql\" or \"postgres\""
            ))),
        }
    }
}

/// The variable `export` names for a secret: `MW_BASTION_PROD_DB_PASSWORD`.
fn var_name(kind: &str, name: &str, what: &str) -> String {
    let name: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("MW_{kind}_{name}_{what}")
}

/// The config as a file: every setting spelled out, each secret replaced by
/// a reference to a variable the operator sets before `apply`.
pub fn export(cfg: &Config) -> Manifest {
    let bastions = cfg
        .bastions
        .iter()
        .map(|(name, b)| {
            let var = |what| Some(SecretRef::Env(var_name("BASTION", name, what)));
            let (password, key, passphrase) = match &b.auth {
                BastionAuth::Password { .. } => (var("PASSWORD"), None, None),
                BastionAuth::Key { passphrase, .. } => (
                    None,
                    var("KEY"),
                    passphrase.as_ref().and_then(|_| var("PASSPHRASE")),
                ),
            };
            let spec = BastionSpec {
                host: b.host.clone(),
                port: b.port,
                ssh_user: b.ssh_user.clone(),
                fingerprints: b
                    .pinned_host_keys
                    .iter()
                    .map(|f| format!("{}:{}", f.algo, f.sha256_b64))
                    .collect(),
                password,
                key,
                passphrase,
            };
            (name.clone(), spec)
        })
        .collect();
    let credentials = cfg
        .credentials
        .iter()
        .map(|(name, c)| {
            let spec = CredSpec {
                db_user: c.backend_user.clone(),
                password: Some(SecretRef::Env(var_name("CRED", name, "PASSWORD"))),
            };
            (name.clone(), spec)
        })
        .collect();
    let envs = cfg
        .envs
        .iter()
        .map(|(name, e)| {
            let spec = EnvSpec {
                engine: e.engine,
                backend_host: e.backend_host.clone(),
                backend_port: Some(e.backend_port),
                database: e.default_database.clone(),
                bastion: e.bastion.clone(),
                credential: e.credential.clone(),
                policy: PolicyTarget::from(&e.policy).into(),
                listen_port: Some(e.listen_port),
                max_pool: Some(e.pool.max_size),
                idle_timeout_secs: Some(e.pool.idle_timeout_secs),
                query_timeout_secs: Some(e.pool.query_timeout_secs),
            };
            (name.clone(), spec)
        })
        .collect();
    Manifest {
        bastions,
        credentials,
        envs,
    }
}

/// One step of an apply, in the order it must run.
#[derive(Debug, Clone)]
pub enum Action {
    AddBastion(String),
    SetBastion(String, BastionPatch),
    /// Replace the pins with the file's.
    PinBastion(String),
    AddCred(String),
    SetCredUser(String, String),
    /// Created read-only; a [`Action::SetPolicy`] follows for any other
    /// policy, so a write-allowing one passes the same confirmation gate.
    AddEnv(String),
    SetEnv(String, EnvPatch),
    SetPolicy(String, PolicyTarget),
}

#[derive(Debug, Clone)]
pub struct Change {
    pub action: Action,
    /// One line for the operator: `~ env app: max_pool 16 -> 32`.
    pub summary: String,
}

#[derive(Debug, Default)]
pub struct Plan {
    pub changes: Vec<Change>,
    /// Differences apply cannot make. Apply refuses to start while any exist.
    pub blocked: Vec<String>,
    /// Objects configured but not in the file. Apply leaves them alone.
    pub unmanaged: Vec<String>,
}

impl Plan {
    /// Whether any change needs the read-write confirmation.
    pub fn allows_writes(&self) -> bool {
        self.changes
            .iter()
            .any(|c| matches!(c.action, Action::SetPolicy(_, t) if t.allows_writes()))
    }

    /// Whether any change replaces host-key pins a bastion already has.
    pub fn replaces_pins(&self, current: &Manifest) -> bool {
        self.changes.iter().any(|c| match &c.action {
            Action::PinBastion(n) => current
                .bastions
                .get(n)
                .is_some_and(|b| !b.fingerprints.is_empty()),
            _ => false,
        })
    }
}

/// The hash part of `<algo>:<b64>`; the algorithm is only a label.
fn pin_hash(fp: &str) -> &str {
    fp.rsplit_once(':')
        .map_or(fp, |(_, h)| h)
        .trim_end_matches('=')
}

fn same_pins(a: &[String], b: &[String]) -> bool {
    let set = |v: &[String]| -> std::collections::BTreeSet<String> {
        v.iter().map(|f| pin_hash(f).to_string()).collect()
    };
    set(a) == set(b)
}

fn uses_key(b: &BastionSpec) -> bool {
    b.key.is_some()
}

/// What `apply` must do to make `current` (an [`export`]) match `desired`.
/// Checks the file first: names, references, and that each new object says
/// where its secret comes from. Existing secrets are never compared (they are
/// write-only); rotate them with `bastion rotate` / `cred rotate`.
pub fn plan(current: &Manifest, desired: &Manifest) -> Result<Plan> {
    check_file(current, desired)?;
    let mut p = Plan::default();
    let mut changes = Vec::new();
    let mut push = |action, summary: String| changes.push(Change { action, summary });

    for (name, d) in &desired.bastions {
        match current.bastions.get(name) {
            None => push(
                Action::AddBastion(name.clone()),
                format!("+ bastion {name}"),
            ),
            Some(c) => {
                let mut patch = BastionPatch::default();
                let mut what = Vec::new();
                if c.host != d.host {
                    what.push(format!("host {} -> {}", c.host, d.host));
                    patch.host = Some(d.host.clone());
                }
                if c.port != d.port {
                    what.push(format!("port {} -> {}", c.port, d.port));
                    patch.port = Some(d.port);
                }
                if c.ssh_user != d.ssh_user {
                    what.push(format!("ssh_user {} -> {}", c.ssh_user, d.ssh_user));
                    patch.ssh_user = Some(d.ssh_user.clone());
                }
                if !what.is_empty() {
                    push(
                        Action::SetBastion(name.clone(), patch),
                        format!("~ bastion {name}: {}", what.join(", ")),
                    );
                }
                if !same_pins(&c.fingerprints, &d.fingerprints) {
                    push(
                        Action::PinBastion(name.clone()),
                        format!(
                            "~ bastion {name}: host keys [{}] -> [{}]",
                            c.fingerprints.join(", "),
                            d.fingerprints.join(", ")
                        ),
                    );
                }
                if uses_key(c) != uses_key(d) {
                    p.blocked.push(format!(
                        "bastion {name}: the file switches between password and key; \
                         run `mwsqlctl bastion rotate {name}` first"
                    ));
                }
            }
        }
    }
    for (name, d) in &desired.credentials {
        match current.credentials.get(name) {
            None => push(
                Action::AddCred(name.clone()),
                format!("+ credential {name}"),
            ),
            Some(c) if c.db_user != d.db_user => push(
                Action::SetCredUser(name.clone(), d.db_user.clone()),
                format!(
                    "~ credential {name}: db_user {} -> {}",
                    c.db_user, d.db_user
                ),
            ),
            Some(_) => {}
        }
    }
    for (name, d) in &desired.envs {
        let target = PolicyTarget::from(d.policy);
        match current.envs.get(name) {
            None => {
                push(Action::AddEnv(name.clone()), format!("+ env {name}"));
                // What env add does not take: timeouts.
                let (_, _, idle, query) = settings(d);
                let pool = PoolSettings::default();
                let patch = EnvPatch {
                    idle_timeout_secs: (idle != pool.idle_timeout_secs).then_some(idle),
                    query_timeout_secs: (query != pool.query_timeout_secs).then_some(query),
                    ..Default::default()
                };
                if !patch.is_empty() {
                    let what: Vec<String> = [
                        ("idle_timeout_secs", patch.idle_timeout_secs),
                        ("query_timeout_secs", patch.query_timeout_secs),
                    ]
                    .into_iter()
                    .filter_map(|(k, v)| v.map(|v| format!("{k} {v}")))
                    .collect();
                    push(
                        Action::SetEnv(name.clone(), patch),
                        format!("~ env {name}: {}", what.join(", ")),
                    );
                }
                if target != PolicyTarget::ReadOnly {
                    push(
                        Action::SetPolicy(name.clone(), target),
                        format!("~ env {name}: policy read-only -> {}", policy_text(target)),
                    );
                }
            }
            Some(c) => {
                if c.engine != d.engine {
                    p.blocked.push(format!(
                        "env {name}: the engine cannot change; remove the env and apply again"
                    ));
                    continue;
                }
                let (patch, what) = env_diff(c, d);
                if !patch.is_empty() {
                    push(
                        Action::SetEnv(name.clone(), patch),
                        format!("~ env {name}: {}", what.join(", ")),
                    );
                }
                let was = PolicyTarget::from(c.policy);
                if was != target {
                    push(
                        Action::SetPolicy(name.clone(), target),
                        format!(
                            "~ env {name}: policy {} -> {}",
                            policy_text(was),
                            policy_text(target)
                        ),
                    );
                }
            }
        }
    }
    p.changes = changes;
    let mut unmanaged = |kind: &str, names: Vec<&String>| {
        for n in names {
            p.unmanaged.push(format!("{kind} {n}"));
        }
    };
    unmanaged(
        "bastion",
        current
            .bastions
            .keys()
            .filter(|n| !desired.bastions.contains_key(*n))
            .collect(),
    );
    unmanaged(
        "credential",
        current
            .credentials
            .keys()
            .filter(|n| !desired.credentials.contains_key(*n))
            .collect(),
    );
    unmanaged(
        "env",
        current
            .envs
            .keys()
            .filter(|n| !desired.envs.contains_key(*n))
            .collect(),
    );
    Ok(p)
}

/// Backend port, pool size and the two timeouts, defaults filled in.
fn settings(e: &EnvSpec) -> (u16, u32, u32, u32) {
    let pool = PoolSettings::default();
    (
        e.backend_port.unwrap_or_else(|| e.engine.default_port()),
        e.max_pool.unwrap_or(pool.max_size),
        e.idle_timeout_secs.unwrap_or(pool.idle_timeout_secs),
        e.query_timeout_secs.unwrap_or(pool.query_timeout_secs),
    )
}

fn env_diff(c: &EnvSpec, d: &EnvSpec) -> (EnvPatch, Vec<String>) {
    let mut patch = EnvPatch::default();
    let mut what = Vec::new();
    let (c_port, c_pool, c_idle, c_query) = settings(c);
    let (d_port, d_pool, d_idle, d_query) = settings(d);
    if c.backend_host != d.backend_host {
        what.push(format!(
            "backend_host {} -> {}",
            c.backend_host, d.backend_host
        ));
        patch.backend_host = Some(d.backend_host.clone());
    }
    if c_port != d_port {
        what.push(format!("backend_port {c_port} -> {d_port}"));
        patch.backend_port = Some(d_port);
    }
    if c.database != d.database {
        what.push(format!(
            "database {} -> {}",
            c.database.as_deref().unwrap_or("-"),
            d.database.as_deref().unwrap_or("-")
        ));
        match &d.database {
            Some(db) => patch.database = Some(db.clone()),
            None => patch.clear_database = true,
        }
    }
    if c.bastion != d.bastion {
        what.push(format!(
            "bastion {} -> {}",
            c.bastion.as_deref().unwrap_or("-"),
            d.bastion.as_deref().unwrap_or("-")
        ));
        match &d.bastion {
            Some(b) => patch.bastion = Some(b.clone()),
            None => patch.clear_bastion = true,
        }
    }
    if c.credential != d.credential {
        what.push(format!("credential {} -> {}", c.credential, d.credential));
        patch.credential = Some(d.credential.clone());
    }
    if let (Some(cp), Some(dp)) = (c.listen_port, d.listen_port) {
        if cp != dp {
            what.push(format!("listen_port {cp} -> {dp}"));
            patch.listen_port = Some(dp);
        }
    }
    if c_pool != d_pool {
        what.push(format!("max_pool {c_pool} -> {d_pool}"));
        patch.max_pool = Some(d_pool);
    }
    if c_idle != d_idle {
        what.push(format!("idle_timeout_secs {c_idle} -> {d_idle}"));
        patch.idle_timeout_secs = Some(d_idle);
    }
    if c_query != d_query {
        what.push(format!("query_timeout_secs {c_query} -> {d_query}"));
        patch.query_timeout_secs = Some(d_query);
    }
    (patch, what)
}

pub fn policy_text(p: PolicyTarget) -> String {
    match p {
        PolicyTarget::ReadOnly => "read-only".into(),
        PolicyTarget::ReadWrite => "read-write".into(),
        PolicyTarget::Custom {
            allow_dml,
            allow_ddl,
            allow_admin,
        } => {
            let allowed: Vec<&str> = [
                ("dml", allow_dml),
                ("ddl", allow_ddl),
                ("admin", allow_admin),
            ]
            .into_iter()
            .filter_map(|(n, on)| on.then_some(n))
            .collect();
            if allowed.is_empty() {
                "custom(none)".into()
            } else {
                format!("custom({})", allowed.join(","))
            }
        }
    }
}

/// Reject a file apply would only half-apply: bad names, dangling references,
/// a new object with no secret source, a listen port used twice.
fn check_file(current: &Manifest, desired: &Manifest) -> Result<()> {
    for (name, b) in &desired.bastions {
        check_name("bastion", name)?;
        if b.fingerprints.is_empty() {
            bail!("bastion {name}: list its host-key fingerprints (apply does not trust on first use)");
        }
        match (&b.password, &b.key) {
            (Some(_), Some(_)) => bail!("bastion {name}: give a password or a key, not both"),
            (Some(_), None) if b.passphrase.is_some() => {
                bail!("bastion {name}: a passphrase goes with a key, not a password")
            }
            (None, None) if !current.bastions.contains_key(name) => {
                bail!("bastion {name}: a new bastion needs a password or a key")
            }
            _ => {}
        }
    }
    for (name, c) in &desired.credentials {
        check_name("credential", name)?;
        if c.password.is_none() && !current.credentials.contains_key(name) {
            bail!("credential {name}: a new credential needs a password");
        }
    }
    let mut ports: BTreeMap<u16, &str> = BTreeMap::new();
    for (name, e) in &desired.envs {
        check_name("env", name)?;
        let has_cred = desired.credentials.contains_key(&e.credential)
            || current.credentials.contains_key(&e.credential);
        if !has_cred {
            bail!(
                "env {name}: credential {:?} is neither in the file nor configured",
                e.credential
            );
        }
        if let Some(b) = &e.bastion {
            if !desired.bastions.contains_key(b) && !current.bastions.contains_key(b) {
                bail!("env {name}: bastion {b:?} is neither in the file nor configured");
            }
        }
        if e.engine == EngineKind::MsSql {
            bail!("env {name}: engine mssql is not supported");
        }
        if let Some(p) = e.listen_port {
            if let Some(other) = ports.insert(p, name) {
                bail!("envs {other} and {name} both use listen_port {p}");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Bastion, ClientAuth, Credential, Env, HostKeyFingerprint, Policy};
    use crate::secret::SecretStr;

    fn sample() -> Config {
        let mut cfg = Config::default();
        cfg.bastions.insert(
            "jump".into(),
            Bastion {
                host: "j.example".into(),
                port: 22,
                ssh_user: "t".into(),
                auth: BastionAuth::Password {
                    password: SecretStr::new("bastion-secret"),
                },
                pinned_host_keys: vec![HostKeyFingerprint {
                    algo: "ssh-ed25519".into(),
                    sha256_b64: "AAAA".into(),
                }],
            },
        );
        cfg.credentials.insert(
            "app".into(),
            Credential {
                backend_user: "app".into(),
                backend_password: SecretStr::new("db-secret"),
            },
        );
        cfg.envs.insert(
            "prod".into(),
            Env {
                backend_host: "db".into(),
                backend_port: 5432,
                default_database: Some("main".into()),
                bastion: Some("jump".into()),
                credential: "app".into(),
                policy: Policy::ReadOnly,
                client_auth: ClientAuth::PgCleartext { sha256: [7; 32] },
                listen_port: 6433,
                pool: PoolSettings::default(),
                engine: EngineKind::Postgres,
            },
        );
        cfg
    }

    #[test]
    fn export_holds_no_secret_and_plans_nothing() {
        let cfg = sample();
        let m = export(&cfg);
        let text = serde_json::to_string(&m).unwrap();
        for secret in ["bastion-secret", "db-secret"] {
            assert!(!text.contains(secret), "{text}");
        }
        assert!(text.contains("MW_CRED_APP_PASSWORD"), "{text}");
        let p = plan(&m, &m).unwrap();
        assert!(p.changes.is_empty() && p.blocked.is_empty(), "{p:?}");
    }

    #[test]
    fn literal_password_is_rejected() {
        let err = serde_json::from_str::<CredSpec>(r#"{"db_user":"u","password":"hunter2"}"#)
            .unwrap_err()
            .to_string();
        assert!(!err.contains("hunter2"), "{err}");
        assert!(err.contains("never the value"), "{err}");
        let ok: CredSpec =
            serde_json::from_str(r#"{"db_user":"u","password":{"env":"X"}}"#).unwrap();
        assert_eq!(ok.password, Some(SecretRef::Env("X".into())));
    }

    #[test]
    fn plan_orders_changes_and_gates_writes() {
        let current = export(&sample());
        let mut want = current.clone();
        let prod = want.envs.get_mut("prod").unwrap();
        prod.max_pool = Some(32);
        prod.database = None;
        prod.policy = PolicySpec::Named(PolicyName::ReadWrite);
        want.envs.insert(
            "new".into(),
            EnvSpec {
                listen_port: None,
                query_timeout_secs: Some(30),
                ..want.envs["prod"].clone()
            },
        );
        want.credentials.get_mut("app").unwrap().db_user = "app2".into();
        want.bastions.get_mut("jump").unwrap().fingerprints = vec!["ssh-rsa:BBBB".into()];

        let p = plan(&current, &want).unwrap();
        let actions: Vec<&Action> = p.changes.iter().map(|c| &c.action).collect();
        assert!(matches!(actions[0], Action::PinBastion(n) if n == "jump"));
        assert!(matches!(actions[1], Action::SetCredUser(n, u) if n == "app" && u == "app2"));
        assert!(matches!(actions[2], Action::AddEnv(n) if n == "new"));
        assert!(
            matches!(actions[3], Action::SetEnv(n, p) if n == "new" && p.query_timeout_secs == Some(30))
        );
        assert!(matches!(actions[4], Action::SetPolicy(n, PolicyTarget::ReadWrite) if n == "new"));
        match actions[5] {
            Action::SetEnv(n, patch) => {
                assert_eq!(n, "prod");
                assert_eq!(patch.max_pool, Some(32));
                assert!(patch.clear_database);
                assert_eq!(patch.listen_port, None);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(actions[6], Action::SetPolicy(n, _) if n == "prod"));
        assert!(p.allows_writes());
        assert!(p.replaces_pins(&current));
    }

    #[test]
    fn plan_blocks_what_it_cannot_do_and_lists_unmanaged() {
        let current = export(&sample());
        let mut want = current.clone();
        want.envs.get_mut("prod").unwrap().engine = EngineKind::MySql;
        let b = want.bastions.get_mut("jump").unwrap();
        b.password = None;
        b.key = Some(SecretRef::File("/k".into()));
        want.credentials.clear();
        want.envs.get_mut("prod").unwrap().credential = "app".into();
        let p = plan(&current, &want).unwrap();
        assert_eq!(p.blocked.len(), 2, "{:?}", p.blocked);
        assert_eq!(p.unmanaged, vec!["credential app".to_string()]);
    }

    #[test]
    fn file_errors_are_caught_before_any_change() {
        let current = Manifest::default();
        let mut want = export(&sample());
        want.credentials.get_mut("app").unwrap().password = None;
        let err = plan(&current, &want).unwrap_err().to_string();
        assert!(err.contains("needs a password"), "{err}");

        let mut want = export(&sample());
        want.envs.get_mut("prod").unwrap().credential = "nope".into();
        assert!(plan(&current, &want).is_err());

        let mut want = export(&sample());
        want.bastions.get_mut("jump").unwrap().fingerprints.clear();
        assert!(plan(&current, &want).is_err());
    }
}
