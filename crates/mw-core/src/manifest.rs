//! The config file `mwsqlctl export` writes and `apply` reads. It holds no
//! secret: a password or key is a reference to an environment variable or a
//! file, read by the CLI at apply time, and client tokens are never in it.
//! The sealed config stays the only state; this is input and a review aid.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

use crate::config::{
    parse_fingerprints, BastionAuth, Config, EngineKind, HostKeyFingerprint, PoolSettings,
};
use crate::mutate::{check_name, check_not_blank, BastionPatch, EnvPatch, PolicyTarget};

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
            Any::Ref(Tagged::Env(v)) if is_var_name(&v) => Ok(SecretRef::Env(v)),
            // Not echoed: a value typed where the variable name goes.
            Any::Ref(Tagged::Env(_)) => Err(serde::de::Error::custom(
                "env = names a variable (letters, digits and _), never the value itself",
            )),
            Any::Ref(Tagged::File(p)) => Ok(SecretRef::File(p)),
            Any::Other(_) => Err(serde::de::Error::custom(
                "a secret is { env = \"VAR\" } or { file = \"path\" }, never the value itself",
            )),
        }
    }
}

fn is_var_name(v: &str) -> bool {
    let mut c = v.chars();
    c.next()
        .is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
        && c.all(|c| c.is_ascii_alphanumeric() || c == '_')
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_on_release: Option<bool>,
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

/// The variable prefix `export` names for each object's secrets:
/// `MW_BASTION_PROD_DB` for `prod-db`. Names that fold to the same prefix
/// (`prod-db`, `prod.db`) get `_2`, `_3`, so no two objects share a secret.
fn var_prefixes<'a>(
    kind: &str,
    names: impl Iterator<Item = &'a String>,
) -> BTreeMap<String, String> {
    let mut used = std::collections::BTreeSet::new();
    let mut out = BTreeMap::new();
    for name in names {
        let folded: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect();
        let base = format!("MW_{kind}_{folded}");
        let mut prefix = base.clone();
        let mut n = 2;
        while !used.insert(prefix.clone()) {
            prefix = format!("{base}_{n}");
            n += 1;
        }
        out.insert(name.clone(), prefix);
    }
    out
}

/// The config as a file: every setting spelled out, each secret replaced by
/// a reference to a variable the operator sets before `apply`.
pub fn export(cfg: &Config) -> Manifest {
    let bastion_vars = var_prefixes("BASTION", cfg.bastions.keys());
    let cred_vars = var_prefixes("CRED", cfg.credentials.keys());
    let bastions = cfg
        .bastions
        .iter()
        .map(|(name, b)| {
            let var = |what| Some(SecretRef::Env(format!("{}_{what}", bastion_vars[name])));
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
                password: Some(SecretRef::Env(format!("{}_PASSWORD", cred_vars[name]))),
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
                reset_on_release: (e.engine == EngineKind::MySql)
                    .then_some(e.pool.reset_on_release),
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
    PinBastion(String, Vec<HostKeyFingerprint>),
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
        self.changes.iter().any(|c| {
            let n = match &c.action {
                Action::PinBastion(n, _) => n,
                Action::SetBastion(n, p) if p.fingerprints.is_some() => n,
                _ => return false,
            };
            current
                .bastions
                .get(n)
                .is_some_and(|b| !b.fingerprints.is_empty())
        })
    }
}

/// Compared by hash, in any accepted spelling; the algorithm is only a label.
fn same_pins(a: &[HostKeyFingerprint], b: &[HostKeyFingerprint]) -> bool {
    let set = |v: &[HostKeyFingerprint]| -> std::collections::BTreeSet<String> {
        v.iter().map(|f| f.sha256_b64.clone()).collect()
    };
    set(a) == set(b)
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
                // A pin stored before 0.6 checked them may not parse; an
                // unchanged list is left alone.
                let same_text = c.fingerprints == d.fingerprints;
                let c_pins = if same_text {
                    Vec::new()
                } else {
                    parse_fingerprints(&c.fingerprints).map_err(|e| {
                        anyhow::anyhow!(
                            "bastion {name}: a configured host key does not parse ({e}); \
                         re-pin it with `mwsqlctl bastion pin {} --fingerprint <key> --replace`",
                            crate::mutate::paste_safe(name, "<bastion>")
                        )
                    })?
                };
                let d_pins = if same_text {
                    Vec::new()
                } else {
                    parse_fingerprints(&d.fingerprints)?
                };
                // A file may leave an unpinned (pre-0.6) bastion unpinned,
                // but never unpins one.
                let repin = !d_pins.is_empty() && !same_pins(&c_pins, &d_pins);
                if d_pins.is_empty() && !c_pins.is_empty() {
                    p.blocked.push(format!(
                        "bastion {name}: the file lists no host keys; apply never removes pins"
                    ));
                }
                if repin {
                    what.push(format!(
                        "host keys [{}] -> [{}]",
                        c.fingerprints.join(", "),
                        d.fingerprints.join(", ")
                    ));
                }
                if repin && what.len() == 1 {
                    push(
                        Action::PinBastion(name.clone(), d_pins),
                        format!("~ bastion {name}: {}", what.join(", ")),
                    );
                } else if !what.is_empty() {
                    // One request, so a moved bastion is dialed with its new keys.
                    patch.fingerprints = repin.then_some(d_pins);
                    push(
                        Action::SetBastion(name.clone(), patch),
                        format!("~ bastion {name}: {}", what.join(", ")),
                    );
                }
                // A file that omits the secret keeps whichever kind is there.
                let switches = (d.password.is_some() && c.key.is_some())
                    || (d.key.is_some() && c.password.is_some());
                if switches {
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
    let rank = env_order(current, desired)?;
    changes.sort_by_key(|c| match &c.action {
        Action::AddEnv(n) | Action::SetEnv(n, _) | Action::SetPolicy(n, _) => rank[n.as_str()],
        _ => 0,
    });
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

/// The order the file's envs change in, from 1: an env taking a listen port
/// another env gives up goes after it. A new env with no listen_port takes
/// the next free port, so it goes last, after every port the file names.
fn env_order<'a>(current: &Manifest, desired: &'a Manifest) -> Result<BTreeMap<&'a str, usize>> {
    let held = |n: &str| current.envs.get(n).and_then(|c| c.listen_port);
    let mut waits: BTreeMap<&str, Option<&str>> = desired
        .envs
        .iter()
        .map(|(n, e)| {
            let takes = e.listen_port.filter(|p| Some(*p) != held(n));
            let from = takes.and_then(|p| {
                desired
                    .envs
                    .keys()
                    .find(|o| *o != n && held(o) == Some(p))
                    .map(String::as_str)
            });
            (n.as_str(), from)
        })
        .collect();
    let mut rank = BTreeMap::new();
    loop {
        let ready: Vec<&str> = waits
            .iter()
            .filter(|(_, from)| from.is_none_or(|f| rank.contains_key(f)))
            .map(|(n, _)| *n)
            .collect();
        if ready.is_empty() {
            break;
        }
        for n in ready {
            waits.remove(n);
            let auto = desired.envs[n].listen_port.is_none() && !current.envs.contains_key(n);
            let last = if auto { desired.envs.len() } else { 0 };
            rank.insert(n, rank.len() + 1 + last);
        }
    }
    if !waits.is_empty() {
        let names: Vec<&str> = waits.into_keys().collect();
        bail!(
            "envs {} trade listen ports, which apply cannot do in one run: move one to an unused port, apply, then apply this file",
            names.join(", ")
        );
    }
    Ok(rank)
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
    let (c_reset, d_reset) = (
        c.reset_on_release.unwrap_or(false),
        d.reset_on_release.unwrap_or(false),
    );
    if c_reset != d_reset {
        what.push(format!("reset_on_release {c_reset} -> {d_reset}"));
        patch.reset_on_release = Some(d_reset);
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

/// Reject a file apply would only half-apply: bad names or values, dangling
/// references, a new object with no secret source, a listen port taken.
/// Names are checked only for new objects, so an export from before a naming
/// rule still applies.
fn check_file(current: &Manifest, desired: &Manifest) -> Result<()> {
    for (name, b) in &desired.bastions {
        let new = !current.bastions.contains_key(name);
        if new {
            check_name("bastion", name)?;
        }
        // What a configured object already holds was accepted when it was
        // set; only new or changed values meet today's rules.
        let was = current.bastions.get(name);
        if was.is_none_or(|c| c.fingerprints != b.fingerprints) {
            parse_fingerprints(&b.fingerprints)
                .map_err(|e| anyhow::anyhow!("bastion {name}: {e}"))?;
        }
        if new && b.fingerprints.is_empty() {
            bail!("bastion {name}: list its host-key fingerprints (apply does not trust on first use)");
        }
        if was.is_none_or(|c| c.host != b.host) {
            check_not_blank(&format!("bastion {name}: host"), Some(&b.host))?;
        }
        if was.is_none_or(|c| c.ssh_user != b.ssh_user) {
            check_not_blank(&format!("bastion {name}: ssh_user"), Some(&b.ssh_user))?;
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
        let new = !current.credentials.contains_key(name);
        if new {
            check_name("credential", name)?;
        }
        if c.password.is_none() && new {
            bail!("credential {name}: a new credential needs a password");
        }
        if current
            .credentials
            .get(name)
            .is_none_or(|w| w.db_user != c.db_user)
        {
            check_not_blank(&format!("credential {name}: db_user"), Some(&c.db_user))?;
        }
    }
    // Ports held by envs the file leaves alone are taken too.
    let mut ports: BTreeMap<u16, &str> = current
        .envs
        .iter()
        .filter(|(n, _)| !desired.envs.contains_key(*n))
        .filter_map(|(n, e)| Some((e.listen_port?, n.as_str())))
        .collect();
    // An existing env with no listen_port in the file keeps the one it has.
    let port_of = |name: &str, e: &EnvSpec| {
        e.listen_port
            .or_else(|| current.envs.get(name).and_then(|c| c.listen_port))
    };
    for (name, e) in &desired.envs {
        if !current.envs.contains_key(name) {
            check_name("env", name)?;
        }
        let was = current.envs.get(name);
        if was.is_none_or(|c| c.backend_host != e.backend_host) {
            check_not_blank(&format!("env {name}: backend_host"), Some(&e.backend_host))?;
        }
        if was.is_none_or(|c| c.database != e.database) {
            check_not_blank(&format!("env {name}: database"), e.database.as_deref())?;
        }
        if e.max_pool == Some(0) {
            bail!("env {name}: max_pool must be at least 1");
        }
        if e.reset_on_release.is_some() && e.engine != EngineKind::MySql {
            bail!("env {name}: reset_on_release applies to mysql envs only");
        }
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
        if let Some(p) = port_of(name, e) {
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

    /// Two valid SHA-256 pins (43 base64 characters, no padding).
    const PIN_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const PIN_B: &str = "QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ";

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
                    sha256_b64: PIN_A.into(),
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
                client_auths: Default::default(),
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
        want.bastions.get_mut("jump").unwrap().fingerprints = vec![format!("ssh-rsa:{PIN_B}")];

        let p = plan(&current, &want).unwrap();
        let actions: Vec<&Action> = p.changes.iter().map(|c| &c.action).collect();
        assert!(
            matches!(actions[0], Action::PinBastion(n, f) if n == "jump" && f[0].sha256_b64 == PIN_B)
        );
        assert!(matches!(actions[1], Action::SetCredUser(n, u) if n == "app" && u == "app2"));
        match actions[2] {
            Action::SetEnv(n, patch) => {
                assert_eq!(n, "prod");
                assert_eq!(patch.max_pool, Some(32));
                assert!(patch.clear_database);
                assert_eq!(patch.listen_port, None);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(actions[3], Action::SetPolicy(n, _) if n == "prod"));
        // A new env with no port goes last, after every port the file names.
        assert!(matches!(actions[4], Action::AddEnv(n) if n == "new"));
        assert!(
            matches!(actions[5], Action::SetEnv(n, p) if n == "new" && p.query_timeout_secs == Some(30))
        );
        assert!(matches!(actions[6], Action::SetPolicy(n, PolicyTarget::ReadWrite) if n == "new"));
        assert!(p.allows_writes());
        assert!(p.replaces_pins(&current));
    }

    /// Absent means off. A new env gets it from `env add`, not a later set.
    #[test]
    fn reset_on_release_round_trips_and_plans() {
        let mut cfg = sample();
        assert_eq!(export(&cfg).envs["prod"].reset_on_release, None, "postgres");
        let mut pg = export(&cfg);
        pg.envs.get_mut("prod").unwrap().reset_on_release = Some(false);
        let err = plan(&export(&cfg), &pg).unwrap_err().to_string();
        assert!(err.contains("mysql envs only"), "{err}");

        let prod = cfg.envs.get_mut("prod").unwrap();
        prod.engine = EngineKind::MySql;
        prod.pool.reset_on_release = true;
        let current = export(&cfg);
        assert_eq!(current.envs["prod"].reset_on_release, Some(true));

        let mut want = current.clone();
        want.envs.get_mut("prod").unwrap().reset_on_release = None;
        want.envs.insert(
            "new".into(),
            EnvSpec {
                listen_port: None,
                reset_on_release: Some(true),
                ..want.envs["prod"].clone()
            },
        );
        let p = plan(&current, &want).unwrap();
        let actions: Vec<&Action> = p.changes.iter().map(|c| &c.action).collect();
        assert!(
            matches!(actions[0], Action::SetEnv(n, patch) if n == "prod" && patch.reset_on_release == Some(false)),
            "{actions:?}"
        );
        assert!(matches!(actions[1], Action::AddEnv(n) if n == "new"));
        assert_eq!(actions.len(), 2, "{actions:?}");

        let mut same = current.clone();
        same.envs.get_mut("prod").unwrap().reset_on_release = Some(true);
        assert!(plan(&current, &same).unwrap().changes.is_empty());
    }

    #[test]
    fn a_moved_bastion_gets_its_new_pins_in_the_same_change() {
        let current = export(&sample());
        let mut want = current.clone();
        let b = want.bastions.get_mut("jump").unwrap();
        b.host = "j2.example".into();
        b.fingerprints = vec![format!("ssh-ed25519:{PIN_B}")];
        let p = plan(&current, &want).unwrap();
        assert_eq!(p.changes.len(), 1, "{:?}", p.changes);
        match &p.changes[0].action {
            Action::SetBastion(n, patch) => {
                assert_eq!(n, "jump");
                assert_eq!(patch.host.as_deref(), Some("j2.example"));
                assert_eq!(patch.fingerprints.as_ref().unwrap()[0].sha256_b64, PIN_B);
            }
            other => panic!("{other:?}"),
        }
        assert!(p.replaces_pins(&current));
    }

    #[test]
    fn pins_compare_by_hash_in_any_spelling() {
        let current = export(&sample());
        let mut want = current.clone();
        want.bastions.get_mut("jump").unwrap().fingerprints =
            vec![format!("256 SHA256:{PIN_A} j.example (ED25519)")];
        let p = plan(&current, &want).unwrap();
        assert!(p.changes.is_empty(), "{:?}", p.changes);
    }

    #[test]
    fn omitted_secrets_and_legacy_objects_plan_nothing() {
        let mut cfg = sample();
        // A key bastion, an unpinned bastion and a name from before the rules.
        let jump = cfg.bastions.get_mut("jump").unwrap();
        jump.auth = BastionAuth::Key {
            private_key_pem: crate::secret::SecretBytes::new(b"k".to_vec()),
            passphrase: None,
        };
        let mut old = jump.clone();
        old.pinned_host_keys.clear();
        cfg.bastions.insert("_old".into(), old);
        let current = export(&cfg);
        let mut want = current.clone();
        for b in want.bastions.values_mut() {
            b.key = None;
        }
        want.credentials.get_mut("app").unwrap().password = None;
        let p = plan(&current, &want).unwrap();
        assert!(p.changes.is_empty() && p.blocked.is_empty(), "{p:?}");

        // Unpinning a pinned bastion is refused, not applied.
        want.bastions.get_mut("jump").unwrap().fingerprints.clear();
        assert_eq!(plan(&current, &want).unwrap().blocked.len(), 1);
    }

    #[test]
    fn unchanged_values_from_before_the_rules_plan_nothing() {
        let mut current = export(&sample());
        current.bastions.get_mut("jump").unwrap().fingerprints = vec!["ssh-ed25519:x".into()];
        current.credentials.get_mut("app").unwrap().db_user = "app ".into();
        let prod = current.envs.get_mut("prod").unwrap();
        prod.database = Some(" main".into());
        prod.backend_host = "db ".into();
        let p = plan(&current, &current.clone()).unwrap();
        assert!(p.changes.is_empty() && p.blocked.is_empty(), "{p:?}");
        // A changed value meets the rules.
        let mut want = current.clone();
        want.envs.get_mut("prod").unwrap().database = Some("other ".into());
        assert!(plan(&current, &want).is_err());
    }

    #[test]
    fn a_port_given_up_is_taken_after_and_a_swap_is_refused() {
        let current = export(&sample());
        let mut want = current.clone();
        // "a-new" sorts first but takes the port "prod" gives up.
        let mut new = want.envs["prod"].clone();
        new.listen_port = Some(6433);
        want.envs.insert("a-new".into(), new);
        want.envs.get_mut("prod").unwrap().listen_port = Some(6440);
        let order: Vec<String> = plan(&current, &want)
            .unwrap()
            .changes
            .into_iter()
            .map(|c| c.summary)
            .collect();
        assert!(order[0].starts_with("~ env prod: listen_port"), "{order:?}");
        assert_eq!(order[1], "+ env a-new");

        let mut cfg = sample();
        let mut other = cfg.envs["prod"].clone();
        other.listen_port = 6434;
        cfg.envs.insert("qa".into(), other);
        let current = export(&cfg);
        let mut want = current.clone();
        want.envs.get_mut("prod").unwrap().listen_port = Some(6434);
        want.envs.get_mut("qa").unwrap().listen_port = Some(6433);
        let err = plan(&current, &want).unwrap_err().to_string();
        assert!(err.contains("prod, qa trade listen ports"), "{err}");
    }

    #[test]
    fn an_unparsable_configured_pin_names_the_bastion() {
        let mut current = export(&sample());
        current.bastions.get_mut("jump").unwrap().fingerprints = vec!["ssh-ed25519:x".into()];
        let err = plan(&current, &export(&sample())).unwrap_err().to_string();
        assert!(
            err.contains("bastion jump") && err.contains("--fingerprint"),
            "{err}"
        );
    }

    #[test]
    fn folded_names_get_distinct_variables() {
        let mut cfg = sample();
        let app = cfg.credentials["app"].clone();
        for n in ["prod-ro", "prod.ro", "prod_ro"] {
            cfg.credentials.insert(n.into(), app.clone());
        }
        let m = export(&cfg);
        let vars: std::collections::BTreeSet<_> = m
            .credentials
            .values()
            .map(|c| format!("{:?}", c.password))
            .collect();
        assert_eq!(vars.len(), m.credentials.len(), "{vars:?}");
    }

    #[test]
    fn a_value_in_env_is_rejected_unechoed() {
        let err =
            serde_json::from_str::<CredSpec>(r#"{"db_user":"u","password":{"env":"hunter 2!"}}"#)
                .unwrap_err()
                .to_string();
        assert!(!err.contains("hunter"), "{err}");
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

        type Edit = fn(&mut Manifest);
        let cases: [(Edit, &str); 3] = [
            (
                |m: &mut Manifest| m.envs.get_mut("prod").unwrap().max_pool = Some(0),
                "max_pool",
            ),
            (
                |m: &mut Manifest| m.envs.get_mut("prod").unwrap().backend_host = " db".into(),
                "whitespace",
            ),
            (
                |m: &mut Manifest| {
                    m.bastions.get_mut("jump").unwrap().fingerprints = vec!["x".into()]
                },
                "fingerprint",
            ),
        ];
        for (bad, why) in cases {
            let mut want = export(&sample());
            bad(&mut want);
            let err = plan(&current, &want).unwrap_err().to_string();
            assert!(err.contains(why), "{err}");
        }

        // A port an env outside the file holds is taken.
        let mut current = export(&sample());
        current
            .envs
            .insert("other".into(), current.envs["prod"].clone());
        let mut want = export(&sample());
        want.envs.get_mut("prod").unwrap().listen_port = Some(6433);
        current.envs.get_mut("prod").unwrap().listen_port = Some(7000);
        let err = plan(&current, &want).unwrap_err().to_string();
        assert!(err.contains("6433"), "{err}");

        // An env the file lists without a port keeps its own, so it is taken.
        let current = export(&sample());
        let mut want = current.clone();
        want.envs.get_mut("prod").unwrap().listen_port = None;
        let mut new = want.envs["prod"].clone();
        new.listen_port = Some(6433);
        want.envs.insert("new".into(), new);
        let err = plan(&current, &want).unwrap_err().to_string();
        assert!(err.contains("6433"), "{err}");
    }
}
