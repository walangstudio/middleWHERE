//! Normalized config schema. Bastions, credentials, and envs are independent
//! tables referenced by name. The whole Config is serialized with serde +
//! ciborium and AEAD-sealed by [`crate::seal`]; nothing here is intended to
//! touch disk in cleartext.

use std::collections::BTreeMap;

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};

use crate::secret::{SecretBytes, SecretStr};

pub const CURRENT_SCHEMA_VERSION: u32 = 3;

/// Labelled client tokens an env may have besides its unnamed one.
pub const MAX_CLIENT_LABELS: usize = 16;

/// Backend database engine for an env. Selects the front-side wire protocol,
/// the backend driver, and the firewall dialect. `MySql` is the default so
/// schema-v1 sealed configs (which predate this field) deserialize unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum EngineKind {
    #[default]
    MySql,
    Postgres,
    MsSql,
}

impl EngineKind {
    /// Conventional default backend port for this engine.
    pub fn default_port(self) -> u16 {
        match self {
            EngineKind::MySql => 3306,
            EngineKind::Postgres => 5432,
            EngineKind::MsSql => 1433,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub schema_version: u32,
    pub bastions: BTreeMap<String, Bastion>,
    pub credentials: BTreeMap<String, Credential>,
    pub envs: BTreeMap<String, Env>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            bastions: BTreeMap::new(),
            credentials: BTreeMap::new(),
            envs: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bastion {
    pub host: String,
    pub port: u16,
    pub ssh_user: String,
    pub auth: BastionAuth,
    pub pinned_host_keys: Vec<HostKeyFingerprint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BastionAuth {
    Password {
        password: SecretStr,
    },
    Key {
        private_key_pem: SecretBytes,
        passphrase: Option<SecretStr>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostKeyFingerprint {
    pub algo: String,
    pub sha256_b64: String,
}

/// Parse every `--fingerprint`, dropping repeats of the same key. A bastion
/// presents one key per algorithm, so several pins are normal.
pub fn parse_fingerprints(fingerprints: &[String]) -> Result<Vec<HostKeyFingerprint>> {
    let mut out: Vec<HostKeyFingerprint> = Vec::new();
    for s in fingerprints {
        let fp = parse_fingerprint(s)?;
        if !out.iter().any(|p| p.sha256_b64 == fp.sha256_b64) {
            out.push(fp);
        }
    }
    Ok(out)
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credential {
    pub backend_user: String,
    pub backend_password: SecretStr,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Env {
    pub backend_host: String,
    pub backend_port: u16,
    pub default_database: Option<String>,
    pub bastion: Option<String>,
    pub credential: String,
    pub policy: Policy,
    pub client_auth: ClientAuth,
    pub listen_port: u16,
    pub pool: PoolSettings,
    #[serde(default)]
    pub engine: EngineKind,
    /// One token per client label (`grant --to`), besides `client_auth`.
    #[serde(default)]
    pub client_auths: BTreeMap<String, ClientAuth>,
}

impl Env {
    /// The tokens this env's listener accepts.
    pub fn auth_set(&self) -> AuthSet {
        AuthSet {
            unnamed: self.client_auth.clone(),
            labelled: self.client_auths.clone(),
        }
    }
}

/// An env's unnamed token plus its labelled ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSet {
    pub unnamed: ClientAuth,
    pub labelled: BTreeMap<String, ClientAuth>,
}

impl From<&ClientAuth> for AuthSet {
    fn from(a: &ClientAuth) -> Self {
        Self {
            unnamed: a.clone(),
            labelled: BTreeMap::new(),
        }
    }
}

impl AuthSet {
    /// The token `check` accepts: `Some(None)` for the unnamed one,
    /// `Some(Some(label))` for a labelled one. Always runs `check` on
    /// `1 + MAX_CLIENT_LABELS` slots (the rest padded with the unnamed token,
    /// results ignored), so the time taken says nothing about which token
    /// matched or how many there are.
    pub fn find(&self, check: impl Fn(&ClientAuth) -> bool) -> Option<Option<String>> {
        let mut found = None;
        let slots = std::iter::once((None, &self.unnamed))
            .chain(self.labelled.iter().map(|(l, a)| (Some(l), a)))
            .map(|(l, a)| (l, a, true))
            .chain(std::iter::repeat((None, &self.unnamed, false)))
            .take(1 + MAX_CLIENT_LABELS);
        for (label, auth, real) in slots {
            if check(auth) & real && found.is_none() {
                found = Some(label.cloned());
            }
        }
        found
    }

    /// The token `client` matched at login is still this set's: not revoked,
    /// re-granted or rotated since.
    pub fn still_has(&self, client: Option<&str>, matched: &ClientAuth) -> bool {
        match client {
            None => &self.unnamed == matched,
            Some(l) => self.labelled.get(l) == Some(matched),
        }
    }

    pub fn get(&self, client: Option<&str>) -> Option<&ClientAuth> {
        match client {
            None => Some(&self.unnamed),
            Some(l) => self.labelled.get(l),
        }
    }
}

/// How a client authenticates to the proxy on this env's listener. The proxy
/// stores whatever material the chosen auth plugin needs to verify a client
/// response server-side — never the token itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClientAuth {
    /// `mysql_native_password`: stores SHA1(SHA1(token)).
    NativePassword {
        #[serde(with = "serde_arr20")]
        double_sha1: [u8; 20],
    },
    /// Postgres cleartext-password-over-loopback: stores SHA-256(token). The
    /// proxy requests `AuthenticationCleartextPassword`, then verifies the
    /// `PasswordMessage` against this hash without ever holding the token.
    PgCleartext {
        #[serde(with = "serde_arr32")]
        sha256: [u8; 32],
    },
}

mod serde_arr20 {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 20], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 20], D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = [u8; 20];
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("20 raw bytes")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<[u8; 20], E> {
                v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
            }
            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<[u8; 20], E> {
                self.visit_bytes(&v)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<[u8; 20], A::Error> {
                let mut out = [0u8; 20];
                for slot in out.iter_mut() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(20, &self))?;
                }
                Ok(out)
            }
        }
        d.deserialize_byte_buf(V)
    }
}

mod serde_arr32 {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = [u8; 32];
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("32 raw bytes")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<[u8; 32], E> {
                v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
            }
            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<[u8; 32], E> {
                self.visit_bytes(&v)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<[u8; 32], A::Error> {
                let mut out = [0u8; 32];
                for slot in out.iter_mut() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(32, &self))?;
                }
                Ok(out)
            }
        }
        d.deserialize_byte_buf(V)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[derive(Default)]
pub enum Policy {
    #[default]
    ReadOnly,
    ReadWrite,
    Custom {
        allow_dml: bool,
        allow_ddl: bool,
        allow_admin: bool,
    },
}

impl Policy {
    /// (dml, ddl, admin)
    pub fn allowed(&self) -> (bool, bool, bool) {
        match self {
            Policy::ReadOnly => (false, false, false),
            Policy::ReadWrite => (true, false, false),
            Policy::Custom {
                allow_dml,
                allow_ddl,
                allow_admin,
            } => (*allow_dml, *allow_ddl, *allow_admin),
        }
    }

    /// Allows no write of any kind.
    pub fn is_read_only(&self) -> bool {
        self.allowed() == (false, false, false)
    }

    /// Whether `next` denies something this policy allows.
    pub fn is_tightened_by(&self, next: &Policy) -> bool {
        let (a, b) = (self.allowed(), next.allowed());
        (a.0 && !b.0) || (a.1 && !b.1) || (a.2 && !b.2)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolSettings {
    pub max_size: u32,
    pub idle_timeout_secs: u32,
    /// Cancel a statement on the backend after this long (0 = never).
    #[serde(default)]
    pub query_timeout_secs: u32,
    /// MySQL: reset every session's connection before the next session.
    /// Off, a session that only read or picked a database hands it back
    /// unreset, and some session state can carry over; see the CHANGELOG for
    /// 0.6.2 and 0.6.3.
    #[serde(default)]
    pub reset_on_release: bool,
}

impl Default for PoolSettings {
    fn default() -> Self {
        Self {
            max_size: 16,
            idle_timeout_secs: 300,
            query_timeout_secs: 0,
            reset_on_release: false,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("unknown bastion ref {0:?}")]
    UnknownBastion(String),
    #[error("unknown credential ref {0:?}")]
    UnknownCredential(String),
    #[error("duplicate listen port {0} (envs {1:?} and {2:?})")]
    DuplicateListenPort(u16, String, String),
    #[error("schema version {0} not supported (this build expects {expected})", expected = CURRENT_SCHEMA_VERSION)]
    UnsupportedSchema(u32),
    #[error("env {0:?}: client_auth kind does not match engine {1:?}")]
    EngineAuthMismatch(String, EngineKind),
    #[error("env {0:?}: bad client labels (at most 16, each [a-z0-9_-], 1 to 32 long)")]
    BadClientLabels(String),
    #[error("config migration failed: {0}")]
    Migrate(String),
}

impl Config {
    /// Verify every env's bastion/credential ref resolves, every listen port is
    /// unique, and the schema version matches. Does NOT verify network
    /// reachability.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != CURRENT_SCHEMA_VERSION {
            return Err(ConfigError::UnsupportedSchema(self.schema_version));
        }
        let mut seen_ports: BTreeMap<u16, &str> = BTreeMap::new();
        for (env_name, env) in &self.envs {
            if let Some(b) = &env.bastion {
                if !self.bastions.contains_key(b) {
                    return Err(ConfigError::UnknownBastion(b.clone()));
                }
            }
            if !self.credentials.contains_key(&env.credential) {
                return Err(ConfigError::UnknownCredential(env.credential.clone()));
            }
            let auth_ok = |auth: &ClientAuth| match (env.engine, auth) {
                (EngineKind::MySql, ClientAuth::NativePassword { .. }) => true,
                (EngineKind::Postgres, ClientAuth::PgCleartext { .. }) => true,
                // MsSql is a stub: the daemon refuses it at bind, so any
                // placeholder auth is tolerated here rather than blocking
                // config creation.
                (EngineKind::MsSql, _) => true,
                _ => false,
            };
            if env.client_auths.len() > MAX_CLIENT_LABELS
                || !env.client_auths.keys().all(|l| is_client_label(l))
            {
                return Err(ConfigError::BadClientLabels(env_name.clone()));
            }
            if !(auth_ok(&env.client_auth) && env.client_auths.values().all(auth_ok)) {
                return Err(ConfigError::EngineAuthMismatch(
                    env_name.clone(),
                    env.engine,
                ));
            }
            if let Some(prev) = seen_ports.insert(env.listen_port, env_name.as_str()) {
                return Err(ConfigError::DuplicateListenPort(
                    env.listen_port,
                    prev.to_string(),
                    env_name.clone(),
                ));
            }
        }
        Ok(())
    }
}

/// A `grant --to` label: lowercase letters, digits, `_` and `-`, 1 to 32 long.
pub fn is_client_label(l: &str) -> bool {
    (1..=32).contains(&l.len())
        && l.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-".contains(&c))
}

fn schema_version_of(v: &ciborium::Value) -> Option<u32> {
    let map = v.as_map()?;
    for (k, val) in map {
        if k.as_text() == Some("schema_version") {
            let n: i128 = val.as_integer()?.into();
            return u32::try_from(n).ok();
        }
    }
    None
}

fn set_schema_version(v: &mut ciborium::Value, ver: u32) {
    if let ciborium::Value::Map(map) = v {
        for (k, val) in map.iter_mut() {
            if k.as_text() == Some("schema_version") {
                *val = ciborium::Value::Integer(ver.into());
                return;
            }
        }
        map.push((
            ciborium::Value::Text("schema_version".into()),
            ciborium::Value::Integer(ver.into()),
        ));
    }
}

/// Decrypted-plaintext migration. Older sealed configs (schema v1) predate the
/// per-env `engine` field; the field materializes via `#[serde(default)]` on
/// the typed deserialize below, so the only structural change is bumping
/// `schema_version` so [`Config::validate`]'s equality gate passes. Newer
/// schemas than this build are rejected.
pub fn migrate(mut v: ciborium::Value) -> Result<Config, ConfigError> {
    let sv = schema_version_of(&v).unwrap_or(1);
    match sv {
        // v1 lacks `engine`, v2 lacks `client_auths`: both default.
        1 | 2 => set_schema_version(&mut v, CURRENT_SCHEMA_VERSION),
        n if n == CURRENT_SCHEMA_VERSION => {}
        other => return Err(ConfigError::UnsupportedSchema(other)),
    }
    v.deserialized::<Config>()
        .map_err(|e| ConfigError::Migrate(e.to_string()))
}

#[cfg(test)]
mod migrate_tests {
    use super::*;
    use crate::secret::SecretStr;

    fn one_env_config() -> Config {
        let mut cfg = Config::default();
        cfg.credentials.insert(
            "c".into(),
            Credential {
                backend_user: "u".into(),
                backend_password: SecretStr::new("pw"),
            },
        );
        cfg.envs.insert(
            "e".into(),
            Env {
                backend_host: "h".into(),
                backend_port: 3306,
                default_database: None,
                bastion: None,
                credential: "c".into(),
                policy: Policy::ReadOnly,
                client_auth: ClientAuth::NativePassword {
                    double_sha1: [0; 20],
                },
                listen_port: 6033,
                pool: PoolSettings::default(),
                engine: EngineKind::MySql,
                client_auths: Default::default(),
            },
        );
        cfg
    }

    /// R6: a schema-v1 plaintext (no `engine` key on any env, schema_version=1)
    /// must migrate to v2 with every env defaulting to `MySql` via
    /// `#[serde(default)]`. Falsifies the ciborium-honors-serde-default risk.
    #[test]
    fn v1_blob_without_engine_migrates_to_mysql() {
        let cfg = one_env_config();
        let mut v = ciborium::Value::serialized(&cfg).unwrap();

        // Simulate a genuine v1 blob: strip the `engine` key from every env
        // and stamp schema_version back to 1.
        if let ciborium::Value::Map(top) = &mut v {
            for (k, val) in top.iter_mut() {
                if k.as_text() == Some("envs") {
                    if let ciborium::Value::Map(envs) = val {
                        for (_, envv) in envs.iter_mut() {
                            if let ciborium::Value::Map(em) = envv {
                                em.retain(|(ek, _)| ek.as_text() != Some("engine"));
                            }
                        }
                    }
                }
            }
        }
        set_schema_version(&mut v, 1);
        assert_eq!(schema_version_of(&v), Some(1));

        let migrated = migrate(v).expect("v1 migrates");
        assert_eq!(migrated.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(migrated.envs["e"].engine, EngineKind::MySql);
        migrated.validate().expect("migrated config validates");
    }

    #[test]
    fn current_blob_roundtrips_unchanged() {
        let mut cfg = one_env_config();
        let ci = ClientAuth::NativePassword {
            double_sha1: [7; 20],
        };
        cfg.envs
            .get_mut("e")
            .unwrap()
            .client_auths
            .insert("ci".into(), ci.clone());
        let v = ciborium::Value::serialized(&cfg).unwrap();
        let back = migrate(v).expect("current passes through");
        assert_eq!(back.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(back.envs["e"].engine, EngineKind::MySql);
        assert_eq!(back.envs["e"].client_auths["ci"], ci);
    }

    /// A 0.6.x config: schema 2, no `client_auths`. It loads with none, and a
    /// newer schema is refused, so an old tool never reseals away the labels.
    #[test]
    fn v2_blob_migrates_and_newer_is_refused() {
        let cfg = one_env_config();
        let mut v = ciborium::Value::serialized(&cfg).unwrap();
        if let ciborium::Value::Map(top) = &mut v {
            for (k, val) in top.iter_mut() {
                if let (Some("envs"), ciborium::Value::Map(envs)) = (k.as_text(), val) {
                    for (_, envv) in envs.iter_mut() {
                        if let ciborium::Value::Map(em) = envv {
                            em.retain(|(ek, _)| ek.as_text() != Some("client_auths"));
                        }
                    }
                }
            }
        }
        set_schema_version(&mut v, 2);
        let migrated = migrate(v.clone()).expect("v2 migrates");
        assert_eq!(migrated.schema_version, 3);
        assert!(migrated.envs["e"].client_auths.is_empty());
        set_schema_version(&mut v, CURRENT_SCHEMA_VERSION + 1);
        assert!(migrate(v).is_err());
    }

    #[test]
    fn client_labels_are_validated() {
        let auth = ClientAuth::NativePassword {
            double_sha1: [1; 20],
        };
        for bad in ["", "Ci", "a b", "a.b", &"x".repeat(33)] {
            let mut cfg = one_env_config();
            let e = cfg.envs.get_mut("e").unwrap();
            e.client_auths.insert(bad.to_string(), auth.clone());
            assert!(cfg.validate().is_err(), "{bad:?}");
        }
        let mut cfg = one_env_config();
        let e = cfg.envs.get_mut("e").unwrap();
        for i in 0..=MAX_CLIENT_LABELS {
            e.client_auths.insert(format!("c{i}"), auth.clone());
        }
        assert!(cfg.validate().is_err(), "17 labels");
        let mut cfg = one_env_config();
        let e = cfg.envs.get_mut("e").unwrap();
        e.client_auths
            .insert("ci".into(), ClientAuth::PgCleartext { sha256: [0; 32] });
        assert!(cfg.validate().is_err(), "pg auth on a mysql env");
    }

    /// Every slot is checked whatever matches, and the match is reported by
    /// label.
    #[test]
    fn auth_set_checks_every_slot() {
        let a = |b| ClientAuth::NativePassword {
            double_sha1: [b; 20],
        };
        let mut set = AuthSet::from(&a(0));
        for (l, b) in [("ci", 1), ("dev", 2)] {
            set.labelled.insert(l.into(), a(b));
        }
        let calls = std::cell::Cell::new(0);
        let find = |want: u8| {
            calls.set(0);
            let got = set.find(|x| {
                calls.set(calls.get() + 1);
                *x == a(want)
            });
            assert_eq!(calls.get(), 1 + MAX_CLIENT_LABELS);
            got
        };
        assert_eq!(find(0), Some(None));
        assert_eq!(find(2), Some(Some("dev".into())));
        assert_eq!(find(9), None);
        assert!(set.still_has(Some("ci"), &a(1)));
        assert!(!set.still_has(Some("ci"), &a(2)));
        assert!(!set.still_has(None, &a(1)));
    }

    /// A config sealed before 0.6.2 has no `reset_on_release`: it loads as
    /// off, so clean sessions skip the reset.
    #[test]
    fn config_without_reset_on_release_loads_with_it_off() {
        let mut cfg = one_env_config();
        cfg.envs.get_mut("e").unwrap().pool.reset_on_release = true;
        let mut v = ciborium::Value::serialized(&cfg).unwrap();
        let ciborium::Value::Map(top) = &mut v else {
            panic!("config is a map")
        };
        let (_, ciborium::Value::Map(envs)) = top
            .iter_mut()
            .find(|(k, _)| k.as_text() == Some("envs"))
            .unwrap()
        else {
            panic!("envs is a map")
        };
        let ciborium::Value::Map(env) = &mut envs[0].1 else {
            panic!("env is a map")
        };
        let (_, ciborium::Value::Map(pool)) = env
            .iter_mut()
            .find(|(k, _)| k.as_text() == Some("pool"))
            .unwrap()
        else {
            panic!("pool is a map")
        };
        let before = pool.len();
        pool.retain(|(k, _)| k.as_text() != Some("reset_on_release"));
        assert_eq!(pool.len(), before - 1);
        assert!(!migrate(v).unwrap().envs["e"].pool.reset_on_release);
    }

    #[test]
    fn future_schema_rejected() {
        let cfg = one_env_config();
        let mut v = ciborium::Value::serialized(&cfg).unwrap();
        set_schema_version(&mut v, 999);
        assert!(matches!(
            migrate(v),
            Err(ConfigError::UnsupportedSchema(999))
        ));
    }
}
