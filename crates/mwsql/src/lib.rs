//! Client-side credential store + query runner for the `mwsql` wrapper.
//!
//! The wrapper is deliberately dumb: it holds no policy logic (the daemon's
//! AST firewall is the enforcement point) and never sees real DB
//! credentials. All it knows per env is `{token, host, port}` — minted by
//! `mwsqlctl grant`, delivered out-of-band, and stored by `mwsql
//! login` into the *client user's own* keyring (a different OS principal
//! than the daemon), or into a 0700 file store when `--file-store` /
//! `MWSQL_FILE_STORE=1` selects it. The two stores never fall back to each
//! other.

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};

/// Everything the wrapper needs to reach an env. Stored as JSON in one
/// keyring secret per env.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCred {
    pub token: String,
    pub host: String,
    pub port: u16,
}

pub trait ClientTokenStore {
    fn save(&self, env: &str, cred: &StoredCred) -> Result<()>;
    fn load(&self, env: &str) -> Result<StoredCred>;
    fn delete(&self, env: &str) -> Result<()>;
    /// Every stored env with its credential, sorted by name.
    fn list(&self) -> Result<Vec<(String, StoredCred)>>;
}

/// OS keyring backend. One entry per env under service `middlewhere-client`,
/// account = env name, secret = JSON-encoded [`StoredCred`].
pub struct OsClientStore {
    service: String,
}

impl OsClientStore {
    pub fn new() -> Self {
        Self {
            service: "middlewhere-client".into(),
        }
    }
    fn entry(&self, env: &str) -> Result<keyring::Entry> {
        keyring::Entry::new(&self.service, env).map_err(|e| anyhow!("keyring entry: {e}"))
    }
}

impl Default for OsClientStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientTokenStore for OsClientStore {
    fn save(&self, env: &str, cred: &StoredCred) -> Result<()> {
        let json = serde_json::to_string(cred)?;
        self.entry(env)?
            .set_password(&json)
            .map_err(|e| anyhow!("keyring set: {e}"))?;
        // A fresh entry must see it, or the next `mwsql` run will not.
        let why = match self.entry(env)?.get_password() {
            Ok(back) if back == json => return Ok(()),
            Ok(_) => "a different value came back".to_string(),
            Err(e) => e.to_string(),
        };
        Err(anyhow!(
            "the OS keyring did not keep the token ({why}); this machine needs a working keychain or Secret Service"
        ))
    }
    fn load(&self, env: &str) -> Result<StoredCred> {
        let json = self.entry(env)?.get_password().map_err(|e| match e {
            keyring::Error::NoEntry => {
                anyhow!("no credentials for env {env:?}; run: mwsql login {env} --port <p>")
            }
            other => anyhow!("keyring get: {other}"),
        })?;
        serde_json::from_str(&json).context("decode stored credential")
    }
    fn delete(&self, env: &str) -> Result<()> {
        match self.entry(env)?.delete_credential() {
            Ok(()) => Ok(()),
            Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(anyhow!("keyring delete: {e}")),
        }
    }
    // ponytail: no index entry; the keyring has no listing API on all platforms.
    fn list(&self) -> Result<Vec<(String, StoredCred)>> {
        if cfg!(windows) {
            bail!("Credential Manager cannot be listed by mwsql")
        }
        bail!("the OS keyring cannot be listed; use --file-store to list stored envs")
    }
}

/// File backend for machines without a secret service, selected explicitly
/// (`--file-store` / `MWSQL_FILE_STORE=1`): `<dir>/<hex of env name>.json`.
/// Hex keeps `PROD` and `prod` apart on case-insensitive filesystems and
/// leaves no name that can traverse.
pub struct FileClientStore {
    dir: std::path::PathBuf,
}

impl FileClientStore {
    pub fn new(dir: impl Into<std::path::PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// `$XDG_CONFIG_HOME/middlewhere/client`, else `~/.config/middlewhere/client`;
    /// `%APPDATA%\middlewhere\client` on Windows.
    pub fn default_dir() -> Result<std::path::PathBuf> {
        let base = if cfg!(windows) {
            std::env::var_os("APPDATA").map(std::path::PathBuf::from)
        } else {
            std::env::var_os("XDG_CONFIG_HOME")
                .filter(|v| !v.is_empty())
                .map(std::path::PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|h| std::path::Path::new(&h).join(".config"))
                })
        };
        let base = base.ok_or_else(|| anyhow!("cannot find a config dir (set XDG_CONFIG_HOME)"))?;
        Ok(base.join("middlewhere").join("client"))
    }

    fn path(&self, env: &str) -> Result<std::path::PathBuf> {
        mw_core::mutate::check_name("env", env)?;
        Ok(self.dir.join(format!("{}.json", hex::encode(env))))
    }

    fn check_dir(&self) -> Result<()> {
        let m = std::fs::symlink_metadata(&self.dir)
            .with_context(|| format!("stat {}", self.dir.display()))?;
        if is_link(&m) || !m.is_dir() {
            bail!("{} must be a real directory", self.dir.display());
        }
        if !private(&m, 0o022) {
            bail!(
                "{} must be owned by you and not writable by group or others",
                self.dir.display()
            );
        }
        Ok(())
    }

    fn read(&self, path: &std::path::Path) -> std::io::Result<StoredCred> {
        use std::io::{Error, ErrorKind::InvalidData, Read};
        let mut f = no_follow(std::fs::OpenOptions::new().read(true)).open(path)?;
        let m = f.metadata()?;
        if !m.is_file() || is_link(&m) || !private(&m, 0o077) {
            return Err(Error::new(
                InvalidData,
                format!(
                    "{} must be a regular file owned by you with mode 0600",
                    path.display()
                ),
            ));
        }
        let mut body = String::new();
        f.read_to_string(&mut body)?;
        serde_json::from_str(&body).map_err(|e| Error::new(InvalidData, format!("decode: {e}")))
    }
}

impl ClientTokenStore for FileClientStore {
    fn save(&self, env: &str, cred: &StoredCred) -> Result<()> {
        use std::io::Write;
        let target = self.path(env)?;
        create_private_dir(&self.dir)?;
        self.check_dir()?;
        let tmp = self.dir.join(format!(".{}.tmp", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let written = no_follow(&mut opts)
            .open(&tmp)
            .and_then(|mut f| f.write_all(serde_json::to_string(cred)?.as_bytes()))
            .and_then(|()| std::fs::rename(&tmp, &target));
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            return Err(anyhow!("write {}: {e}", target.display()));
        }
        Ok(())
    }
    fn load(&self, env: &str) -> Result<StoredCred> {
        let p = self.path(env)?;
        self.check_dir().map_err(|e| {
            if is_missing(&self.dir) {
                no_creds(env)
            } else {
                e
            }
        })?;
        self.read(&p).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                no_creds(env)
            } else {
                anyhow!("read {}: {e}", p.display())
            }
        })
    }
    fn delete(&self, env: &str) -> Result<()> {
        let p = self.path(env)?;
        if is_missing(&self.dir) {
            return Ok(());
        }
        self.check_dir()?;
        match std::fs::remove_file(p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(anyhow!("delete: {e}")),
        }
    }
    fn list(&self) -> Result<Vec<(String, StoredCred)>> {
        if is_missing(&self.dir) {
            return Ok(Vec::new());
        }
        self.check_dir()?;
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.dir)? {
            let path = entry?.path();
            let name = path
                .file_stem()
                .filter(|_| path.extension().is_some_and(|x| x == "json"))
                .and_then(|s| s.to_str())
                .and_then(|s| hex::decode(s).ok())
                .and_then(|b| String::from_utf8(b).ok())
                .filter(|n| mw_core::mutate::check_name("env", n).is_ok());
            if let Some(name) = name {
                let cred = self
                    .read(&path)
                    .map_err(|e| anyhow!("read {}: {e}", path.display()))?;
                out.push((name, cred));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }
}

fn no_creds(env: &str) -> anyhow::Error {
    anyhow!("no credentials for env {env:?}; run: mwsql login {env} --port <p>")
}

fn is_missing(p: &std::path::Path) -> bool {
    matches!(std::fs::symlink_metadata(p), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

#[cfg(unix)]
fn create_private_dir(dir: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("create {}", dir.display()))
}

#[cfg(not(unix))]
fn create_private_dir(dir: &std::path::Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))
}

fn no_follow(o: &mut std::fs::OpenOptions) -> &mut std::fs::OpenOptions {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(o, libc::O_NOFOLLOW);
    o
}

#[cfg(unix)]
fn is_link(m: &std::fs::Metadata) -> bool {
    m.file_type().is_symlink()
}

#[cfg(windows)]
fn is_link(m: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const REPARSE_POINT: u32 = 0x400;
    m.file_type().is_symlink() || m.file_attributes() & REPARSE_POINT != 0
}

/// Owned by the caller and without any of the `bad` mode bits. Windows keeps
/// per-user ACLs under `%APPDATA%`; no portable owner check there.
#[cfg(unix)]
fn private(m: &std::fs::Metadata, bad: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions.
    m.uid() == unsafe { libc::geteuid() } && m.mode() & bad == 0
}

#[cfg(not(unix))]
fn private(_: &std::fs::Metadata, _: u32) -> bool {
    true
}

fn mysql_opts(env_name: &str, cred: &StoredCred, database: Option<&str>) -> mysql_async::Opts {
    mysql_async::OptsBuilder::default()
        .ip_or_hostname(cred.host.clone())
        .tcp_port(cred.port)
        .user(Some(env_name))
        .pass(Some(cred.token.clone()))
        .db_name(database)
        // The default logs in again at the path the database reports as its
        // socket, on this host: whoever listens there gets the token.
        .prefer_socket(false)
        .stmt_cache_size(0)
        .into()
}

/// Connect as `env_name` with the stored token, run `sql`, render results.
/// The wrapper sends SQL verbatim — the daemon's policy engine is the gate.
pub async fn run_sql_as(
    env_name: &str,
    cred: &StoredCred,
    database: Option<&str>,
    sql: &str,
) -> Result<String> {
    use mysql_async::prelude::Queryable;
    use mysql_async::{Conn, Value};

    let mut conn = Conn::new(mysql_opts(env_name, cred, database))
        .await
        .with_context(|| "connect to proxy")?;
    let mut qr = conn
        .query_iter(sql.to_string())
        .await
        .with_context(|| "query rejected")?;

    let cols = qr.columns().map(|a| a.to_vec());
    let out = match cols {
        Some(c) if !c.is_empty() => {
            let headers: Vec<String> = c.iter().map(|x| x.name_str().to_string()).collect();
            let mut rows: Vec<Vec<String>> = Vec::new();
            while let Some(r) = qr.next().await? {
                let mut cells = Vec::with_capacity(headers.len());
                for i in 0..r.len() {
                    let v: &Value = r.as_ref(i).unwrap();
                    cells.push(render_value(v));
                }
                rows.push(cells);
            }
            render_table(&headers, &rows)
        }
        _ => {
            let _ = qr.drop_result().await;
            "OK".to_string()
        }
    };
    Ok(out)
}

/// Connect with the stored token, send COM_PING, disconnect.
pub async fn ping_as(
    env_name: &str,
    cred: &StoredCred,
    timeout: std::time::Duration,
) -> Result<()> {
    let ping = async {
        let mut conn = mysql_async::Conn::new(mysql_opts(env_name, cred, None))
            .await
            .context("connect to proxy")?;
        mysql_async::prelude::Queryable::ping(&mut conn)
            .await
            .context("ping")?;
        conn.disconnect().await.context("disconnect")
    };
    tokio::time::timeout(timeout, ping)
        .await
        .map_err(|_| anyhow!("timed out after {}s", timeout.as_secs()))?
}

fn render_value(v: &mysql_async::Value) -> String {
    use mysql_async::Value::*;
    match v {
        NULL => "NULL".into(),
        Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        Int(n) => n.to_string(),
        UInt(n) => n.to_string(),
        Float(f) => f.to_string(),
        Double(d) => d.to_string(),
        Date(y, mo, d, h, mi, s, _) => format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}"),
        Time(neg, d, h, mi, s, _) => format!(
            "{}{}:{:02}:{:02}:{:02}",
            if *neg { "-" } else { "" },
            d,
            h,
            mi,
            s
        ),
    }
}

fn render_table(headers: &[String], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for r in rows {
        for (i, c) in r.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(c.len());
            }
        }
    }
    let line = |cells: &[String]| -> String {
        cells
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{:<w$}", c, w = widths.get(i).copied().unwrap_or(0)))
            .collect::<Vec<_>>()
            .join("  ")
    };
    let mut s = String::new();
    s.push_str(&line(headers));
    s.push('\n');
    s.push_str(&"-".repeat(widths.iter().sum::<usize>() + 2 * widths.len().saturating_sub(1)));
    for r in rows {
        s.push('\n');
        s.push_str(&line(r));
    }
    s.push_str(&format!(
        "\n({} row{})",
        rows.len(),
        if rows.len() == 1 { "" } else { "s" }
    ));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_follows_the_servers_socket_path() {
        let cred = StoredCred {
            token: "t".into(),
            host: "127.0.0.1".into(),
            port: 1,
        };
        assert!(!mysql_opts("e", &cred, Some("d")).prefer_socket());
    }

    #[test]
    fn file_store_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileClientStore::new(tmp.path());
        let cred = StoredCred {
            token: "tk-123".into(),
            host: "127.0.0.1".into(),
            port: 6033,
        };
        store.save("stage_w9", &cred).unwrap();
        assert_eq!(store.load("stage_w9").unwrap(), cred);
        store.delete("stage_w9").unwrap();
        assert!(store.load("stage_w9").is_err());
        // delete is idempotent
        store.delete("stage_w9").unwrap();
    }

    fn cred(port: u16) -> StoredCred {
        StoredCred {
            token: "t".into(),
            host: "127.0.0.1".into(),
            port,
        }
    }

    #[test]
    fn names_are_hex_and_case_distinct() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileClientStore::new(tmp.path());
        store.save("PROD", &cred(1)).unwrap();
        store.save("prod", &cred(2)).unwrap();
        assert_eq!(store.load("PROD").unwrap().port, 1);
        assert_eq!(store.load("prod").unwrap().port, 2);
        assert!(tmp.path().join("50524f44.json").exists());
        let names: Vec<_> = store.list().unwrap().into_iter().map(|e| e.0).collect();
        assert_eq!(names, ["PROD", "prod"]);
        assert!(FileClientStore::new(tmp.path().join("none"))
            .list()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn traversal_names_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileClientStore::new(tmp.path());
        for bad in ["../x", "a/b", "", ".hidden", "a\\b"] {
            assert!(store.save(bad, &cred(1)).is_err(), "{bad}");
            assert!(store.load(bad).is_err(), "{bad}");
            assert!(store.delete(bad).is_err(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn insecure_store_entries_are_refused() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("real");
        let store = FileClientStore::new(&dir);
        store.save("a", &cred(1)).unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("61.json")), 0o600);

        let file = dir.join("61.json");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(store.load("a").is_err());
        assert!(store.list().is_err());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(store.load("a").is_ok());

        let target = tmp.path().join("target.json");
        std::fs::rename(&file, &target).unwrap();
        symlink(&target, &file).unwrap();
        assert!(store.load("a").is_err());

        let link = tmp.path().join("link");
        symlink(&dir, &link).unwrap();
        let linked = FileClientStore::new(&link);
        assert!(linked.save("b", &cred(1)).is_err());
        assert!(linked.load("a").is_err());

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(store.save("b", &cred(1)).is_err());
    }

    #[test]
    fn missing_env_has_actionable_message() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileClientStore::new(tmp.path());
        let err = store.load("nope").unwrap_err().to_string();
        assert!(err.contains("mwsql login nope"), "{err}");
    }

    #[test]
    fn stored_cred_json_is_stable() {
        let c = StoredCred {
            token: "t".into(),
            host: "127.0.0.1".into(),
            port: 1,
        };
        let j = serde_json::to_string(&c).unwrap();
        assert_eq!(j, r#"{"token":"t","host":"127.0.0.1","port":1}"#);
    }

    #[test]
    fn table_render_basic() {
        let t = render_table(
            &["id".into(), "name".into()],
            &[
                vec!["1".into(), "alice".into()],
                vec!["2".into(), "bob".into()],
            ],
        );
        assert!(t.contains("id"));
        assert!(t.contains("alice"));
        assert!(t.contains("(2 rows)"));
    }
}
