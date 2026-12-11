//! One line per bastion, credential and env, tab-separated. The daemon and
//! the CLI's direct mode both print these, so scripts see one format.

use crate::config::{Bastion, BastionAuth, Credential, EngineKind, Env, Policy};

pub fn engine_label(e: EngineKind) -> &'static str {
    match e {
        EngineKind::MySql => "mysql",
        EngineKind::Postgres => "postgres",
        EngineKind::MsSql => "mssql",
    }
}

pub fn policy_label(p: &Policy) -> String {
    crate::manifest::policy_text(p.into())
}

/// `name  user@host:port  auth  pinned=N  keys=algo:hash,...`
pub fn bastion_row(name: &str, b: &Bastion) -> String {
    let auth = match &b.auth {
        BastionAuth::Password { .. } => "password",
        BastionAuth::Key { .. } => "key",
    };
    let keys: Vec<String> = b
        .pinned_host_keys
        .iter()
        .map(|f| format!("{}:{}", f.algo, f.sha256_b64))
        .collect();
    format!(
        "{name}\t{}@{}:{}\t{auth}\tpinned={}\tkeys={}",
        b.ssh_user,
        b.host,
        b.port,
        b.pinned_host_keys.len(),
        if keys.is_empty() {
            "-".to_string()
        } else {
            keys.join(",")
        }
    )
}

/// `name  backend user`
pub fn cred_row(name: &str, c: &Credential) -> String {
    format!("{name}\t{}", c.backend_user)
}

/// Every setting except the token hash.
pub fn env_row(name: &str, e: &Env) -> String {
    let reset = match (e.engine, e.pool.reset_on_release) {
        (EngineKind::MySql, true) => "\treset_on_release=on",
        (EngineKind::MySql, false) => "\treset_on_release=off",
        _ => "",
    };
    format!(
        "{name}\t{}:{}\t{}\t{}\tdatabase={}\tbastion={}\tcred={}\tport={}\tpool={}\tidle={}s\tquery_timeout={}s{reset}\tclients={}",
        e.backend_host,
        e.backend_port,
        engine_label(e.engine),
        policy_label(&e.policy),
        e.default_database.as_deref().unwrap_or("-"),
        e.bastion.as_deref().unwrap_or("-"),
        e.credential,
        e.listen_port,
        e.pool.max_size,
        e.pool.idle_timeout_secs,
        e.pool.query_timeout_secs,
        if e.client_auths.is_empty() {
            "-".to_string()
        } else {
            e.client_auths.keys().cloned().collect::<Vec<_>>().join(",")
        },
    )
}
