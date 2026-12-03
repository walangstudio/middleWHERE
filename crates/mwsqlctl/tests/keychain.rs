//! The `--user` master key must survive the process that stored it. An
//! in-process test cannot see this: keyring's mock store passes within one
//! process and loses everything at exit. Needs a real OS keychain; set
//! MW_NO_KEYCHAIN=1 to skip on a machine without one.

use std::process::{Command, Stdio};

fn mwsqlctl(state: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_mwsqlctl"))
        .arg("--user")
        .args(args)
        .env("MW_STATE_DIR", state)
        .env_remove("MW_FILE_KEYSTORE")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn user_master_key_is_readable_from_a_new_process() {
    if std::env::var_os("MW_NO_KEYCHAIN").is_some() {
        eprintln!("skipping: MW_NO_KEYCHAIN set");
        return;
    }
    let tmp = tempfile::TempDir::new().unwrap();
    let init = mwsqlctl(tmp.path(), &["init"]);
    assert!(
        init.status.success(),
        "init: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let list = mwsqlctl(tmp.path(), &["env", "list"]);
    let uninstall = mwsqlctl(tmp.path(), &["uninstall", "--yes"]);
    assert!(
        list.status.success(),
        "env list: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    assert!(
        uninstall.status.success(),
        "uninstall: {}",
        String::from_utf8_lossy(&uninstall.stderr)
    );
}
