//! A token stored by `mwsql login` must be there for the next `mwsql run`, a
//! separate process. Needs a real OS keychain; set MW_NO_KEYCHAIN=1 to skip.

use std::io::Write;
use std::process::{Command, Stdio};

fn mwsql(args: &[&str], stdin: &[u8]) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_mwsql"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn login_token_is_readable_from_a_new_process() {
    if std::env::var_os("MW_NO_KEYCHAIN").is_some() {
        eprintln!("skipping: MW_NO_KEYCHAIN set");
        return;
    }
    let env = format!("mwtest-xproc-{}", std::process::id());
    let login = mwsql(
        &["login", &env, "--port", "1", "--token-stdin"],
        b"test-token\n",
    );
    assert!(
        login.status.success(),
        "login: {}",
        String::from_utf8_lossy(&login.stderr)
    );
    // Nothing listens on port 1: the run must get as far as connecting.
    let run = mwsql(&["run", &env, "-e", "SELECT 1"], b"");
    let logout = mwsql(&["logout", &env], b"");
    let err = String::from_utf8_lossy(&run.stderr);
    assert!(
        !err.contains("no credentials"),
        "token lost between processes: {err}"
    );
    assert!(
        logout.status.success(),
        "logout: {}",
        String::from_utf8_lossy(&logout.stderr)
    );
}
