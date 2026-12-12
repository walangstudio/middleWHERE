//! `mwsql` — the client-user wrapper.
//!
//!   mwsql login  <env> --port <p> [--host 127.0.0.1]   # store token
//!         [--token-stdin | --token-file <path>]
//!   mwsql logout <env>
//!   mwsql envs                                          # list stored envs
//!   mwsql ping <env> [--timeout 5]                      # exit 0 if reachable
//!   mwsql <env> [--db <name>] -e "SELECT 1"             # run
//!
//! Tokens live in the OS keyring. On a machine without a secret service pass
//! `--file-store` (or set `MWSQL_FILE_STORE=1`) on every command to use the
//! 0700 file store instead; there is no automatic fallback either way.
//!
//! Any plain MySQL client also works (`mysql -h 127.0.0.1 -P <port> -u <env>
//! -p<token>`); this wrapper just keeps the token out of shell history and
//! argv by reading it from the OS keyring.

use std::io::{IsTerminal, Read};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};

use mwsql::{ClientTokenStore, FileClientStore, OsClientStore, StoredCred};

#[derive(Parser)]
#[command(name = "mwsql", version, about = "middleWHERE client wrapper")]
struct Cli {
    /// Use the file store instead of the OS keyring (Linux and macOS).
    #[arg(
        long,
        global = true,
        env = "MWSQL_FILE_STORE",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    file_store: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Store the token for an env in this user's keyring.
    Login(LoginArgs),
    /// Remove a stored env token.
    Logout { env: String },
    /// List the envs stored in the selected store.
    Envs,
    /// Check that an env's proxy accepts the stored token (exit 0 or 1).
    Ping(PingArgs),
    /// Run SQL against an env (default action for a bare env name).
    Run(RunArgs),
}

#[derive(Args)]
struct LoginArgs {
    env: String,
    #[arg(long)]
    port: u16,
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    /// Read the token from stdin instead of an interactive prompt.
    #[arg(long)]
    token_stdin: bool,
    /// Read the token from a file instead of an interactive prompt.
    #[arg(long, conflicts_with = "token_stdin")]
    token_file: Option<PathBuf>,
}

#[derive(Args)]
struct PingArgs {
    env: String,
    /// Give up after this many seconds.
    #[arg(long, default_value_t = 5)]
    timeout: u64,
}

#[derive(Args)]
struct RunArgs {
    env: String,
    /// Database to use, as with `mysql -D`.
    #[arg(short = 'D', long = "database", visible_alias = "db")]
    db: Option<String>,
    /// SQL to execute. If omitted, read one statement from stdin.
    #[arg(short = 'e', long)]
    execute: Option<String>,
}

/// Bare `mwsql <env> ...` defaults to the `run` subcommand.
fn default_to_run(argv: &mut Vec<std::ffi::OsString>) {
    let at = if argv.get(1).is_some_and(|s| s == "--file-store") {
        2
    } else {
        1
    };
    if let Some(first) = argv.get(at).and_then(|s| s.to_str()) {
        let known = ["login", "logout", "envs", "ping", "run", "help"];
        if !first.starts_with('-') && !known.contains(&first) {
            argv.insert(at, "run".into());
        }
    }
}

fn main() -> Result<()> {
    let mut argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
    default_to_run(&mut argv);
    let cli = Cli::parse_from(argv);
    // ponytail: no owner/ACL check on Windows yet; Credential Manager covers it.
    if cfg!(windows) && cli.file_store {
        bail!(
            "--file-store is for Linux and macOS; on Windows the token goes to Credential Manager"
        );
    }
    let store: Box<dyn ClientTokenStore> = if cli.file_store {
        Box::new(FileClientStore::new(FileClientStore::default_dir()?))
    } else {
        Box::new(OsClientStore::new())
    };

    match cli.cmd {
        Cmd::Login(a) => {
            let token = if let Some(path) = &a.token_file {
                std::fs::read_to_string(path)
                    .with_context(|| format!("read {}", path.display()))?
                    .trim_end_matches(['\n', '\r'])
                    .to_string()
            } else if a.token_stdin {
                let mut s = String::new();
                std::io::stdin().read_to_string(&mut s)?;
                s.trim_end_matches(['\n', '\r']).to_string()
            } else if std::io::stdin().is_terminal() {
                rpassword::prompt_password(format!("token for {}: ", a.env))?
            } else {
                bail!("stdin is not a terminal; pass --token-stdin or --token-file");
            };
            if token.is_empty() {
                bail!("empty token");
            }
            let cred = StoredCred {
                token,
                host: a.host,
                port: a.port,
            };
            store.save(&a.env, &cred).map_err(|e| {
                if cli.file_store {
                    e
                } else {
                    e.context("no usable keyring or secret service? re-run with --file-store")
                }
            })?;
            eprintln!("stored credentials for env {:?}", a.env);
        }
        Cmd::Logout { env } => {
            store.delete(&env)?;
            eprintln!("removed credentials for env {:?}", env);
        }
        Cmd::Envs => {
            for (env, c) in store.list()? {
                println!("{env}\t{}\t{}", c.host, c.port);
            }
        }
        Cmd::Ping(a) => {
            let ping = || -> Result<()> {
                let cred = store.load(&a.env)?;
                let rt = tokio::runtime::Runtime::new()?;
                rt.block_on(mwsql::ping_as(
                    &a.env,
                    &cred,
                    Duration::from_secs(a.timeout),
                ))
            };
            if let Err(e) = ping() {
                eprintln!("ping {}: {}", a.env, format!("{e:#}").replace('\n', " "));
                std::process::exit(1);
            }
        }
        Cmd::Run(a) => {
            let cred = store.load(&a.env)?;
            let sql = match a.execute {
                Some(s) => s,
                None => {
                    let mut s = String::new();
                    std::io::stdin().read_to_string(&mut s)?;
                    s.trim().to_string()
                }
            };
            if sql.is_empty() {
                bail!("no SQL given (use -e \"...\" or pipe via stdin)");
            }
            let rt = tokio::runtime::Runtime::new()?;
            let out = rt.block_on(mwsql::run_sql_as(&a.env, &cred, a.db.as_deref(), &sql))?;
            println!("{out}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rewritten(args: &[&str]) -> Vec<String> {
        let mut argv: Vec<std::ffi::OsString> = args.iter().map(Into::into).collect();
        default_to_run(&mut argv);
        argv.into_iter().map(|s| s.into_string().unwrap()).collect()
    }

    #[test]
    fn bare_env_gets_run_inserted() {
        assert_eq!(
            rewritten(&["mwsql", "stage1", "-e", "SELECT 1"]),
            ["mwsql", "run", "stage1", "-e", "SELECT 1"]
        );
    }

    #[test]
    fn subcommands_flags_and_empty_are_untouched() {
        for args in [
            vec!["mwsql", "login", "stage1", "--port", "6433"],
            vec!["mwsql", "logout", "stage1"],
            vec!["mwsql", "envs"],
            vec!["mwsql", "ping", "stage1", "--timeout", "2"],
            vec!["mwsql", "--file-store", "envs"],
            vec!["mwsql", "run", "stage1", "-e", "SELECT 1"],
            vec!["mwsql", "help"],
            vec!["mwsql", "--help"],
            vec!["mwsql"],
        ] {
            assert_eq!(rewritten(&args), args);
        }
    }

    #[test]
    fn rewritten_bare_env_parses_as_run() {
        let mut argv: Vec<std::ffi::OsString> = ["mwsql", "stage1", "-e", "SELECT 1"]
            .iter()
            .map(Into::into)
            .collect();
        default_to_run(&mut argv);
        let cli = Cli::try_parse_from(argv).expect("bare env must parse");
        match cli.cmd {
            Cmd::Run(a) => {
                assert_eq!(a.env, "stage1");
                assert_eq!(a.execute.as_deref(), Some("SELECT 1"));
            }
            _ => panic!("expected Run"),
        }
    }

    /// The only test here that reads MWSQL_FILE_STORE, so setting it races
    /// with nothing.
    #[test]
    fn file_store_env_switch_takes_1_and_0() {
        for (v, on) in [("1", true), ("true", true), ("0", false), ("no", false)] {
            std::env::set_var("MWSQL_FILE_STORE", v);
            let cli = Cli::try_parse_from(["mwsql", "envs"]).unwrap();
            assert_eq!(cli.file_store, on, "{v}");
        }
        std::env::remove_var("MWSQL_FILE_STORE");
    }

    #[test]
    fn file_store_flag_before_bare_env_still_runs() {
        assert_eq!(
            rewritten(&["mwsql", "--file-store", "stage1", "-e", "SELECT 1"]),
            ["mwsql", "--file-store", "run", "stage1", "-e", "SELECT 1"]
        );
    }

    #[test]
    fn new_flags_and_commands_parse() {
        let cli = Cli::try_parse_from(["mwsql", "--file-store", "envs"]).unwrap();
        assert!(cli.file_store && matches!(cli.cmd, Cmd::Envs));
        let cli = Cli::try_parse_from(["mwsql", "ping", "e", "--file-store"]).unwrap();
        let Cmd::Ping(a) = cli.cmd else {
            panic!("expected Ping")
        };
        assert!(cli.file_store && a.timeout == 5);
        let cli = Cli::try_parse_from(["mwsql", "login", "e", "--port", "1", "--token-file", "t"])
            .unwrap();
        let Cmd::Login(a) = cli.cmd else {
            panic!("expected Login")
        };
        assert_eq!(a.token_file, Some(PathBuf::from("t")));
        assert!(Cli::try_parse_from([
            "mwsql",
            "login",
            "e",
            "--port",
            "1",
            "--token-file",
            "t",
            "--token-stdin"
        ])
        .is_err());
    }

    #[test]
    fn database_takes_the_mysql_spellings() {
        for flag in ["-D", "--database", "--db"] {
            let cli = Cli::try_parse_from(["mwsql", "run", "stage1", flag, "app"])
                .unwrap_or_else(|e| panic!("{flag}: {e}"));
            let Cmd::Run(a) = cli.cmd else {
                panic!("expected Run")
            };
            assert_eq!(a.db.as_deref(), Some("app"), "{flag}");
        }
    }
}
