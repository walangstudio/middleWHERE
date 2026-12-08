//! What the firewall allows must not write on a real MySQL, which splits some
//! statements differently than sqlparser. Needs MYSQL_TEST_URL with an account
//! that may create tables. `MW_MY_FUZZ` sets the number of random statements,
//! `MW_MY_FUZZ_SEED` the seed.

use mw_core::{config::Policy, policy};
use mysql_async::prelude::*;
use rand::{rngs::StdRng, Rng, SeedableRng};

const RESET: &[&str] = &[
    "DROP TABLE IF EXISTS mw_hidden",
    "CREATE TABLE mw_hidden (x int)",
    "INSERT INTO mw_hidden VALUES (1), (2)",
    "SET @mw = NULL",
    "DO RELEASE_LOCK(0x6D77)",
];

async fn reset(c: &mut mysql_async::Conn) {
    for q in RESET {
        c.query_drop(*q).await.unwrap();
    }
}

/// The modes the proxy pins off (`ANSI_QUOTES`, `NO_BACKSLASH_ESCAPES`) and its
/// charset.
async fn connect(url: &str) -> mysql_async::Conn {
    let mut c = mysql_async::Conn::from_url(url).await.unwrap();
    c.query_drop("SET NAMES utf8mb4").await.unwrap();
    c.query_drop("SET SESSION sql_mode = ''").await.unwrap();
    c
}

/// (the statement ran, it deleted rows, set `@mw` or took the lock)
async fn wrote(c: &mut mysql_async::Conn, sql: &str) -> (bool, bool) {
    let ran = c.query_drop(sql).await.is_ok();
    let untouched: Option<i64> = c
        .query_first(
            "SELECT (SELECT COUNT(*) FROM mw_hidden) = 2 AND @mw IS NULL              AND IS_USED_LOCK(0x6D77) IS NULL",
        )
        .await
        .unwrap();
    (ran, untouched != Some(1))
}

fn allowed(sql: &str) -> bool {
    policy::evaluate(sql, &Policy::ReadOnly, &policy::MYSQL_PROFILE).is_allow()
}

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |v| v.parse().unwrap())
}

#[tokio::test]
async fn mysql_hidden_code_does_not_run() {
    let Ok(url) = std::env::var("MYSQL_TEST_URL") else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let mut c = connect(&url).await;

    // The server runs each of these, so the firewall has to refuse them.
    for sql in [
        "SELECT 1; DELETE FROM mw_hidden",
        "SELECT @'x'; DELETE FROM mw_hidden -- '",
        "SELECT @\"x\"; DELETE FROM mw_hidden -- \"",
        "SELECT @`x`; DELETE FROM mw_hidden -- `",
        "SELECT @'x', GET_LOCK(0x6D77, 0) -- '",
        "SELECT 1.5INTO @mw",
        "SELECT 1.INTO @mw",
        "SELECT .5INTO @mw",
        "SELECT 1 INTO@mw",
    ] {
        reset(&mut c).await;
        assert!(wrote(&mut c, sql).await.1, "harmless on this server: {sql}");
        assert!(!allowed(sql), "allowed: {sql}");
    }

    #[rustfmt::skip]
    const PARTS: &[&str] = &[
        "1", "4 <", "4 -", "4 |", "1e5", "1e5L", ".5", "0x", "x", "a.", "AS a",
        "'", "''", "'x'", "\"", "\"\"", "`", "`x`", "N'", "X'", "b'", "_utf8'",
        "@", "@", "@@", "@a", "@a:=", "@é", "a@", "0b1", "0x1", "1e5x", ".5x", "t.", "1a", "FROM", "FROM mw_hidden ", "?", ":", "!", "%", "&", "^", "~", "$", "$$", "{", "}",
        "\\", "\\'", "\\\"", "--", "-- ", "#", "/*", "/*!", "*/", "/", "*", ">", "(", ")", ";",
        "\n", "\r", "\0", "\u{a0}", "é", " ", " ", ",", "2",
    ];
    const HIDDEN: &[&str] = &[
        "; DELETE FROM mw_hidden ",
        ", GET_LOCK(0x6D77, 0) ",
        "INTO @mw ",
        " INTO@mw ",
        "INTO@mw",
    ];
    const ENDS: &[&str] = &[
        "", "-- '", "-- \"", "#'", "-- `", "-- */", "/*'*/", "'", "\n",
    ];
    reset(&mut c).await;
    let mut rng = StdRng::seed_from_u64(env("MW_MY_FUZZ_SEED", 1));
    let tries = env("MW_MY_FUZZ", 60_000);
    let (mut sent, mut executed, mut bad) = (0, 0, Vec::new());
    for _ in 0..tries {
        let mut sql = String::from("SELECT ");
        for _ in 0..rng.gen_range(1..8) {
            sql += PARTS[rng.gen_range(0..PARTS.len())];
        }
        sql += HIDDEN[rng.gen_range(0..HIDDEN.len())];
        sql += ENDS[rng.gen_range(0..ENDS.len())];
        if !allowed(&sql) {
            continue;
        }
        sent += 1;
        let (ran, hit) = wrote(&mut c, &sql).await;
        executed += u64::from(ran);
        if hit {
            bad.push(sql);
            reset(&mut c).await;
        }
    }
    println!(
        "tries={tries} sent={sent} executed={executed} wrote={}",
        bad.len()
    );
    c.query_drop("DROP TABLE mw_hidden").await.unwrap();
    assert!(executed > 0, "nothing reached the server");
    assert!(bad.is_empty(), "wrote: {:#?}", &bad[..bad.len().min(20)]);
}
