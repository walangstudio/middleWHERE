//! AST-based query firewall (allowlist by statement kind).
//!
//! Parses every incoming statement with `sqlparser` against the MySQL dialect
//! and checks against the env's [`Policy`]. The set of allowed statement
//! variants is whitelisted — anything sqlparser parses to a variant we don't
//! explicitly allow is denied. That keeps us safe when sqlparser adds new
//! mutating statement kinds in future versions.
//!
//! What is checked must be what the backend reads: for Postgres that takes
//! [`crate::pg_text::canonical`] first.
//!
//! Defense-in-depth: backend grants should still be `SELECT, SHOW VIEW,
//! PROCESS` so a bypass here doesn't reach mutable state.

use core::ops::ControlFlow;

use sqlparser::ast::{
    BinaryOperator, Expr, ObjectName, OneOrManyWithParens, Query, SetExpr, Statement, TableFactor,
    TransactionAccessMode, TransactionIsolationLevel, TransactionMode, Value, Visit, Visitor,
};
use sqlparser::dialect::{Dialect, MySqlDialect, PostgreSqlDialect};
use sqlparser::parser::Parser;
use sqlparser::tokenizer::{Token, Tokenizer, Whitespace, Word};

use crate::config::Policy;

/// One firewall, parameterized per SQL engine. Carries the dialect parser and
/// the engine-specific denylist/allowlist. The statement-kind allowlist and
/// the `DangerVisitor` mechanism are dialect-independent and shared.
pub struct PolicyProfile {
    dialect: &'static (dyn Dialect + Sync),
    dangerous_funcs: &'static [&'static str],
    /// Functions that write or take session-held locks: allowed only when the
    /// policy allows DML.
    write_funcs: &'static [&'static str],
    safe_set_vars: &'static [&'static str],
    /// Text the backend executes but sqlparser reads as a comment. Checked on
    /// the tokens before parsing; the AST can't see it.
    hidden_code: fn(&[Token]) -> Option<&'static str>,
    /// Client charsets the session may switch to. See [`MYSQL_CHARSETS`].
    safe_charsets: &'static [&'static str],
    /// `x.f` and `(x).f` call the function `f` when `x` has no such column.
    attribute_calls: bool,
    /// Postgres aborts the open transaction on any error; MySQL does not.
    error_aborts_txn: bool,
    /// MySQL DDL implicitly commits the open transaction; Postgres DDL is
    /// transactional.
    ddl_commits: bool,
    /// InnoDB SERIALIZABLE turns plain SELECTs in a transaction into shared
    /// locking reads; Postgres SERIALIZABLE (SSI) takes no blocking locks.
    serializable_locks: bool,
    /// Whether one request may carry several statements. The MySQL proxy
    /// relays a single result set, so a later statement's error or rows would
    /// be lost; Postgres's simple query reports the whole batch.
    batches: bool,
}

/// MySQL runs code sqlparser treats as a comment:
/// - `/*! ... */` and MariaDB `/*M! ... */` executable comments;
/// - nested `/* /* */ ... */`: sqlparser nests, MySQL ends at the first `*/`;
/// - `--x`: MySQL needs whitespace/control after `--`, sqlparser does not.
///
/// Also denied: the `/*+ SET_VAR(...) */` optimizer hint, which sets session
/// variables for one statement and so would bypass the SET allowlist.
///
/// And its words end elsewhere, so each must be one to MySQL too (see
/// [`is_mysql_word`]):
/// - `@'x'`, `@;`: sqlparser takes whatever follows `@` into the word, so the
///   closing quote opened a string that hid the rest;
/// - `INTO@a`: a keyword and a variable to MySQL;
/// - `1.5INTO`: a number and a keyword to MySQL;
/// - `1e5L`: the L is sqlparser's number suffix, to MySQL it starts a word.
fn mysql_hidden_code(tokens: &[Token]) -> Option<&'static str> {
    tokens.iter().enumerate().find_map(|(i, t)| match t {
        Token::Whitespace(Whitespace::MultiLineComment(c)) => {
            if c.starts_with('!') || c.starts_with("M!") {
                Some("a /*! comment that MySQL runs is not allowed")
            } else if c.contains("/*") {
                Some("a comment inside a comment is not allowed")
            } else if c.starts_with('+') && c.to_ascii_lowercase().contains("set_var") {
                Some("the SET_VAR hint is not allowed")
            } else {
                None
            }
        }
        Token::Whitespace(Whitespace::SingleLineComment { prefix, comment }) => {
            let code = prefix == "--"
                && comment
                    .chars()
                    .next()
                    // ASCII only: MySQL ignores Unicode spaces here.
                    .is_some_and(|ch| !ch.is_ascii_whitespace() && !ch.is_ascii_control());
            code.then_some("a -- comment needs a space after the --")
        }
        Token::Word(w) if w.quote_style.is_none() => {
            let before = i.checked_sub(1).map(|i| &tokens[i]);
            if is_mysql_word(&w.value, before) {
                None
            } else if w.value.contains('@') {
                Some("write an @ variable as a plain name with a space around it")
            } else {
                Some("put a space between a number and the word after it")
            }
        }
        Token::Number(_, true) => Some("put a space between a number and the word after it"),
        _ => None,
    })
}

/// Whether MySQL reads the unquoted `word` as one token as well: a name, `@var`
/// or `@@var`. sqlparser puts the dot of `t.1a` into the word; that is a name
/// only directly after another one, elsewhere `.1` is a number.
fn is_mysql_word(word: &str, before: Option<&Token>) -> bool {
    let name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '$');
    if let Some(var) = word.strip_prefix('@') {
        let var = var.strip_prefix('@').unwrap_or(var);
        return !var.is_empty() && var.chars().all(name);
    }
    let word = match (word.strip_prefix('.'), before) {
        (Some(rest), Some(Token::Word(w)))
            if w.quote_style.is_none() && !w.value.starts_with(|c: char| c.is_ascii_digit()) =>
        {
            rest
        }
        _ => word,
    };
    word.chars().all(|c| name(c) || !c.is_ascii())
}

/// Postgres gets [`crate::pg_text::canonical`] text, which holds no comments.
fn no_hidden_code(_: &[Token]) -> Option<&'static str> {
    None
}

/// Functions that read the filesystem or shell out. Denied anywhere in any
/// allowed statement, at any nesting depth, under every policy. Lowercased,
/// bare name (no schema).
const MYSQL_DANGEROUS_FUNCS: &[&str] = &[
    "load_file",
    "sys_exec",
    "sys_eval",
    "sys_get",
    "lo_import",
    "lo_export",
];

/// Named locks held for the whole (pinned) session.
const MYSQL_WRITE_FUNCS: &[&str] = &[
    "get_lock",
    "release_lock",
    "release_all_locks",
    // MariaDB sequences.
    "nextval",
    "setval",
];

/// Postgres adds server-side file/IO, admin, replication and out-of-band exec
/// builtins. `COPY ... TO/FROM PROGRAM` is a `Statement::Copy`, already
/// default-denied by the statement-kind allowlist, so it needs no entry here.
/// A denylist is never complete: backend grants remain the real boundary.
const PG_DANGEROUS_FUNCS: &[&str] = &[
    "load_file",
    "sys_exec",
    "sys_eval",
    "sys_get",
    "lo_import",
    "lo_export",
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_dir",
    "pg_stat_file",
    "pg_ls_logdir",
    "pg_ls_waldir",
    "pg_ls_tmpdir",
    "pg_ls_archive_statusdir",
    "pg_ls_logicalmapdir",
    "pg_ls_logicalsnapdir",
    "pg_ls_replslotdir",
    "lo_get",
    "lo_open",
    "loread",
    "dblink",
    "dblink_exec",
    "dblink_connect",
    "dblink_connect_u",
    "dblink_disconnect",
    "dblink_send_query",
    "dblink_open",
    "dblink_fetch",
    "dblink_close",
    "dblink_get_result",
    "dblink_get_notify",
    "dblink_cancel_query",
    // set_config is SET by another name; it would bypass the SET allowlist.
    "set_config",
    "pg_terminate_backend",
    "pg_cancel_backend",
    "pg_reload_conf",
    "pg_rotate_logfile",
    "pg_promote",
    "pg_switch_wal",
    "pg_create_restore_point",
    "pg_stat_reset",
    "pg_stat_reset_shared",
    "pg_stat_reset_single_table_counters",
    "pg_stat_reset_single_function_counters",
    "pg_stat_reset_slru",
    "pg_stat_reset_replication_slot",
    "pg_create_physical_replication_slot",
    "pg_create_logical_replication_slot",
    "pg_drop_replication_slot",
    "pg_replication_slot_advance",
    "pg_logical_slot_get_changes",
    "pg_logical_slot_get_binary_changes",
    "pg_logical_slot_peek_changes",
    "pg_logical_slot_peek_binary_changes",
    "pg_logical_emit_message",
    // These run a query given as a string, which the firewall never parses.
    "query_to_xml",
    "query_to_xmlschema",
    "query_to_xml_and_xmlschema",
    "cursor_to_xml",
    "ts_stat",
    "ts_rewrite",
];

/// Writes, notifications, and advisory locks held for the whole (pinned)
/// session: fine when the policy allows DML, denied otherwise.
const PG_WRITE_FUNCS: &[&str] = &[
    "nextval",
    "setval",
    "lo_create",
    "lo_creat",
    "lo_from_bytea",
    "lo_put",
    "lo_unlink",
    "lo_truncate",
    "lowrite",
    "pg_notify",
    "pg_advisory_lock",
    "pg_advisory_lock_shared",
    "pg_advisory_xact_lock",
    "pg_advisory_xact_lock_shared",
    "pg_try_advisory_lock",
    "pg_try_advisory_lock_shared",
    "pg_try_advisory_xact_lock",
    "pg_try_advisory_xact_lock_shared",
];

/// Session variables a read-only client may set. Anything else (notably
/// `sql_mode`, `sql_log_bin`, `foreign_key_checks`, user-defined `@vars`,
/// `GLOBAL ...`) is denied. Lowercased, last path segment.
/// No `character_set_client`/`_connection`: a multibyte client charset (GBK,
/// SJIS, Big5) changes how MySQL lexes strings, while sqlparser always lexes
/// UTF-8. `SET NAMES` is checked separately against [`SAFE_CHARSETS`].
const MYSQL_SAFE_SET_VARS: &[&str] = &[
    "autocommit",
    "time_zone",
    "character_set_results",
    "collation_connection",
    "sql_safe_updates",
    "wait_timeout",
    "net_read_timeout",
    "net_write_timeout",
    "max_execution_time",
    "group_concat_max_len",
    "transaction_isolation",
    "tx_isolation",
];

/// Postgres session vars safe for a read-only client. Excludes `role`,
/// `session authorization`, and `search_path` (privilege/visibility surface).
/// `names`/`client_encoding` values are further limited to [`SAFE_CHARSETS`].
const PG_SAFE_SET_VARS: &[&str] = &[
    "names",
    "client_encoding",
    "timezone",
    "datestyle",
    "application_name",
    "statement_timeout",
    "lock_timeout",
    "idle_in_transaction_session_timeout",
    "extra_float_digits",
    "bytea_output",
    "intervalstyle",
];

/// Session variables that set the client charset.
const CHARSET_VARS: &[&str] = &["names", "client_encoding"];

/// MySQL charsets that lex like UTF-8 for every byte sqlparser cares about
/// (quotes, backslash, comment markers), compared lowercased with `-`/`_`
/// removed. No `default`: that is whatever the server is configured with.
/// mysql_async decodes results itself, so a non-UTF-8 result charset is safe.
/// No latin1: the proxy forwards query text as UTF-8, so latin1 bytes from
/// the client would be mangled on the way in.
const MYSQL_CHARSETS: &[&str] = &["utf8", "utf8mb4", "utf8mb3", "ascii"];

/// Postgres: UTF-8 only. tokio-postgres assumes UTF-8 results, and anything
/// else makes it fail to decode rows.
const PG_CHARSETS: &[&str] = &["utf8", "unicode"];

fn safe_charset(name: &str, profile: &PolicyProfile) -> bool {
    let n = name.to_ascii_lowercase().replace(['-', '_'], "");
    profile.safe_charsets.contains(&n.as_str())
}

/// A MySQL collation implies its charset by prefix: `gbk_chinese_ci` sets
/// character_set_connection to gbk.
fn safe_collation(name: &str, profile: &PolicyProfile) -> bool {
    name.split('_')
        .next()
        .is_some_and(|c| safe_charset(c, profile))
}

/// A bare word or string literal as text (`utf8`, `'UTF8'`).
fn literal_text(e: &Expr) -> Option<&str> {
    match e {
        Expr::Identifier(i) => Some(&i.value),
        Expr::Value(Value::SingleQuotedString(s) | Value::DoubleQuotedString(s)) => Some(s),
        _ => None,
    }
}

pub static MYSQL_PROFILE: PolicyProfile = PolicyProfile {
    dialect: &MySqlDialect {},
    dangerous_funcs: MYSQL_DANGEROUS_FUNCS,
    write_funcs: MYSQL_WRITE_FUNCS,
    safe_set_vars: MYSQL_SAFE_SET_VARS,
    hidden_code: mysql_hidden_code,
    safe_charsets: MYSQL_CHARSETS,
    attribute_calls: false,
    error_aborts_txn: false,
    ddl_commits: true,
    serializable_locks: true,
    batches: false,
};

pub static PG_PROFILE: PolicyProfile = PolicyProfile {
    dialect: &PostgreSqlDialect {},
    dangerous_funcs: PG_DANGEROUS_FUNCS,
    write_funcs: PG_WRITE_FUNCS,
    safe_set_vars: PG_SAFE_SET_VARS,
    hidden_code: no_hidden_code,
    safe_charsets: PG_CHARSETS,
    attribute_calls: true,
    error_aborts_txn: true,
    ddl_commits: false,
    serializable_locks: false,
    batches: true,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(&'static str),
}

impl Decision {
    pub fn is_allow(&self) -> bool {
        matches!(self, Decision::Allow)
    }
    pub fn reason(&self) -> Option<&'static str> {
        match self {
            Decision::Allow => None,
            Decision::Deny(r) => Some(r),
        }
    }
}

/// What allowed SQL leaves behind in a MySQL session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Leaves {
    Nothing,
    /// Exactly one `USE` of a single identifier: its name, unquoted.
    Database(String),
    /// Anything else, or not known.
    MaybeState,
}

/// Whether `sql` is only queries (SELECT, WITH, ...): no statement that
/// writes, even one that also returns rows (MariaDB `INSERT ... RETURNING`).
pub fn is_query(sql: &str, profile: &PolicyProfile) -> bool {
    Parser::parse_sql(profile.dialect, sql).is_ok_and(|s| {
        !s.is_empty()
            && s.iter().all(|s| match s {
                // `WITH ... INSERT/UPDATE` parses as a query too.
                Statement::Query(q) => !matches!(*q.body, SetExpr::Insert(_) | SetExpr::Update(_)),
                _ => false,
            })
    })
}

/// MySQL built-ins that only compute a value. Called as `name(`, a bare name
/// runs the built-in even when a stored function has the same name.
// ponytail: common ones only; an unlisted pure function just costs a reset.
const MYSQL_PURE_FUNCS: &[&str] = &[
    "abs",
    "avg",
    "ceil",
    "ceiling",
    "char_length",
    "coalesce",
    "concat",
    "concat_ws",
    "connection_id",
    "count",
    "curdate",
    "current_date",
    "current_time",
    "current_timestamp",
    "curtime",
    "database",
    "date",
    "date_add",
    "date_format",
    "date_sub",
    "datediff",
    "day",
    "floor",
    "format",
    "from_unixtime",
    "greatest",
    "group_concat",
    "hex",
    "hour",
    "if",
    "ifnull",
    "instr",
    "json_extract",
    "json_unquote",
    "lcase",
    "least",
    "left",
    "length",
    "locate",
    "lower",
    "lpad",
    "ltrim",
    "max",
    "md5",
    "min",
    "minute",
    "mod",
    "month",
    "now",
    "nullif",
    "replace",
    "right",
    "round",
    "rpad",
    "rtrim",
    "second",
    "sha1",
    "sha2",
    "str_to_date",
    "substr",
    "substring",
    "sum",
    "timestampdiff",
    "trim",
    "ucase",
    "unix_timestamp",
    "upper",
    "utc_timestamp",
    "version",
    "year",
];

/// Words a `(` may follow after a space or comment without calling anything.
const MYSQL_GROUPING_WORDS: &[&str] = &[
    "all", "and", "any", "as", "between", "by", "case", "distinct", "else", "exists", "from",
    "having", "in", "is", "join", "like", "not", "on", "or", "over", "select", "some", "then",
    "union", "using", "when", "where", "with", "xor",
];

/// Whether `stmts` leave a MySQL session as they found it: reads only (a
/// query, SHOW, EXPLAIN without ANALYZE), no locking read, no table function,
/// and no function outside [`MYSQL_PURE_FUNCS`] (a stored function can set
/// variables, take locks or create temp tables). A view's body is not seen.
fn leaves_no_state(stmts: &[Statement]) -> bool {
    struct Finder;
    impl Visitor for Finder {
        type Break = ();
        fn pre_visit_statement(&mut self, s: &Statement) -> ControlFlow<()> {
            use Statement::*;
            match s {
                Query(q) if !matches!(*q.body, SetExpr::Insert(_) | SetExpr::Update(_)) => {
                    ControlFlow::Continue(())
                }
                Explain { analyze: false, .. }
                | ExplainTable { .. }
                | ShowCreate { .. }
                | ShowColumns { .. }
                | ShowTables { .. }
                | ShowFunctions { .. }
                | ShowStatus { .. }
                | ShowVariables { .. }
                | ShowVariable { .. }
                | ShowDatabases { .. }
                | ShowSchemas { .. }
                | ShowCollation { .. } => ControlFlow::Continue(()),
                _ => ControlFlow::Break(()),
            }
        }
        fn pre_visit_query(&mut self, q: &Query) -> ControlFlow<()> {
            if q.locks.is_empty() {
                ControlFlow::Continue(())
            } else {
                ControlFlow::Break(())
            }
        }
        fn pre_visit_table_factor(&mut self, tf: &TableFactor) -> ControlFlow<()> {
            match tf {
                TableFactor::Table { args: Some(_), .. } | TableFactor::Function { .. } => {
                    ControlFlow::Break(())
                }
                _ => ControlFlow::Continue(()),
            }
        }
        fn pre_visit_expr(&mut self, e: &Expr) -> ControlFlow<()> {
            match e {
                Expr::Function(f) => match f.name.0.as_slice() {
                    [name]
                        if name.quote_style.is_none()
                            && MYSQL_PURE_FUNCS
                                .contains(&name.value.to_ascii_lowercase().as_str()) =>
                    {
                        ControlFlow::Continue(())
                    }
                    _ => ControlFlow::Break(()),
                },
                _ => ControlFlow::Continue(()),
            }
        }
    }
    !stmts.is_empty() && stmts.iter().all(|s| s.visit(&mut Finder).is_continue())
}

/// A `(` after a space or comment that follows a word other than one of
/// [`MYSQL_GROUPING_WORDS`]: `name (`, `name/**/(` or `` `name` (``.
fn spaced_call(tokens: &[Token]) -> bool {
    let mut word = None;
    let mut gap = false;
    for t in tokens {
        match t {
            Token::Whitespace(_) => {
                gap = true;
                continue;
            }
            Token::LParen if gap => {
                if let Some(w) = word {
                    let w: &Word = w;
                    if w.quote_style.is_some()
                        || !MYSQL_GROUPING_WORDS.contains(&w.value.to_ascii_lowercase().as_str())
                    {
                        return true;
                    }
                }
            }
            _ => {}
        }
        word = match t {
            Token::Word(w) => Some(w),
            _ => None,
        };
        gap = false;
    }
    false
}

pub fn evaluate(sql: &str, policy: &Policy, profile: &PolicyProfile) -> Decision {
    check(sql, policy, profile).0
}

/// [`evaluate`], plus what each statement does to the session's
/// transaction, in order, and what allowed `sql` leaves behind in a MySQL
/// session, from the same parse. A `name (` with a space or comment
/// before the parenthesis counts as a stored function: with IGNORE_SPACE
/// off, MySQL resolves `COUNT (1)` to one.
pub fn check(
    sql: &str,
    policy: &Policy,
    profile: &PolicyProfile,
) -> (Decision, Vec<TxnEffect>, Leaves) {
    // sqlparser cannot tell "not SQL" from "valid MySQL it doesn't model"
    // (DO, GRANT, XA, HANDLER, ...); both are denied, so don't claim either.
    const UNPARSED: Decision = Decision::Deny("statement not supported");
    // Tokenize once: the comment check reads the tokens, the parser reuses them.
    let Ok(tokens) = Tokenizer::new(profile.dialect, sql).tokenize() else {
        return (UNPARSED, Vec::new(), Leaves::MaybeState);
    };
    if let Some(reason) = (profile.hidden_code)(&tokens) {
        return (Decision::Deny(reason), Vec::new(), Leaves::MaybeState);
    }
    let spaced = spaced_call(&tokens);
    let (allow_dml, ..) = policy.allowed();
    if profile.attribute_calls {
        if let Some(reason) = attribute_call(&tokens, allow_dml, profile) {
            return (Decision::Deny(reason), Vec::new(), Leaves::MaybeState);
        }
    }
    let Ok(stmts) = Parser::new(profile.dialect)
        .with_tokens(tokens)
        .parse_statements()
    else {
        return (UNPARSED, Vec::new(), Leaves::MaybeState);
    };
    let effects: Vec<TxnEffect> = stmts.iter().map(txn_effect).collect();
    // The transaction status reported to the client is tracked per
    // statement, but a batch reports one outcome: whether a BEGIN or COMMIT
    // in it ran before a later statement failed is unknowable.
    if effects.len() > 1
        && effects.iter().any(|e| match e {
            TxnEffect::Work | TxnEffect::Other => false,
            // Postgres DDL is transactional: no effect on the state.
            TxnEffect::Ddl => profile.ddl_commits,
            _ => true,
        })
    {
        return (
            Decision::Deny("transaction control must be sent as its own statement"),
            effects,
            Leaves::MaybeState,
        );
    }
    let decision = decide(&stmts, policy, profile);
    let leaves = match stmts.as_slice() {
        _ if !decision.is_allow() || spaced => Leaves::MaybeState,
        [Statement::Use(sqlparser::ast::Use::Object(ObjectName(name)))] if name.len() == 1 => {
            Leaves::Database(name[0].value.clone())
        }
        s if leaves_no_state(s) => Leaves::Nothing,
        _ => Leaves::MaybeState,
    };
    (decision, effects, leaves)
}

/// A denied function's name after a dot: `(x).nextval`, `x.nextval`. Looked
/// for in the tokens because the AST has several shapes for it, and none says
/// whether it is a column. A column of that name is refused too.
fn attribute_call(
    tokens: &[Token],
    allow_dml: bool,
    profile: &PolicyProfile,
) -> Option<&'static str> {
    let mut after_dot = false;
    for t in tokens {
        match t {
            Token::Whitespace(_) => continue,
            Token::Word(w) if after_dot => {
                let denied = denied_function(&w.value.to_ascii_lowercase(), allow_dml, profile);
                if denied.is_some() {
                    return denied;
                }
            }
            _ => {}
        }
        after_dot = matches!(t, Token::Period);
    }
    None
}

fn denied_function(name: &str, allow_dml: bool, profile: &PolicyProfile) -> Option<&'static str> {
    if profile.dangerous_funcs.contains(&name) {
        Some("dangerous builtin not allowed")
    } else if !allow_dml && profile.write_funcs.contains(&name) {
        Some("writing builtin not allowed by policy")
    } else {
        None
    }
}

fn decide(stmts: &[Statement], policy: &Policy, profile: &PolicyProfile) -> Decision {
    if stmts.is_empty() {
        return Decision::Deny("empty statement");
    }
    let (allow_dml, allow_ddl, allow_admin) = policy.allowed();
    if stmts.len() > 1 && !(profile.batches && allow_dml && allow_ddl) {
        return Decision::Deny("multiple statements per request not allowed");
    }
    // One whole-tree pass. Every statement node at any depth must pass the
    // kind allowlist (a CTE can wrap UPDATE/INSERT inside a SELECT), every
    // query node the OUTFILE check, and no dangerous function call may appear
    // anywhere (function args, HAVING, JOIN ON, subqueries, SET values, …).
    let mut v = PolicyVisitor {
        allow_dml,
        allow_ddl,
        allow_admin,
        profile,
    };
    for stmt in stmts {
        if let ControlFlow::Break(reason) = stmt.visit(&mut v) {
            return Decision::Deny(reason);
        }
    }
    Decision::Allow
}

struct PolicyVisitor<'a> {
    allow_dml: bool,
    allow_ddl: bool,
    allow_admin: bool,
    profile: &'a PolicyProfile,
}

impl Visitor for PolicyVisitor<'_> {
    type Break = &'static str;

    fn pre_visit_statement(&mut self, stmt: &Statement) -> ControlFlow<&'static str> {
        match check_statement(
            stmt,
            self.allow_dml,
            self.allow_ddl,
            self.allow_admin,
            self.profile,
        ) {
            Decision::Deny(r) => ControlFlow::Break(r),
            Decision::Allow => ControlFlow::Continue(()),
        }
    }

    fn pre_visit_query(&mut self, q: &Query) -> ControlFlow<&'static str> {
        // FOR UPDATE / FOR SHARE locks rows for as long as the (pinned)
        // session keeps its transaction open.
        if !self.allow_dml && !q.locks.is_empty() {
            return ControlFlow::Break("locking reads not allowed by policy");
        }
        match check_query(q) {
            Decision::Deny(r) => ControlFlow::Break(r),
            Decision::Allow => ControlFlow::Continue(()),
        }
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<&'static str> {
        match expr {
            Expr::Function(f) => self.check_function(&f.name),
            _ => ControlFlow::Continue(()),
        }
    }

    /// A set-returning function in FROM (`SELECT * FROM pg_ls_dir('.')`) is a
    /// table factor, not an expression.
    fn pre_visit_table_factor(&mut self, tf: &TableFactor) -> ControlFlow<&'static str> {
        match tf {
            TableFactor::Table {
                name,
                args: Some(_),
                ..
            }
            | TableFactor::Function { name, .. } => self.check_function(name),
            _ => ControlFlow::Continue(()),
        }
    }
}

impl PolicyVisitor<'_> {
    fn check_function(&self, name: &ObjectName) -> ControlFlow<&'static str> {
        match denied_function(&var_key(name), self.allow_dml, self.profile) {
            Some(reason) => ControlFlow::Break(reason),
            None => ControlFlow::Continue(()),
        }
    }
}

/// The client-visible transaction status of a session, derived from the
/// statements it ran. Drivers read it from ReadyForQuery (PG) and the OK
/// status flags (MySQL); mysql_async and tokio-postgres don't expose the
/// backend's own copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxnState {
    pub in_txn: bool,
    /// An error aborted the transaction; only ROLLBACK gets out (PG).
    pub failed: bool,
    pub autocommit: bool,
}

impl Default for TxnState {
    fn default() -> Self {
        Self {
            in_txn: false,
            failed: false,
            autocommit: true,
        }
    }
}

/// What one statement does to the session's transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxnEffect {
    Begin,
    End {
        chain: bool,
    },
    ToSavepoint,
    Autocommit(bool),
    Ddl,
    /// A query or DML: opens a transaction when autocommit is off.
    Work,
    /// SET, USE, SHOW, ...: never opens a transaction.
    Other,
}

fn txn_effect(stmt: &Statement) -> TxnEffect {
    let reads = || match stmt {
        // Only the AS SELECT part: a column DEFAULT reads nothing.
        Statement::CreateTable(ct) => ct.query.as_deref().is_some_and(may_read_table),
        _ => may_read_table(stmt),
    };
    match base_txn_effect(stmt) {
        // SET, SHOW ... WHERE or CREATE TEMPORARY TABLE ... AS SELECT with a
        // subquery or function call opens a transaction too.
        TxnEffect::Other if reads() => TxnEffect::Work,
        e => e,
    }
}

fn base_txn_effect(stmt: &Statement) -> TxnEffect {
    use Statement::*;
    match stmt {
        // EXPLAIN ANALYZE runs the statement. Plain EXPLAIN, DESCRIBE, SHOW INDEX and
        // SHOW COLUMNS still hold a metadata lock until the transaction ends
        // under autocommit=0.
        Explain {
            analyze: true,
            statement,
            ..
        } => txn_effect(statement),
        Explain { .. } | ExplainTable { .. } | ShowColumns { .. } => TxnEffect::Work,
        // sqlparser has no SHOW INDEX: it lands here as an identifier list.
        // (SHOW EXTENDED INDEX doesn't parse, so the firewall denies it.)
        ShowVariable { variable }
            if variable.first().is_some_and(|i| {
                matches!(
                    i.value.to_ascii_uppercase().as_str(),
                    "INDEX" | "INDEXES" | "KEYS"
                )
            }) =>
        {
            TxnEffect::Work
        }
        StartTransaction { .. } => TxnEffect::Begin,
        Commit { chain }
        | Rollback {
            chain,
            savepoint: None,
        } => TxnEffect::End { chain: *chain },
        Rollback {
            savepoint: Some(_), ..
        } => TxnEffect::ToSavepoint,
        SetVariable {
            variables, value, ..
        } => assignments(variables, value)
            .into_iter()
            .find(|(n, _)| var_key(n) == "autocommit")
            .and_then(|(_, v)| v.and_then(autocommit_value))
            .map_or(TxnEffect::Other, TxnEffect::Autocommit),
        // MySQL: temporary tables don't implicitly commit.
        CreateTable(ct) if ct.temporary => TxnEffect::Other,
        Drop {
            temporary: true, ..
        } => TxnEffect::Other,
        Query(_) | Insert(_) | Update { .. } | Delete(_) => TxnEffect::Work,
        Truncate { .. }
        | Drop { .. }
        | CreateTable { .. }
        | CreateView { .. }
        | CreateIndex { .. }
        | CreateSchema { .. }
        | CreateDatabase { .. }
        | AlterTable { .. }
        | AlterIndex { .. }
        | AlterView { .. }
        | Grant { .. }
        | Revoke { .. } => TxnEffect::Ddl,
        _ => TxnEffect::Other,
    }
}

/// A subquery, or a function call (a stored function can run one).
// ponytail: built-ins count too, so `SET x = CONCAT(..)` under autocommit=0
// over-reports a transaction; tell built-ins apart if that bites.
fn may_read_table<T: Visit>(node: &T) -> bool {
    struct Finder;
    impl Visitor for Finder {
        type Break = ();
        fn pre_visit_query(&mut self, _: &Query) -> ControlFlow<()> {
            ControlFlow::Break(())
        }
        fn pre_visit_expr(&mut self, e: &Expr) -> ControlFlow<()> {
            if matches!(e, Expr::Function(_)) {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        }
    }
    node.visit(&mut Finder).is_break()
}

fn autocommit_value(e: &Expr) -> Option<bool> {
    match e {
        Expr::Value(Value::Number(n, _)) => n.parse::<i64>().ok().map(|v| v != 0),
        Expr::Value(Value::Boolean(b)) => Some(*b),
        _ => match literal_text(e)?.to_ascii_lowercase().as_str() {
            "on" | "true" | "1" => Some(true),
            "off" | "false" | "0" => Some(false),
            _ => None,
        },
    }
}

impl TxnState {
    /// Update after the backend ran a statement with this effect; `ok` is
    /// whether it succeeded. Only call for statements the backend actually
    /// saw: a firewall deny never reaches it and leaves its transaction
    /// untouched.
    pub fn apply(&mut self, effects: &[TxnEffect], ok: bool, profile: &PolicyProfile) {
        for &e in effects {
            self.apply_one(e, ok, profile);
        }
    }

    fn apply_one(&mut self, effect: TxnEffect, ok: bool, profile: &PolicyProfile) {
        if !ok {
            match effect {
                // A failed COMMIT still ends the transaction (rolled back).
                TxnEffect::End { .. } => {
                    self.in_txn = false;
                    self.failed = false;
                }
                // MySQL commits before it runs the DDL, so even a failed one
                // has ended the transaction.
                TxnEffect::Ddl if profile.ddl_commits => self.in_txn = false,
                _ if self.in_txn && profile.error_aborts_txn => self.failed = true,
                // With autocommit off, InnoDB opens the transaction even for
                // a statement that then fails, and keeps its locks.
                TxnEffect::Work if !self.autocommit && !profile.error_aborts_txn => {
                    self.in_txn = true
                }
                _ => {}
            }
            return;
        }
        // Inside a failed PG transaction everything but ROLLBACK errors, so
        // any success means it is no longer failed.
        self.failed = false;
        match effect {
            TxnEffect::Begin => {
                self.in_txn = true;
                self.failed = false;
            }
            TxnEffect::End { chain } => {
                self.in_txn = chain;
                self.failed = false;
            }
            TxnEffect::ToSavepoint => self.failed = false,
            TxnEffect::Autocommit(on) => {
                // Only a switch from off to on commits; SET autocommit=1 when
                // it is already on leaves an explicit BEGIN open.
                if on && !self.autocommit {
                    self.in_txn = false;
                }
                self.autocommit = on;
            }
            TxnEffect::Ddl if profile.ddl_commits => self.in_txn = false,
            TxnEffect::Ddl | TxnEffect::Work => {
                if !self.autocommit {
                    self.in_txn = true;
                }
            }
            TxnEffect::Other => {}
        }
    }

    /// The backend rolled the transaction back on its own (MySQL deadlock).
    pub fn rolled_back(&mut self) {
        self.in_txn = false;
        self.failed = false;
    }
}

fn check_statement(
    stmt: &Statement,
    allow_dml: bool,
    allow_ddl: bool,
    allow_admin: bool,
    profile: &PolicyProfile,
) -> Decision {
    use Statement::*;
    match stmt {
        // --- always-allowed reads ---
        // The body (OUTFILE, nested DML) is checked by PolicyVisitor.
        Query(_) => Decision::Allow,
        ExplainTable { .. } => Decision::Allow,
        Explain { statement, .. } => {
            check_statement(statement, allow_dml, allow_ddl, allow_admin, profile)
        }
        ShowCreate { .. }
        | ShowColumns { .. }
        | ShowTables { .. }
        | ShowFunctions { .. }
        | ShowStatus { .. }
        | ShowVariables { .. }
        | ShowVariable { .. }
        | ShowDatabases { .. }
        | ShowSchemas { .. }
        | ShowCollation { .. } => Decision::Allow,
        Use { .. } => Decision::Allow,
        SetNames { charset_name, .. } if safe_charset(charset_name, profile) => Decision::Allow,
        SetNames { .. } => Decision::Deny("this client charset is not allowed"),
        SetNamesDefault { .. } => Decision::Deny("this client charset is not allowed"),
        SetVariable {
            local,
            variables,
            value,
            ..
        } => check_set(*local, variables, value, allow_dml, profile),

        // --- gated kinds ---
        Insert { .. } | Update { .. } | Delete { .. } if allow_dml => Decision::Allow,
        Insert { .. } | Update { .. } | Delete { .. } => {
            Decision::Deny("DML not allowed by policy")
        }

        Truncate { .. }
        | Drop { .. }
        | CreateTable { .. }
        | CreateView { .. }
        | CreateIndex { .. }
        | CreateSchema { .. }
        | CreateDatabase { .. }
        | AlterTable { .. }
        | AlterIndex { .. }
        | AlterView { .. }
            if allow_ddl =>
        {
            Decision::Allow
        }
        Truncate { .. }
        | Drop { .. }
        | CreateTable { .. }
        | CreateView { .. }
        | CreateIndex { .. }
        | CreateSchema { .. }
        | CreateDatabase { .. }
        | AlterTable { .. }
        | AlterIndex { .. }
        | AlterView { .. } => Decision::Deny("DDL not allowed by policy"),

        Grant { .. } | Revoke { .. } if allow_admin => Decision::Allow,
        Grant { .. } | Revoke { .. } => Decision::Deny("admin not allowed by policy"),

        // Transactions: harmless under ReadOnly (no writes will succeed
        // anyway) but allowing them keeps clients that wrap SELECTs in
        // BEGIN/COMMIT working.
        //
        // A read-only env's sessions are read-only on the server too; the
        // client must not switch that off.
        StartTransaction { modes, .. } | SetTransaction { modes, .. }
            if !allow_dml
                && !allow_ddl
                && !allow_admin
                && modes.contains(&TransactionMode::AccessMode(
                    TransactionAccessMode::ReadWrite,
                )) =>
        {
            Decision::Deny("READ WRITE not allowed by policy")
        }
        StartTransaction { .. } | Commit { .. } | Rollback { .. } | Savepoint { .. } => {
            Decision::Allow
        }
        SetTransaction { modes, .. }
            if !allow_dml
                && profile.serializable_locks
                && modes.contains(&TransactionMode::IsolationLevel(
                    TransactionIsolationLevel::Serializable,
                )) =>
        {
            Decision::Deny(SERIALIZABLE_DENIED)
        }
        SetTransaction { .. } => Decision::Allow,

        // Default: deny anything we haven't explicitly allowed. Forces an
        // affirmative decision when sqlparser learns a new variant.
        _ => Decision::Deny("statement kind not allowed by policy"),
    }
}

fn check_query(q: &Query) -> Decision {
    // `SELECT ... INTO` only ever hangs off a Select node, so the
    // recursive Query/SetOperation/Select walk below is complete for it.
    // Dangerous functions are checked by PolicyVisitor.
    if let Some(d) = scan_select_for_outfile(&q.body) {
        return d;
    }
    Decision::Allow
}

fn scan_select_for_outfile(body: &SetExpr) -> Option<Decision> {
    match body {
        SetExpr::Select(sel) => {
            if sel.into.is_some() {
                // The parsed target is a variable or table: sqlparser rejects
                // OUTFILE/DUMPFILE before this, as an unsupported statement.
                return Some(Decision::Deny("SELECT ... INTO not allowed"));
            }
            None
        }
        SetExpr::Query(q) => scan_select_for_outfile(&q.body),
        SetExpr::SetOperation { left, right, .. } => {
            scan_select_for_outfile(left).or_else(|| scan_select_for_outfile(right))
        }
        _ => None,
    }
}

/// Last path segment of an ObjectName, lowercased (`@@global.sql_mode` →
/// `sql_mode`, `@x` → `@x`).
fn var_key(name: &ObjectName) -> String {
    name.0
        .last()
        .map(|i| i.value.to_ascii_lowercase())
        .unwrap_or_default()
}

/// Every `(variable, value)` a SET assigns. sqlparser parses MySQL
/// `SET a=1, b=2` as variable `a` with values `[1, b = 2]`, so later
/// assignments hide in the value list as binary expressions. `b = x = y` nests
/// as `(b = x) = y`, so the name is the leftmost operand of any binary chain,
/// whatever the operator; a comparison that merely reads a variable is checked
/// too, which only ever over-denies. The value is known only for the plain
/// `name = expr` shape.
fn assignments<'a>(
    vars: &OneOrManyWithParens<ObjectName>,
    values: &'a [Expr],
) -> Vec<(ObjectName, Option<&'a Expr>)> {
    let mut out: Vec<(ObjectName, Option<&Expr>)> = match vars {
        OneOrManyWithParens::One(n) => vec![(n.clone(), values.first())],
        OneOrManyWithParens::Many(v) => v.iter().map(|n| (n.clone(), None)).collect(),
    };
    for v in values {
        let mut e = v;
        while let Expr::BinaryOp { left, .. } = e {
            e = left;
        }
        if std::ptr::eq(e, v) {
            continue;
        }
        let name = match e {
            Expr::Identifier(i) => ObjectName(vec![i.clone()]),
            Expr::CompoundIdentifier(p) => ObjectName(p.clone()),
            _ => continue,
        };
        let value = match v {
            Expr::BinaryOp {
                left,
                op: BinaryOperator::Eq,
                right,
            } if std::ptr::eq(left.as_ref(), e) => Some(right.as_ref()),
            _ => None,
        };
        out.push((name, value));
    }
    out
}

const SERIALIZABLE_DENIED: &str = "SERIALIZABLE (locking reads) not allowed by policy";

fn check_set(
    local: bool,
    vars: &OneOrManyWithParens<ObjectName>,
    values: &[Expr],
    allow_dml: bool,
    profile: &PolicyProfile,
) -> Decision {
    let safe_set_vars = profile.safe_set_vars;
    if local {
        return Decision::Deny("SET LOCAL not allowed by policy");
    }
    let assigned = assignments(vars, values);
    // MySQL applies each in order: an off-then-on pair commits, and another
    // value that reads a table opens a transaction. The proxy models one
    // transaction effect per statement.
    // Raw values, not assigned's: an odd shape (`a = 1 OR EXISTS(...)`) has
    // no plain value there.
    let autocommits = assigned
        .iter()
        .filter(|(n, _)| var_key(n) == "autocommit")
        .count();
    if autocommits > 1 || (autocommits == 1 && values.iter().any(may_read_table)) {
        return Decision::Deny("set autocommit once, without values that read tables");
    }
    for (n, value) in assigned {
        let full = n.to_string().to_ascii_lowercase();
        // Reject GLOBAL scope and user-defined variables outright.
        if full.contains("@@global") || full.contains("global.") {
            return Decision::Deny("SET GLOBAL not allowed by policy");
        }
        if full.starts_with('@') {
            return Decision::Deny("setting user-defined variables not allowed");
        }
        let key = var_key(&n);
        if !safe_set_vars.contains(&key.as_str()) {
            return Decision::Deny("this session variable is not on the allowlist");
        }
        let text = value.and_then(literal_text);
        let charset_ok = if CHARSET_VARS.contains(&key.as_str()) {
            text.is_some_and(|t| safe_charset(t, profile))
        } else if key == "collation_connection" {
            text.is_some_and(|t| safe_collation(t, profile))
        } else {
            true
        };
        if !charset_ok {
            return Decision::Deny("this client charset is not allowed");
        }
        // The proxy reports autocommit to the client from this value, so it
        // must be one it can read.
        if key == "autocommit" && value.and_then(autocommit_value).is_none() {
            return Decision::Deny("autocommit must be set to a plain 0/1/ON/OFF");
        }
        if matches!(key.as_str(), "transaction_isolation" | "tx_isolation")
            && !allow_dml
            && profile.serializable_locks
            && text.is_none_or(|t| {
                t.to_ascii_lowercase().replace(['-', ' '], "") == "serializable"
                    || !t
                        .bytes()
                        .all(|b| b.is_ascii_alphabetic() || b == b'-' || b == b' ')
            })
        {
            return Decision::Deny(SERIALIZABLE_DENIED);
        }
    }
    // Values are still subject to the dangerous-function scan in
    // PolicyVisitor, so `SET autocommit = LOAD_FILE('x')` is caught there.
    Decision::Allow
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evaluate(sql: &str, policy: &Policy) -> Decision {
        super::evaluate(sql, policy, &MYSQL_PROFILE)
    }

    fn deny(sql: &str) {
        let d = evaluate(sql, &Policy::ReadOnly);
        assert!(
            matches!(d, Decision::Deny(_)),
            "expected Deny for {sql:?}, got {d:?}"
        );
    }
    fn allow(sql: &str) {
        let d = evaluate(sql, &Policy::ReadOnly);
        assert_eq!(d, Decision::Allow, "expected Allow for {sql:?}, got {d:?}");
    }

    /// A read-only env's sessions are read-only on the server: the client must
    /// not switch that off.
    #[test]
    fn read_only_env_cannot_ask_for_read_write() {
        let both = [&MYSQL_PROFILE, &PG_PROFILE];
        let custom = Policy::Custom {
            allow_dml: false,
            allow_ddl: true,
            allow_admin: false,
        };
        for sql in [
            "START TRANSACTION READ WRITE",
            "start transaction read write",
            "BEGIN READ WRITE",
            "BEGIN ISOLATION LEVEL READ COMMITTED, READ WRITE",
            "START TRANSACTION READ ONLY, READ WRITE",
            "SET TRANSACTION READ WRITE",
            "SET SESSION TRANSACTION READ WRITE",
            "SET GLOBAL TRANSACTION READ WRITE",
            "SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE",
            "SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE",
            "SET transaction_read_only = 0",
            "SET SESSION transaction_read_only = 0",
            "SET @@session.transaction_read_only = 0",
            "SET tx_read_only = 0",
            "SET default_transaction_read_only = off",
            "SET default_transaction_read_only TO off",
        ] {
            for p in both {
                assert!(
                    !super::evaluate(sql, &Policy::ReadOnly, p).is_allow(),
                    "{sql}"
                );
            }
        }
        let set_config = "SELECT set_config('transaction_read_only', 'off', false)";
        assert!(!super::evaluate(set_config, &Policy::ReadOnly, &PG_PROFILE).is_allow());
        for p in both {
            for sql in [
                "START TRANSACTION READ ONLY",
                "BEGIN",
                "SET TRANSACTION READ ONLY",
            ] {
                assert!(
                    super::evaluate(sql, &Policy::ReadOnly, p).is_allow(),
                    "{sql}"
                );
            }
            let rw = "START TRANSACTION READ WRITE";
            assert!(super::evaluate(rw, &Policy::ReadWrite, p).is_allow());
            assert!(super::evaluate(rw, &custom, p).is_allow());
        }
        for sql in [
            "SELECT NEXTVAL(s)",
            "SELECT SETVAL(s, 5)",
            "SELECT NEXT VALUE FOR s",
        ] {
            assert!(
                !super::evaluate(sql, &Policy::ReadOnly, &MYSQL_PROFILE).is_allow(),
                "{sql}"
            );
        }
    }

    #[test]
    fn mysql_token_ends_agree() {
        let eval = |sql| super::evaluate(sql, &Policy::ReadOnly, &MYSQL_PROFILE);
        for sql in [
            "SELECT @'x'; DELETE FROM t -- '",
            "SELECT @\"x\"; DELETE FROM t -- \"",
            "SELECT @`x`; DELETE FROM t -- `",
            "SELECT @@`version`; DELETE FROM t -- `",
            "SELECT @; DELETE FROM t",
            "SELECT @/*'*/a; DELETE FROM t -- '",
            "SELECT @#'
 a; DELETE FROM t -- '",
            "SELECT @
'x'",
            "SELECT 1e5L",
            "SELECT 1.5INTO @a",
            "SELECT 1.INTO @a",
            "SELECT .5INTO @a",
            "SELECT t .5INTO @a",
            "SELECT `t`.5INTO @a",
            "SELECT 1.5FROM t",
            "SELECT 1 INTO@a",
            "SELECT @a@b",
            "SELECT @@@a",
            "SELECT @é",
            "SELECT 0b01.5x",
        ] {
            assert!(!eval(sql).is_allow(), "{sql}");
        }
        for sql in [
            "SELECT @a, @a.b, @_x$1, @@version, @@session.sql_mode, @@global.port",
            "SELECT 'a@b.c', é, `a'b`, t.1a, 1e5, 1.5, .5 FROM t",
        ] {
            assert_eq!(eval(sql), Decision::Allow, "{sql}");
        }
    }

    #[test]
    fn select_allowed() {
        allow("SELECT 1");
    }
    #[test]
    fn select_with_where() {
        allow("SELECT id FROM t WHERE x = 1");
    }
    #[test]
    fn show_tables_allowed() {
        allow("SHOW TABLES");
    }
    #[test]
    fn use_db_allowed() {
        allow("USE app");
    }
    #[test]
    fn explain_select_allowed() {
        allow("EXPLAIN SELECT * FROM t");
    }

    #[test]
    fn update_denied() {
        deny("UPDATE t SET x=1");
    }
    #[test]
    fn delete_denied() {
        deny("DELETE FROM t");
    }
    #[test]
    fn drop_denied() {
        deny("DROP TABLE t");
    }
    #[test]
    fn truncate_denied() {
        deny("TRUNCATE TABLE t");
    }
    #[test]
    fn alter_denied() {
        deny("ALTER TABLE t ADD COLUMN c INT");
    }
    #[test]
    fn grant_denied() {
        deny("GRANT ALL ON *.* TO 'x'@'%'");
    }
    #[test]
    fn create_table_denied() {
        deny("CREATE TABLE t (x INT)");
    }

    #[test]
    fn leading_comment_delete_denied() {
        deny("/* harmless */ DELETE FROM t");
    }
    #[test]
    fn line_comment_drop_denied() {
        deny("-- ok\nDROP TABLE t");
    }
    #[test]
    fn whitespace_delete_denied() {
        deny("   \n\t  DELETE FROM t");
    }
    #[test]
    fn stacked_statements_denied() {
        deny("SELECT 1; DELETE FROM t");
    }
    #[test]
    fn select_into_outfile_denied() {
        deny("SELECT * FROM t INTO OUTFILE '/tmp/x'");
    }
    #[test]
    fn use_of_one_identifier_leaves_its_database() {
        for (sql, db) in [
            ("USE db", "db"),
            ("/* app */ use `my-db`;", "my-db"),
            ("-- tag\nuse db", "db"),
            ("USE `a``b`", "a`b"),
        ] {
            let left = check(sql, &Policy::ReadOnly, &MYSQL_PROFILE).2;
            assert_eq!(left, Leaves::Database(db.into()), "{sql}");
        }
        for sql in ["USE a.b", "USE a; USE b", "useful"] {
            let left = check(sql, &Policy::ReadOnly, &MYSQL_PROFILE).2;
            assert_eq!(left, Leaves::MaybeState, "{sql}");
        }
    }

    #[test]
    fn is_query_is_only_reads() {
        for sql in [
            "SELECT SLEEP(1)",
            "WITH x AS (SELECT 1) SELECT * FROM x",
            "SELECT 1; SELECT 2",
        ] {
            assert!(is_query(sql, &MYSQL_PROFILE), "{sql}");
        }
        for sql in [
            "INSERT INTO t (x) VALUES (1) RETURNING id",
            "WITH x AS (SELECT 1 AS a) INSERT INTO t SELECT a FROM x",
            "SELECT 1; DELETE FROM t",
            "SHOW TABLES",
            "",
            "not sql",
        ] {
            assert!(!is_query(sql, &MYSQL_PROFILE), "{sql}");
        }
    }

    #[test]
    fn leaves_no_state_only_for_plain_reads() {
        let leaves_no_state =
            |sql| check(sql, &Policy::ReadWrite, &MYSQL_PROFILE).2 == Leaves::Nothing;
        for sql in [
            "SELECT 1",
            "select count(*), max(id), CONCAT(a, b) from t where d > NOW() group by a",
            "SELECT * FROM (SELECT 1 AS x) s JOIN t ON t.id = s.x",
            "SELECT a FROM t WHERE id IN (1, 2) AND (b = 1 OR c = 2)",
            "WITH x AS (SELECT 1) SELECT * FROM x",
            "SELECT CONNECTION_ID()",
            "SELECT /* why */ 1 -- note",
            "SHOW TABLES",
            "SHOW WARNINGS",
            "EXPLAIN SELECT * FROM t",
            "DESCRIBE t",
            "SELECT @@session.sql_mode",
        ] {
            assert!(leaves_no_state(sql), "{sql}");
        }
        for sql in [
            "USE db",
            "SET NAMES utf8mb4",
            "SET SESSION group_concat_max_len = 5",
            "BEGIN",
            "SELECT GET_LOCK('x', 1)",
            "SELECT my_stored_fn(1)",
            "SELECT LAST_INSERT_ID(5)",
            "SELECT FOUND_ROWS()",
            "SELECT * FROM t FOR UPDATE",
            "SELECT * FROM t WHERE id IN (SELECT f(id) FROM u)",
            "EXPLAIN ANALYZE SELECT 1",
            "CREATE TEMPORARY TABLE x (a INT)",
            "INSERT INTO t VALUES (1)",
            "SELECT @x := 1",
            // With IGNORE_SPACE off, each of these may call a stored function.
            "SELECT COUNT (1)",
            "SELECT COUNT/**/(1)",
            "SELECT COUNT\n(1)",
            "SELECT `count`(1)",
            "SELECT `count` (1)",
            "SELECT db.count(1)",
            "SELECT db.concat('a')",
            "",
            "not sql",
            // Denied: never sent, so never clean.
            "SELECT 1; SELECT 2",
        ] {
            assert!(!leaves_no_state(sql), "{sql}");
        }
        // An unreset connection pins these off: a client can't turn them on.
        for sql in [
            "SET profiling = 1",
            "SET SESSION profiling_history_size = 100",
        ] {
            assert!(!evaluate(sql, &Policy::ReadOnly).is_allow(), "{sql}");
            assert!(!leaves_no_state(sql), "{sql}");
        }
    }

    /// Deny reasons name what was actually refused.
    #[test]
    fn deny_reasons_are_accurate() {
        let reason = |sql| evaluate(sql, &Policy::ReadOnly).reason();
        assert_eq!(
            reason("SELECT 1 INTO @v"),
            Some("SELECT ... INTO not allowed")
        );
        for sql in [
            "DO 1",
            "XA START 'x'",
            "SELECT * FROM t INTO OUTFILE '/tmp/x'",
        ] {
            let r = reason(sql);
            assert!(
                r.is_some() && r != Some("SELECT ... INTO not allowed"),
                "{sql}: {r:?}"
            );
        }
    }
    #[test]
    fn load_file_denied() {
        deny("SELECT LOAD_FILE('/etc/passwd')");
    }

    #[test]
    fn readwrite_policy_allows_update() {
        assert_eq!(
            evaluate("UPDATE t SET x=1", &Policy::ReadWrite),
            Decision::Allow
        );
    }
    #[test]
    fn readwrite_still_denies_ddl() {
        assert!(matches!(
            evaluate("DROP TABLE t", &Policy::ReadWrite),
            Decision::Deny(_)
        ));
    }

    #[test]
    fn unparseable_denied() {
        let d = evaluate("\x00\x00", &Policy::ReadOnly);
        assert!(matches!(d, Decision::Deny(_)));
    }

    // --- regression: AST-firewall bypasses found in the 2026-05 audit ---

    #[test]
    fn load_file_wrapped_in_function_denied() {
        deny("SELECT IFNULL(LOAD_FILE('/etc/passwd'), 0)");
        deny("SELECT CONCAT('x', LOAD_FILE('/etc/passwd'))");
        deny("SELECT HEX(LOAD_FILE('/etc/shadow'))");
    }
    #[test]
    fn load_file_in_having_denied() {
        deny("SELECT id FROM t GROUP BY id HAVING LOAD_FILE('/etc/passwd') IS NOT NULL");
    }
    #[test]
    fn load_file_in_where_subquery_denied() {
        deny("SELECT 1 FROM t WHERE x IN (SELECT LOAD_FILE('/etc/passwd'))");
    }
    #[test]
    fn load_file_in_join_on_denied() {
        deny("SELECT 1 FROM a JOIN b ON a.id = b.id AND LOAD_FILE('/x') IS NULL");
    }
    #[test]
    fn load_file_in_order_by_denied() {
        deny("SELECT id FROM t ORDER BY LOAD_FILE('/etc/passwd')");
    }
    #[test]
    fn load_file_in_cte_denied() {
        deny("WITH c AS (SELECT LOAD_FILE('/etc/passwd') v) SELECT * FROM c");
    }
    #[test]
    fn load_file_in_case_denied() {
        deny("SELECT CASE WHEN 1=1 THEN LOAD_FILE('/x') ELSE 0 END");
    }
    #[test]
    fn sys_exec_denied() {
        deny("SELECT sys_exec('rm -rf /')");
        deny("SELECT sys_eval('id')");
    }

    #[test]
    fn set_user_variable_to_load_file_denied() {
        deny("SET @x = LOAD_FILE('/etc/passwd')");
    }
    #[test]
    fn set_user_variable_denied() {
        deny("SET @x = 1");
    }
    #[test]
    fn set_sql_mode_denied() {
        deny("SET sql_mode = ''");
        deny("SET SESSION sql_mode = 'ANSI'");
    }
    #[test]
    fn set_global_denied() {
        deny("SET GLOBAL max_connections = 1");
        deny("SET @@GLOBAL.sql_log_bin = 0");
    }
    #[test]
    fn set_sql_log_bin_denied() {
        deny("SET sql_log_bin = 0");
    }
    #[test]
    fn set_allowlisted_session_vars_allowed() {
        allow("SET autocommit = 1");
        allow("SET time_zone = '+00:00'");
        allow("SET sql_safe_updates = 1");
        allow("SET NAMES utf8mb4");
        allow("SET character_set_results = NULL");
    }

    #[test]
    fn explain_hides_no_bypass() {
        deny("EXPLAIN SELECT LOAD_FILE('/etc/passwd')");
    }

    // --- regression: 2026-10 review ---

    fn pg(sql: &str, policy: &Policy) -> Decision {
        super::evaluate(sql, policy, &PG_PROFILE)
    }

    #[test]
    fn dml_inside_cte_denied() {
        // Asserting the reason proves these parse and are caught as DML, not
        // denied by accident as unparseable.
        const DML: Decision = Decision::Deny("DML not allowed by policy");
        assert_eq!(
            evaluate("WITH a AS (SELECT 1) UPDATE t SET x=1", &Policy::ReadOnly),
            DML
        );
        assert_eq!(
            evaluate(
                "WITH a AS (SELECT 1) INSERT INTO t VALUES (1)",
                &Policy::ReadOnly
            ),
            DML
        );
        for sql in [
            "WITH x AS (UPDATE t SET a=1 RETURNING *) SELECT * FROM x",
            "WITH x AS (INSERT INTO t VALUES (1) RETURNING *) SELECT * FROM x",
            "WITH a AS (SELECT 1) UPDATE t SET x=1",
        ] {
            assert_eq!(pg(sql, &Policy::ReadOnly), DML, "{sql}");
        }
        // sqlparser 0.52 can't parse DELETE in a CTE; still denied.
        assert!(!pg(
            "WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x",
            &Policy::ReadOnly
        )
        .is_allow());
    }

    #[test]
    fn dml_inside_cte_allowed_when_policy_allows_dml() {
        assert_eq!(
            pg(
                "WITH x AS (UPDATE t SET a=1 RETURNING *) SELECT * FROM x",
                &Policy::ReadWrite
            ),
            Decision::Allow
        );
    }

    #[test]
    fn plain_cte_select_allowed() {
        allow("WITH c AS (SELECT id FROM t) SELECT * FROM c");
        assert!(pg("WITH c AS (SELECT 1) SELECT * FROM c", &Policy::ReadOnly).is_allow());
    }

    #[test]
    fn mysql_executable_comments_denied() {
        deny("SELECT * FROM t /*!50000 INTO OUTFILE '/tmp/x' */");
        deny("SELECT 1 /*!50000 , LOAD_FILE('/etc/passwd') */");
        deny("SELECT 1 /*! ; DELETE FROM t */");
        deny("SELECT 1 /*M!100000 , LOAD_FILE('/etc/passwd') */");
    }

    #[test]
    fn mysql_dash_dash_without_space_denied() {
        deny("SELECT 1 --1, LOAD_FILE('/etc/passwd')");
    }

    #[test]
    fn mysql_nested_comment_denied() {
        // MySQL ends the comment at the first `*/` and runs LOAD_FILE.
        deny("SELECT 1 /* /* */ , LOAD_FILE('/etc/passwd') # */");
    }

    #[test]
    fn hidden_code_refusals_say_what_to_change() {
        for (sql, says) in [
            ("SELECT 1 /*!50000 , 2 */", "/*!"),
            ("SELECT 1 /*M!100000 , 2 */", "/*!"),
            ("SELECT 1 /* /* */ */", "inside a comment"),
            ("SELECT /*+ SET_VAR(sort_buffer_size=1) */ 1", "SET_VAR"),
            ("SELECT 1 --1", "after the --"),
            ("SELECT @;", "@ variable"),
            ("SELECT 1 INTO@a", "@ variable"),
            ("SELECT 1.5INTO", "number"),
            ("SELECT 1e5L", "number"),
        ] {
            match evaluate(sql, &Policy::ReadWrite) {
                Decision::Deny(reason) => assert!(reason.contains(says), "{sql}: {reason}"),
                other => panic!("{sql}: {other:?}"),
            }
        }
    }

    #[test]
    fn ordinary_comments_and_comment_like_strings_allowed() {
        allow("SELECT 1 -- trailing comment");
        allow("SELECT 1 --\nFROM DUAL");
        allow("SELECT 1 /* plain */");
        allow("SELECT 1 # hash comment");
        allow("SELECT '/*!50000 x */', '--1'");
    }

    #[test]
    fn multi_assignment_set_checks_every_variable() {
        const NOT_LISTED: Decision =
            Decision::Deny("this session variable is not on the allowlist");
        assert_eq!(
            evaluate("SET autocommit=1, sql_mode=''", &Policy::ReadOnly),
            NOT_LISTED
        );
        assert_eq!(
            evaluate(
                "SET time_zone='+00:00', foreign_key_checks=0",
                &Policy::ReadOnly
            ),
            NOT_LISTED
        );
        deny("SET autocommit=1, @x=1");
        deny("SET autocommit=1, @@global.sql_log_bin=0");
        allow("SET autocommit=1, time_zone='+00:00'");
    }

    #[test]
    fn pg_dangerous_builtins_denied() {
        for sql in [
            "SELECT set_config('search_path','evil',false)",
            "SELECT pg_ls_waldir()",
            "SELECT lo_get(1234)",
            "SELECT lo_from_bytea(0, 'x')",
            "SELECT dblink_connect('host=evil')",
            "SELECT pg_terminate_backend(1)",
            "SELECT pg_reload_conf()",
            "SELECT nextval('s')",
            "SELECT query_to_xml('DELETE FROM t RETURNING 1', true, false, '')",
        ] {
            assert!(!pg(sql, &Policy::ReadOnly).is_allow(), "{sql}");
        }
    }

    #[test]
    fn dangerous_function_in_from_clause_denied() {
        for sql in [
            "SELECT * FROM pg_ls_dir('.')",
            "SELECT * FROM pg_ls_waldir()",
            "SELECT * FROM dblink('host=evil', 'SELECT 1') AS t(x int)",
            "SELECT * FROM t, LATERAL pg_ls_dir('.') AS d",
        ] {
            assert!(!pg(sql, &Policy::ReadOnly).is_allow(), "{sql}");
        }
        assert!(pg("SELECT * FROM generate_series(1, 3)", &Policy::ReadOnly).is_allow());
    }

    #[test]
    fn set_assignment_hidden_behind_nested_comparison_denied() {
        deny("SET autocommit=1, sql_mode = '' = ''");
        deny("SET autocommit=1, sql_mode = 1 + 1");
        deny("SET autocommit=1, sql_mode := ''");
    }

    #[test]
    fn dash_dash_followed_by_unicode_space_denied() {
        deny("SELECT 1 --\u{a0}, LOAD_FILE('/etc/passwd')");
        deny("SELECT 1 --\u{85}, LOAD_FILE('/etc/passwd')");
    }

    #[test]
    fn multibyte_client_charsets_denied() {
        deny("SET NAMES gbk");
        deny("SET NAMES sjis");
        deny("SET character_set_client = 'big5'");
        deny("SET autocommit=1, character_set_connection='gbk'");
        allow("SET NAMES utf8mb4");
        allow("SET NAMES ascii");
        for sql in ["SET client_encoding = 'SJIS'", "SET NAMES 'BIG5'"] {
            assert!(!pg(sql, &Policy::ReadOnly).is_allow(), "{sql}");
        }
        for sql in [
            "SET client_encoding = 'UTF8'",
            "SET client_encoding TO 'utf-8'",
        ] {
            assert!(pg(sql, &Policy::ReadOnly).is_allow(), "{sql}");
        }
    }

    /// Drive a TxnState the way the routers do: effect from `check`.
    trait Run {
        fn after(&mut self, sql: &str, ok: bool, profile: &PolicyProfile);
    }
    impl Run for TxnState {
        fn after(&mut self, sql: &str, ok: bool, profile: &PolicyProfile) {
            let (_, effects, _) = check(sql, &Policy::ReadWrite, profile);
            self.apply(&effects, ok, profile);
        }
    }

    #[test]
    fn txn_state_tracks_begin_error_and_rollback() {
        let mut t = TxnState::default();
        t.after("SELECT 1", true, &PG_PROFILE);
        assert!(!t.in_txn);
        t.after("BEGIN", true, &PG_PROFILE);
        assert!(t.in_txn && !t.failed);
        t.after("SELECT boom", false, &PG_PROFILE);
        assert!(t.failed, "a PG error aborts the transaction");
        t.after("ROLLBACK", true, &PG_PROFILE);
        assert_eq!(t, TxnState::default());

        let mut m = TxnState::default();
        m.after("START TRANSACTION", true, &MYSQL_PROFILE);
        m.after("SELECT boom", false, &MYSQL_PROFILE);
        assert!(
            m.in_txn && !m.failed,
            "a MySQL error leaves the transaction open"
        );
        m.after("COMMIT", true, &MYSQL_PROFILE);
        assert!(!m.in_txn);
        m.after("SET autocommit = 0", true, &MYSQL_PROFILE);
        assert!(!m.autocommit && !m.in_txn);
        m.after("SELECT 1", true, &MYSQL_PROFILE);
        assert!(
            m.in_txn,
            "with autocommit off any statement opens a transaction"
        );
        m.after("SET autocommit = 1", true, &MYSQL_PROFILE);
        assert!(m.autocommit && !m.in_txn);
    }

    #[test]
    fn txn_state_reads_every_autocommit_spelling_and_ddl_commit() {
        for off in [
            "SET autocommit = 0",
            "SET autocommit = 'OFF'",
            "SET autocommit = off",
            "SET autocommit = false",
            "SET time_zone = '+00:00', autocommit = 0",
        ] {
            let mut m = TxnState::default();
            m.after(off, true, &MYSQL_PROFILE);
            assert!(!m.autocommit, "{off}");
        }
        let mut m = TxnState::default();
        m.after("BEGIN", true, &MYSQL_PROFILE);
        m.after("CREATE TABLE t (x INT)", true, &MYSQL_PROFILE);
        assert!(!m.in_txn, "MySQL DDL implicitly commits");
        let mut p = TxnState::default();
        p.after("BEGIN", true, &PG_PROFILE);
        p.after("CREATE TABLE t (x INT)", true, &PG_PROFILE);
        assert!(p.in_txn, "Postgres DDL is transactional");
    }

    #[test]
    fn txn_state_round3_cases() {
        let my = &MYSQL_PROFILE;
        let mut m = TxnState::default();
        m.after("SET autocommit = 0", true, my);
        m.after("SET time_zone = '+00:00'", true, my);
        assert!(!m.in_txn, "SET does not open a transaction");
        m.after("SELECT 1", true, my);
        assert!(m.in_txn);

        let mut m = TxnState::default();
        m.after("BEGIN", true, my);
        m.after("CREATE TEMPORARY TABLE t (x INT)", true, my);
        assert!(m.in_txn, "temporary tables don't commit");
        m.after("ALTER TABLE missing ADD c INT", false, my);
        assert!(!m.in_txn, "a failed DDL already committed");

        let mut p = TxnState::default();
        let (_, effects, _) = check("BEGIN; SELECT 1", &Policy::ReadWrite, &PG_PROFILE);
        p.apply(&effects, true, &PG_PROFILE);
        assert!(p.in_txn, "every statement of a batch counts");
    }

    #[test]
    fn txn_state_round4_cases() {
        let mut p = TxnState::default();
        p.after("BEGIN", true, &PG_PROFILE);
        p.after("COMMIT", false, &PG_PROFILE);
        assert_eq!(
            p,
            TxnState::default(),
            "a failed COMMIT ends the transaction"
        );
        deny("BEGIN; SELECT 1");
        assert!(!pg("BEGIN; SELECT 1/0", &Policy::ReadWrite).is_allow());
        assert!(!pg(
            "COMMIT; SELECT 1",
            &Policy::Custom {
                allow_dml: true,
                allow_ddl: true,
                allow_admin: false
            }
        )
        .is_allow());
    }

    #[test]
    fn pg_denied_function_called_as_an_attribute() {
        for sql in [
            "SELECT ('s'::regclass).nextval",
            "SELECT s.nextval FROM regclass('s') s",
            "SELECT (ARRAY['s'::regclass])[1].nextval",
            "SELECT s . \"nextval\" FROM regclass('s') s",
            "SELECT 1 FROM regclass('s') s WHERE s.NEXTVAL > 0",
        ] {
            assert!(
                !super::evaluate(sql, &Policy::ReadOnly, &PG_PROFILE).is_allow(),
                "{sql}"
            );
        }
        let nextval = "SELECT s.nextval FROM regclass('s') s";
        assert!(super::evaluate(nextval, &Policy::ReadWrite, &PG_PROFILE).is_allow());
        let file = "SELECT f.pg_read_file FROM unnest(ARRAY['/etc/passwd']) f";
        assert!(!super::evaluate(file, &Policy::ReadWrite, &PG_PROFILE).is_allow());
        // Without a dot it is only a column.
        assert!(
            super::evaluate("SELECT nextval FROM t", &Policy::ReadOnly, &PG_PROFILE).is_allow()
        );
    }

    #[test]
    fn pg_client_encoding_is_utf8_only() {
        for sql in [
            "SET client_encoding = 'LATIN1'",
            "SET NAMES 'LATIN1'",
            "SET client_encoding = 'SQL_ASCII'",
        ] {
            assert!(!pg(sql, &Policy::ReadOnly).is_allow(), "{sql}");
        }
        deny("SET NAMES latin1");
        allow("SET NAMES utf8mb4");
    }

    #[test]
    fn txn_state_round5_cases() {
        let my = &MYSQL_PROFILE;
        let mut m = TxnState::default();
        m.after("BEGIN", true, my);
        m.after("SET autocommit = 1", true, my);
        assert!(m.in_txn, "autocommit already on: BEGIN stays open");

        let mut m = TxnState::default();
        m.after("SET autocommit = 0", true, my);
        m.after("INSERT INTO t VALUES (1)", false, my);
        assert!(m.in_txn, "a failed statement still opened the transaction");

        let mut m = TxnState::default();
        m.after("SET autocommit = 0", true, my);
        m.after("EXPLAIN ANALYZE SELECT * FROM t", true, my);
        assert!(m.in_txn, "EXPLAIN ANALYZE runs the statement");

        let ddl = Policy::Custom {
            allow_dml: true,
            allow_ddl: true,
            allow_admin: false,
        };
        assert!(pg("CREATE TABLE a (x int); CREATE INDEX ai ON a (x)", &ddl).is_allow());
        assert!(!evaluate("CREATE TABLE a (x int); CREATE INDEX ai ON a (x)", &ddl).is_allow());
    }

    #[test]
    fn round6_cases() {
        let ddl = Policy::Custom {
            allow_dml: true,
            allow_ddl: true,
            allow_admin: false,
        };
        assert_eq!(
            evaluate("SELECT 1; INSERT INTO t VALUES (1)", &ddl),
            Decision::Deny("multiple statements per request not allowed"),
            "MySQL relays one result set, so no batches"
        );
        assert!(pg("SELECT 1; INSERT INTO t VALUES (1)", &ddl).is_allow());
        deny("SET autocommit=0, autocommit=1");
        assert_eq!(
            evaluate(
                "SET autocommit = 0, time_zone = (SELECT tz FROM t LIMIT 1)",
                &Policy::ReadWrite
            ),
            Decision::Deny("set autocommit once, without values that read tables")
        );
        assert_eq!(
            evaluate(
                "SET autocommit = 0, sql_select_limit = 1 OR EXISTS(SELECT 1 FROM t)",
                &Policy::ReadWrite
            ),
            Decision::Deny("set autocommit once, without values that read tables")
        );
        let mut m = TxnState::default();
        m.after("SET autocommit = 0", true, &MYSQL_PROFILE);
        m.after("SET time_zone = f()", true, &MYSQL_PROFILE);
        assert!(m.in_txn, "a stored function can read a table");
        let mut m = TxnState::default();
        m.after("SET autocommit = 0", true, &MYSQL_PROFILE);
        m.after(
            "SHOW VARIABLES WHERE Variable_name = (SELECT n FROM t)",
            true,
            &MYSQL_PROFILE,
        );
        assert!(m.in_txn, "SHOW ... WHERE can read a table");
        let mut m = TxnState::default();
        m.after("SET autocommit = 0", true, &MYSQL_PROFILE);
        m.after(
            "CREATE TEMPORARY TABLE tt (ts TIMESTAMP DEFAULT CURRENT_TIMESTAMP)",
            true,
            &MYSQL_PROFILE,
        );
        assert!(!m.in_txn, "a column default is not a table read");
        m.after(
            "CREATE TEMPORARY TABLE t2 AS SELECT * FROM orders",
            true,
            &MYSQL_PROFILE,
        );
        assert!(
            m.in_txn,
            "CREATE TEMPORARY TABLE ... AS SELECT reads a table"
        );

        let my = &MYSQL_PROFILE;
        let mut m = TxnState::default();
        m.after("SET autocommit = 0", true, my);
        m.after("SET time_zone = (SELECT tz FROM t LIMIT 1)", true, my);
        assert!(m.in_txn, "a SET that reads a table opens the transaction");
        let mut m = TxnState::default();
        m.after("SET autocommit = 0", true, my);
        m.after("EXPLAIN SELECT * FROM t", true, my);
        assert!(m.in_txn);
        for sql in [
            "DESCRIBE t",
            "SHOW COLUMNS FROM t",
            "SHOW INDEX FROM t",
            "SHOW KEYS FROM t",
        ] {
            let mut m = TxnState::default();
            m.after("SET autocommit = 0", true, my);
            m.after(sql, true, my);
            assert!(m.in_txn, "{sql} holds a metadata lock until commit");
        }
    }

    #[test]
    fn unreadable_autocommit_values_denied() {
        for sql in [
            "SET autocommit = (0)",
            "SET autocommit = 1 - 1",
            "SET autocommit = DEFAULT",
        ] {
            deny(sql);
        }
        allow("SET autocommit = 00");
        allow("SET autocommit = ON");
    }

    #[test]
    fn serializable_needs_dml_on_mysql() {
        const DENIED: Decision = Decision::Deny(SERIALIZABLE_DENIED);
        for sql in [
            "SET transaction_isolation = 'SERIALIZABLE'",
            "SET tx_isolation = 'serializable'",
            "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE",
        ] {
            assert_eq!(evaluate(sql, &Policy::ReadOnly), DENIED, "{sql}");
        }
        allow("SET transaction_isolation = 'READ-COMMITTED'");
        allow("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ");
        assert!(evaluate(
            "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE",
            &Policy::ReadWrite
        )
        .is_allow());
        assert!(pg(
            "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE",
            &Policy::ReadOnly
        )
        .is_allow());
    }

    #[test]
    fn locking_reads_need_dml() {
        deny("SELECT * FROM t FOR UPDATE");
        deny("SELECT * FROM t FOR SHARE NOWAIT");
        assert!(!pg("SELECT * FROM t FOR UPDATE", &Policy::ReadOnly).is_allow());
        assert!(evaluate("SELECT * FROM t FOR UPDATE", &Policy::ReadWrite).is_allow());
    }

    #[test]
    fn write_and_lock_builtins_need_dml() {
        deny("SELECT GET_LOCK('x', 10)");
        for sql in [
            "SELECT nextval('s')",
            "SELECT pg_advisory_lock(1)",
            "SELECT pg_notify('c', 'x')",
        ] {
            assert!(!pg(sql, &Policy::ReadOnly).is_allow(), "{sql}");
            assert!(pg(sql, &Policy::ReadWrite).is_allow(), "{sql}");
        }
    }

    #[test]
    fn more_pg_dangerous_builtins_denied() {
        for sql in [
            "SELECT ts_rewrite('a'::tsquery, 'SELECT 1')",
            "SELECT * FROM pg_logical_slot_get_changes('s', NULL, NULL)",
            "SELECT pg_stat_reset()",
            "SELECT dblink_disconnect()",
        ] {
            assert!(!pg(sql, &Policy::ReadWrite).is_allow(), "{sql}");
        }
    }

    #[test]
    fn set_var_hint_denied_but_other_hints_allowed() {
        deny("SELECT /*+ SET_VAR(foreign_key_checks=0) */ 1");
        deny("SELECT /*+ set_var(sql_mode='') */ 1");
        allow("SELECT /*+ MAX_EXECUTION_TIME(1000) */ 1");
    }

    #[test]
    fn charset_defaults_and_collations_checked() {
        deny("SET NAMES DEFAULT");
        deny("SET collation_connection = 'gbk_chinese_ci'");
        deny("SET autocommit=1, collation_connection='big5_chinese_ci'");
        allow("SET collation_connection = 'utf8mb4_0900_ai_ci'");
    }

    #[test]
    fn pg_comments_still_allowed() {
        assert!(pg("SELECT 1 --1", &Policy::ReadOnly).is_allow());
        assert!(pg("SELECT 1 /* a /* b */ c */", &Policy::ReadOnly).is_allow());
    }
}
