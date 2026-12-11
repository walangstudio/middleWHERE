# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com). Dates are
ISO-8601. Semantic versioning; the single workspace version applies to all
three binaries. Pre-1.0: minor versions may carry breaking changes, patch
versions are fixes only.

## [0.7.0] - 2026-12-11

### Added
- **A token per client.** `mwsqlctl grant <env> --to <client>` mints a token
  for that client only, named in the audit log (`client`) and in `env list`;
  the env's other tokens keep working. Up to 16 per env; names are 1-32 of
  `a-z`, `0-9`, `_`, `-`. Granting a client again replaces its token: new
  logins need the new one, its open sessions continue. Without `--to`, `grant`
  rotates the env's unnamed token as before.
- **`mwsqlctl revoke <env> <client>`** removes a client's token and ends its
  sessions at once, cancelling what they run, as a policy tightening does.
  Other clients are not touched.
- `grant --quiet` prints only the token, to stdout or the `--token-file`.
  With `--token-file`, `grant` also says which port the env listens on.
- **`mwsql` without a keyring** (Linux and macOS): `--file-store` (or `MWSQL_FILE_STORE=1`)
  keeps tokens in `$XDG_CONFIG_HOME/middlewhere/client`, owner-only. There is
  no fallback either way: pass it on every command. `mwsql login` without it
  and with no usable keyring says so.
- `mwsql login --token-file <path>`, `mwsql envs` (the envs in the file store,
  with host and port), and `mwsql ping <env> [--timeout 5]`
  (exit 0, or 1 with one line on stderr).
- `import --query-timeout-secs <n>` (default 3600, 0 for none).

### Changed
- `import` maps Docker-only host names (`host.docker.internal` and the like)
  to 127.0.0.1, with a warning: the daemon runs on the host, not in a
  container.
- The config schema is now 3 and the control protocol 5. A 0.6.x `mwsqlctl`
  refuses a 0.7.0 daemon and config instead of dropping the client tokens;
  upgrade all three binaries together.
- `doctor` says a file the running account owns can be replaced by that
  account, and so by an agent running as it.

## [0.6.7] - 2026-12-10

### Fixed
- **The Linux service that `mwsqlctl init` installs no longer crash-loops.**
  Its syscall filter denied the `chown` calls the daemon makes to give its
  runtime dir and control socket to `middlewhere-admins`, and the kernel
  killed it for them. The unit now allows them (with no capabilities, only a
  chgrp to the daemon's own groups) and returns EPERM for any filtered call
  instead of killing the daemon. Reinstall with `sudo mwsqlctl init`, which
  reuses the existing config.
- `init` waits until the service answers before saying it started, and fails
  if it does not. A daemon already running is restarted, so it runs the new
  unit.
- `init` no longer suggests exporting `MW_STATE_DIR`: with it set, commands
  edit the config file instead of going through the service, which refuses
  that while it runs.
- `import` asks to pin bastion host keys only when one is unpinned.

## [0.6.6] - 2026-12-09

Fixes the two known issues of 0.6.5.

### Fixed
- **A client that stops reading a large result no longer holds up the other
  sessions behind the same bastion.** Only its own session waits, with up to
  8 MiB held for it; the others go on, and a policy change cancels what they
  run at once. The SSH library (russh) refilled a channel's window when data
  arrived, not when it was read. middleWHERE carries a patched copy of it in
  `vendor/russh` until upstream has the fix.
- **A new MySQL connection takes fewer round trips:** two fewer, three with a
  database (`-D`). At 280 ms to the bastion, the first query of a new
  connection took 2.6-3.1 s in 0.6.5 and takes 1.7-2.3 s now.
- MariaDB: a connection returned to the pool without a reset kept its
  profiling history (`SHOW PROFILES`) for the next session.

### Changed
- A statement larger than the server's `max_allowed_packet` now reaches the
  server, which refuses it and ends the session (error 1153). That connection
  is not reused.
- A new connection that dies while selecting the client's database: "backend
  unavailable" at once, where 0.6.5 tried another connection. One whose
  database selection hangs gives up after 15 s, as for the rest of its setup;
  0.6.5 gave up after 5 s and tried another.
- Memory: up to 8 MiB per tunneled connection whose client does not read, up
  from about 3 MiB.

## [0.6.5] - 2026-12-08

Security release, with speed fixes for MySQL and for distant bastions. An env
that clients use to write must be read-write; read-only is now enforced on the
database too.

### Security

- **MySQL on Linux and macOS: another account on the same machine could get the
  database password.** After connecting, the MySQL driver asked the server for
  its socket path and logged in again at that path on our machine. Whoever was
  listening there could ask for the password in clear. `mwsql` could lose an
  env's token the same way. Neither follows that path any more.
  - 0.6.4 and earlier are affected, where another account can create the path
    the server reports (`SELECT @@socket`), such as `/tmp/mysql.sock`.
  - The systemd service has a private `/tmp`, so a socket there did not reach
    it. A daemon started by hand, in a container or on macOS has no such cover.
    Change the database password if that was you and you do not trust every
    account on the machine.
- **A read-only env's sessions are read-only on the database too.** A write that
  got past the firewall is refused by the server, and so is one inside a stored
  function (MySQL error 1792, PostgreSQL 25006). See
  [What read-only means](README.md#what-read-only-means) for what it does not
  cover. MySQL 5.6.5 and MariaDB 10.0 are the oldest servers that support it.
- **Taking a right away from an env now ends its open sessions.** They used to
  keep the old policy until they disconnected. Running statements are cancelled
  and open transactions rolled back. If the new policy cannot be brought up, the
  env is stopped instead of serving the old one.
- **The local tunnel port of an env behind a bastion refuses other accounts.**
  It leads to the database without token or firewall, and any account on the
  machine could connect. macOS is not covered. A per-user install on Linux
  cannot tell its own daemon from other programs of that account.
- `READ WRITE` in `BEGIN`, `START TRANSACTION` and `SET TRANSACTION` is refused
  on a read-only env, and so are MariaDB's `NEXTVAL` and `SETVAL`.

### Added
- **`mwsqlctl doctor`**, run as the account an AI agent uses, looks for ways that
  account has around middleWHERE: administering the service, being root in some
  other way, reading the service's files, replacing its binaries. Exit code 0:
  nothing unsafe found, 1: unsafe, 2: something could not be checked.

### Changed
- **Large results through a distant bastion arrive nearly twice as fast.** The SSH
  window is now 8 MiB instead of 2 MiB. Measured with 45 MB at 280 ms: about
  8 s instead of about 14.6 s.
- **MySQL sessions get a connection that is already on their database.** Over a
  distant link, a session without a database that followed one with a database
  paid for a new login every time. Now each kind keeps its own connection, as
  far as `max_pool` allows. The `SELECT DATABASE()` that the `mysql` CLI sends
  before a `USE` is answered locally when the answer is known to be NULL.
- **`mwsqlctl init` no longer makes you an administrator of middleWHERE.** It
  used to add the account that ran it to `middlewhere-admins`, and an AI agent
  under that account could then turn read-only off. Use `sudo mwsqlctl`, or
  `init --admin <user>` for an account no agent uses. Existing members stay:
  - Linux: `getent group middlewhere-admins`, `sudo gpasswd -d <user> middlewhere-admins`
  - macOS: `dscl . -read /Groups/middlewhere-admins GroupMembership`,
    `sudo dscl . -delete /Groups/middlewhere-admins GroupMembership <user>`
  - Windows: `net localgroup middlewhere-admins`, `net localgroup middlewhere-admins <user> /delete`
- A MySQL statement refused for a comment, an `@` variable or a number now gets a
  message that says which of them it was and what to write instead.
- **`init` and `install-service` refuse an `mwsqld` that anyone but root (Windows:
  administrators) can replace**, or whose path the service files cannot hold, and
  print what to do. On Windows `init` also refuses to start an existing service
  that runs another file, or whose path has spaces and no quotes.

### Known issue
- Not new: a client that stops reading a large result holds up the other
  sessions behind the same bastion. See "Good to know" in the README.

### Fixed
- The printed macOS steps quote the state folder, which has a space in its name.

## [0.6.4] - 2026-12-08

Security release for every env, MySQL and PostgreSQL. Upgrade, and until then
use a `SELECT`-only database account.

### Security

- **A client could run writes on a read-only env.** The firewall judges a
  statement as its SQL parser reads it, and the database reads some strings,
  comments, variables and operators differently. A `DELETE` could hide in the
  difference. 0.6.3 and earlier are affected. How much a client could do was
  limited only by what the env's database account may do; one with nothing but
  `SELECT` could not change your tables.
- **MySQL and MariaDB:** the parser took the character after `@` into the
  variable's name, even a quote, so `SELECT @'x'; DELETE ... -- '` passed as one
  `SELECT`. `INTO@a` and `1.5INTO @a` hid an `INTO` in the same way. A word is
  now refused unless MySQL reads it as exactly one name or variable.
- **PostgreSQL:** the client's text is no longer forwarded. Each statement is
  rebuilt from what the parser understood, with comments dropped and every
  string written in one unambiguous form. The rebuilt text is what is checked
  and what is sent.
- **PostgreSQL: denied functions could be called as if they were columns**
  (`SELECT f.pg_read_file FROM unnest(...) f`, `(x).nextval`). A denied
  function's name after a dot is now refused, also if it is a real column.

### Changed

- MySQL envs: quoted variable names (``@`x` ``, `@'x'`) and numbers such as
  `1e5L` are refused, and so is a missing space in `INTO@a`, `WHERE@a` or
  `1.5FROM`. Write a column that starts with a digit as `t.1a` or
  `` `t`.`1a` ``, not `` `t`.1a ``. `@x` and `@@version` work as before.
- PostgreSQL envs only:
  - Comments do not reach the server, so `pg_hint_plan` hints and sqlcommenter
    tags have no effect. Logs and `pg_stat_activity` show the rebuilt text.
  - Refused, because they cannot be rebuilt reliably:
    - strings: `N'...'`, `UESCAPE`, two strings in a row (PostgreSQL joins them
      over a line break), and in `E'...'` the escapes `\v`, bytes above `\x7F`
      and surrogate pairs (`\uD83D\uDE00`);
    - dollar quotes: a tag that starts with a digit, and a tagged body that
      ends in `$` or holds its own delimiter;
    - `U&"..."` identifiers, `0x1F` and `1L` numbers, `B'...'` and `X'...'` with
      other characters than their digits;
    - nested comments, a carriage return inside a `--` comment, and whitespace
      other than the ASCII kind;
    - a word or value straight after the jsonb `?` operator: write `? 'k'`.

### Fixed

- PostgreSQL parameters: `$1` inside an `E'...'` string after an escaped quote,
  or at the end of an identifier (`foo$1`), is no longer replaced.
- Windows: `mwsqlctl init` and the generated install script work when the path
  to `mwsqld.exe` contains a space, as in `C:\Program Files`. They stop when the
  service cannot be created, where they said "Installed".

### Documentation

- New README section, [Safe setup for AI agents](README.md#safe-setup-for-ai-agents):
  what must hold for middleWHERE to protect the login and the data, how to set
  it up, and how to check it.
- **Check your install.** Earlier versions said to extract the binaries
  anywhere. Whoever can replace `mwsqld` can get your database logins, so it
  must be in a folder only root or Administrators can write to. The section says
  how to move an existing install.
- The README no longer says that a client cannot learn where the data lives.

## [0.6.3] - 2026-12-08

`mysql -D <db>` sessions back to back over a bastion no longer wait for a
reset between them.

### Changed

- **A MySQL session that picked a database hands its connection back
  unreset.** A handshake database, `COM_INIT_DB` or `USE <db>` no longer
  counts as state to reset; the rest of the 0.6.2 rules stand. The connection
  stays on that database, and the next session is moved to its own before its
  first statement: no traffic if it is already there, one `USE` if not. A
  session that names no database is moved to the env's default. With none
  configured it gets a `COM_CHANGE_USER`, only if the connection is on another
  database than its login left it on. `reset_on_release` envs still reset
  after every session.
- A connection that is lost, or does not answer within 5 seconds, while a
  session is moved to its database is closed and another tried: at most
  `max_pool` + 1 in all, and 10 seconds from the first move. Nothing of the
  client's has run by then. `mwsqlctl status` shows the cause. A client's own
  first `USE` is not retried.
- The audit log has one `USE` line for every session that names a database at
  login, also when the connection was already on it. Its duration includes
  getting the connection.
- What this can change for a session: MySQL checks a database and the login's
  privileges on it at `USE`. A session that starts on a connection already on
  its database skips the `USE` if the last one was under 60 seconds ago, so a
  `REVOKE`, a dropped database or a new default charset can go unnoticed that
  long. This is checked when a session starts: one already running keeps the
  privileges it has, as on a direct connection. `SHOW WARNINGS` after a failed
  first `USE` may be empty.
- **`--i-know-what-im-doing` is now `--yolo`**, on `policy` and `apply`. The
  old name still works.

### Fixed

- With a default database configured, a backend whose `init_connect` selects
  another one no longer runs sessions there. They get the configured default.
- **Dependency advisories fixed.** serde_json 1.0.154 to 1.0.157
  (RUSTSEC-2026-0649, RUSTSEC-2026-0650).

## [0.6.2] - 2026-12-07

Back-to-back sessions over a bastion no longer wait for a reset between
them.

Upgrade note: the admin control protocol is now v4. Run the same version of
`mwsqlctl` and `mwsqld`, and restart the service after upgrading. Every
existing MySQL env, and every new one, skips the reset after a session that
only read (see Changed). Some session state can then reach the next session
on that connection. To keep the 0.6.1 behaviour, a reset after every
session, run `mwsqlctl env set <env> --reset-on-release` for each env, or
put `reset_on_release = true` in its `apply` file.

### Added

- **Per-env `reset_on_release` (MySQL, off by default).** `env add
  --reset-on-release`, `env set <env> --reset-on-release` (`=off` to undo),
  or `reset_on_release = true` in an `apply` file. On, every session's
  connection is reset before the next session, as in 0.6.1. Changing it
  replaces the env's pool. Postgres envs refuse it.

### Changed

- **A MySQL session that only read hands its connection back unreset.**
  No reset and no pin, so no backend traffic: over a bastion whose channels
  slow each other down, the next session no longer queues behind the reset.
  Only read, here: `SELECT`, `SHOW`, `EXPLAIN` without `ANALYZE` or
  `DESCRIBE`, no locking read, no table function, only common built-in
  functions called as `name(`, no warning, no error, no handshake database
  other than the env's and no `USE` or `COM_INIT_DB`. Anything else in the
  session gets the usual reset, and a timed-out statement still closes the
  connection. Such pools also pin `profiling = 0` and
  `profiling_history_size = 0`. What can carry over to the next session on
  that connection (same env, same backend login): whatever a view or stored
  function reached from a clean-looking `SELECT` leaves behind (a
  `GET_LOCK`, a user variable, a temporary table), the session status
  counters, and `FOUND_ROWS()` / `ROW_COUNT()`. Turn on `reset_on_release`
  for an env where that matters.
- The `mysql` CLI's `select $$` probe is answered by the proxy with the
  server's own error (1054). One round trip less per CLI session, and no
  WARN in the log for it.
- The SSH connection to a bastion sends small packets at once (TCP_NODELAY)
  instead of batching them. 10 parallel sessions at `max_pool = 3` went from
  about 10.8 s to 7.9 s.
- `env list` appends `reset_on_release=` to MySQL env lines, so
  `query_timeout=` is no longer the last field. 0.6.0 already moved `port=`
  off the end. Scripts should match fields on the `key=` prefix, not by
  position.

## [0.6.1] - 2026-12-05

Short sessions over a bastion are several times faster.

### Fixed

- **Session setup cost too many backend round trips.** Pinning the lexer
  settings is one round trip instead of four, so a reused connection is
  reset in two. A connection checked out within 5 seconds of its last use
  skips the liveness `SELECT 1`, and the pool hands out the one returned
  last. The `mysql` CLI's `select @@version_comment limit 1` is answered by
  the proxy. A handshake database equal to the env's default needs no `USE`.
  A connection that died in those 5 seconds (backend restart, `KILL`) fails
  the next session's first statement once, where the ping replaced it.
  At a 300 ms round trip, `mysql -D <default db> -e ...` went from about
  3.9 s to 0.45 s, and 10 parallel sessions at `max_pool = 3` from 27 s to
  4.5 s.
- **A session that picked a database closed its connection** when the env
  has no default database: every later session paid a full connect. The
  connection is now cleared with `COM_CHANGE_USER` and reused.

## [0.6.0] - 2026-12-04

The config as a file, edits for everything, and safer token handling.

Upgrade note: the admin control protocol is now v3. Run the same version of
`mwsqlctl` and `mwsqld`, and restart the service after upgrading.

### Added

- **`mwsqlctl export` and `apply`.** `export` writes the config as TOML with
  no secret in it: each password or key is `{ env = "VAR" }` or
  `{ file = "path" }`, and tokens are never included. `apply -f <file>` makes
  a deployment match: it adds what is missing, changes what differs, and
  never removes anything. `--dry-run` shows the changes and reads no secret.
  Secrets for new bastions and credentials are read before the first change.
  A literal password in the file is refused, and the error never repeats it.
  A write-allowing policy needs `--i-know-what-im-doing` and a changed host
  key `--replace-host-keys`. New envs get no printed token; `grant` them.
  A relative `{ file = ... }` is read from the file's own directory. An env
  that gives up its listen port moves before an env that takes it; two envs
  trading ports are refused. A change the service saves but cannot put live
  (a taken port, a bastion that refuses the login) does not stop the rest;
  `apply` then fails naming it, and a rerun keeps failing while an env is
  not served. Values configured before 0.6 that today's checks would refuse
  pass as long as the file leaves them unchanged. `export -o` writes an
  owner-only file.
- **Edits without re-adding:** `bastion set` (host, port, SSH user, and
  `--fingerprint` so a moved bastion is dialed with its new keys),
  `bastion rotate` (password, or a key with `--key-file`), `cred set --db-user`,
  `env set --no-bastion` and `--no-database`, and `policy --custom
  dml,ddl,admin` (or `none`). Each reconnects the affected envs on the running
  service, and says so when the bastion then refuses the connection (a
  wrong password, say).
- **`bastion pin` takes several `--fingerprint`s**, one per host-key
  algorithm, as `bastion add` does. Pinning exactly the keys already pinned
  needs no `--replace`.
- **`--token-file <path>`** on `grant`, `env add` and `env rotate-token`
  writes the new token to a file and keeps it out of the output. On unix the
  file is made owner-only, and anything but a regular file you own (a
  symlink, another user's file, a FIFO) is refused. A grant that fails
  leaves the file as it was.

### Changed

- **The token banner leaves the token out when stderr is not a terminal**,
  so a CI job log no longer records it. stdout still carries it for
  `TOKEN=$(mwsqlctl grant ...)`. The wizard does the same.
- **`grant`, `env rotate-token` and `env rm` ask first.** Pass `--yes` in a
  script; with no terminal and no `--yes` they refuse.
- **`env list` shows every setting** (database, pool, idle and query
  timeouts), `bastion list` shows the pinned keys, and both are printed the
  same with or without the service.
- A database, host or user with surrounding whitespace is refused instead of
  stored, and `bastion rotate` refuses an empty password.
- A rebuild failure after `cred rotate` or `cred set` no longer stops the
  rebuild of the credential's other envs.

### Fixed

- After `bastion pin` or `cred rotate`, an env that still cannot be served is
  reported instead of only logged.
- A connection returned while its pool was being replaced no longer stays
  open in the old pool.
- A Postgres prepare that failed to get a connection no longer marks the
  next connection as unusable.
- A Postgres query timeout against a unix-socket backend now cancels over
  the socket instead of failing to connect.
- MySQL statements no longer parse twice when no query timeout is set.
- `status` connects to the service once instead of twice.
- A failed live rebuild after a credential change now says to restart
  mwsqld once the cause is fixed.

## [0.5.0] - 2026-12-04

Easier credential setup, faster sessions, query timeouts, and the rest of the
field feedback on 0.4.2.

Upgrade note: the admin control protocol is now v2. Run the same version of
`mwsqlctl` and `mwsqld`, and restart the service after upgrading.

### Added

- **Backend connections are reused.** A client session that ends outside a
  transaction hands its backend connection back reset (MySQL
  `COM_RESET_CONNECTION`, Postgres the parts of `DISCARD ALL`), with the
  firewall's session settings pinned again and the env's database selected.
  The next session skips the connect and login, which dominated short
  sessions through a bastion. Nothing carries over: temp tables, locks,
  session variables, `USE` and transactions are cleared, and a connection
  left in a transaction, after an error, after a timeout or after a failed
  prepare is closed instead.
- **Per-env query timeout.** `env set <env> --query-timeout-secs N` cancels a
  statement still running after N seconds: MySQL clients get error 3024,
  Postgres clients SQLSTATE 57014, and the session stays open. MySQL cancels
  with `KILL QUERY` over one extra backend login. A statement that has already
  finished keeps its real result. Off by default; `import` sets 3600.
- **`mwsqlctl env set`** changes an env's port, pool, timeouts, database,
  backend, credential or bastion without minting a new token. A new port is
  bound before anything is saved; moving it ends that env's open sessions.
  It also brings up an env the daemon could not serve at start.
- **`mwsqlctl status`** shows what the running service serves: each env's
  listener, backend connections, bastion state (up, down and when it next
  dials, or refused) and the last backend connect error.
- **`mwsql -D/--database`**, like the `mysql` client.
- **`import --port-base`** runs the imported envs beside the proxy they
  replace. A port an existing env already uses moves to the next free one,
  and import prints the ports it used.
- **Several host-key pins per bastion:** repeat `--fingerprint`.

- **The wizard takes a connection URL.** Each environment can be entered by
  pasting the URL a provider or `docker-compose` file gives you, or field by
  field. Either way the wizard creates the database login in place: no
  separate credential step, and no dead end when none exists yet.
- **Re-enter the password from the wizard.** When the connection check fails,
  the wizard shows the server's own reason (`password authentication failed
  for user ...`, `connection refused`) instead of a pool error, and offers to
  re-enter the password, edit the details, keep the entry, or discard it.
  Discarding also removes the login it created. Re-entering is offered only
  for a login made for that env, never one other envs share.
- **Trust a bastion's host key on first use.** The wizard, `bastion add
  --trust-host-key`, and the new `bastion pin <name> --trust-host-key` fetch
  the SSH host key without logging in, show its fingerprint to compare with
  the server's, and pin it. `mwsqld hostkey <host>` prints it. Replacing a
  key that is already pinned needs `--replace`: a changed key can mean someone
  is intercepting the connection.
- **SSH key auth for bastions works.** `--key-file` (OpenSSH or PEM, with an
  optional passphrase) used to be stored but refused at connect time. With a
  key, `--password-stdin` reads the passphrase. The key and passphrase are
  checked when the bastion is added, so a wrong passphrase or a `.pub` file
  fails then, not at first connect.

### Changed

- One env's failure no longer stops the daemon: an env behind a bastion that
  is down still binds and connects once the bastion is back, and an env whose
  port is taken is skipped while the rest serve. A bastion presenting an
  unpinned host key still keeps its envs offline. Pinning the right key or
  rotating the password brings stopped envs back without a restart.
- The wizard's "trust this host key?" prompt defaults to no.
- A second `mwsqld` no longer takes over a running one's control socket.

### Fixed

- A host-key pin pasted from `ssh-keygen -l` (`SHA256:<b64>`, or its whole
  output line) never matched, so the bastion was always refused. Pins match
  on the hash, and anything that isn't a SHA-256 is rejected when added.
- `env add --url` no longer leaves its credential behind when adding the env
  fails.
- Commands run before `init` say to run `init` instead of failing with "the
  system cannot find the file specified".
- `init --user` and the wizard's closing hint repeat a custom `--state-dir`
  and `--file-keystore`, so the suggested next command finds the config.
- A Postgres env's token block suggests `psql`; `mwsql` is the MySQL wrapper.
- The wizard no longer prints the token a second time on a bare line.
- Bastion, credential and env names are limited to letters, digits, `-`,
  `_` and `.`, starting with a letter or digit. They appear in commands the
  CLI prints for pasting, so a name like `$(...)` or `--flag` could run or
  mean something else. Existing names are unaffected.

## [0.4.3] - 2026-12-03

Fixes from a field test of 0.4.2 on Fedora 44 against MySQL 8.0 behind SSH
bastions.

### Fixed

- **MySQL database selection.** `mysql -D <db>`, `USE <db>` (`COM_INIT_DB`)
  and GUI database pickers now work. The handshake database was parsed but
  dropped, and `COM_INIT_DB` was rejected as unsupported. Both now select the
  database on the session's own backend connection and are audited;
  `COM_INIT_DB` runs as a `USE` query through the firewall. A database that
  cannot be selected fails every statement, audited, with the backend's error
  (`1049 unknown database` for a missing one) instead of running it against
  the env's default database, until the client picks another one. An empty
  handshake database, which some drivers send for "none", is ignored.
- **Bastion sessions recover from a dropped link without a restart.** A dead
  SSH session used to stay cached until `mwsqld` restarted, so every env
  behind that bastion kept failing. Now:
  - A keepalive (15s, 3 misses) notices a silent drop in about a minute.
  - The next tunneled connection redials once, re-checking the host key, while
    concurrent connections wait for that single dial.
  - Failed dials back off from 1s to 30s, and the whole dial, auth included,
    is bounded at 15s. A rejected password is retried after 5 minutes, so a
    shared account is not locked out by retries. A host key that is not
    pinned stops redialing until the bastion is changed.
  - A backend that refuses or never answers the tunnel channel no longer
    counts as a dead bastion, so one env's dead backend never redials the
    shared session.
  - An unpinned bastion accepted with `--allow-tofu` is held to the key it
    first presented: a redial to a different key is refused.
  - A bastion removed or re-pinned never redials under its old config.
- **`--user` keychain and `mwsql login` lost everything at process exit.**
  `keyring` was built without platform backends and fell back to an in-memory
  mock, so `--user init` produced a config nothing could open and `mwsql run`
  never found the token from `mwsql login`. It now uses the Windows Credential
  Manager, the macOS Keychain and the Linux Secret Service, and both stores
  read the secret back and fail with a hint when the keychain did not keep it.
  `--user` deployments in different state dirs get separate keychain entries.
- Backend `3D000` reaches the client as "no database selected" and `1049` as
  "unknown database" instead of the generic "query execution failed".
- `SELECT ... INTO @v` is denied as "SELECT ... INTO not allowed", not as an
  OUTFILE. Valid MySQL the firewall does not model (`DO`, `XA`, `GRANT`, ...)
  is denied as "statement not supported" rather than "did not parse".
- Commands that edit the sealed config directly (`--user`, `--offline`) say
  that a running `mwsqld` needs a restart to apply them.

## [0.4.2] - 2026-12-02

### Security

- **Dependency advisories fixed.** russh 0.61 → 0.65 (RUSTSEC-2026-0492,
  RUSTSEC-2026-0495), plus lockfile updates for crypto-bigint, ctutils,
  curve25519-dalek, libz-sys, url, lru, rustix and tokio. pageant
  0.2.0 → 0.2.5.

### Changed

- Minimum Rust is now 1.89 (required by russh 0.65).
- russh now uses the `ring` crypto backend instead of `aws-lc-rs`, so no
  NASM or CMake is needed to build on any platform.
- SSH host certificates are never negotiated with a bastion, and one that is
  presented anyway is refused. Pins are raw host-key fingerprints.

## [0.4.1] - 2026-10-12

### Security

- **Read-only firewall bypasses closed.**
  - A write wrapped in a CTE (`WITH x AS (UPDATE ... RETURNING *) SELECT ...`,
    `WITH a AS (SELECT 1) UPDATE ...`) passed as a read. Every statement node
    at any depth now goes through the statement-kind allowlist.
  - MySQL runs text that the SQL parser treats as a comment: `/*! ... */`
    executable comments, `--x` with no space after the dashes, and nested
    `/* /* */ ... */`. Statements containing any of these are now denied.
  - `SET a=1, b=2` only checked `a`. Every assignment is now checked against
    the session-variable allowlist.
  - The MySQL `/*+ SET_VAR(...) */` optimizer hint, which sets session
    variables for one statement, is denied.
  - Read-only clients can no longer take locks that outlive a statement:
    `SELECT ... FOR UPDATE/SHARE`, `GET_LOCK`, and the Postgres advisory
    locks need a policy that allows DML. So do `nextval`/`setval`,
    `pg_notify` and the large-object writers. On MySQL, so does switching to
    `SERIALIZABLE`, which makes InnoDB lock every row a plain SELECT reads.
  - Postgres functions that write, run a query given as a string, touch
    files, or change settings are now denied: `set_config`, `lo_*`,
    `dblink_*`, `pg_ls_*dir`, `query_to_xml`, `ts_stat`, `ts_rewrite`,
    `pg_logical_slot_*`, `pg_stat_reset*`, `pg_terminate_backend`,
    `pg_reload_conf` and others. That includes calls in a `FROM` clause
    (`SELECT * FROM pg_ls_dir('.')`).
  - Client charsets that lex differently from UTF-8 (GBK, SJIS, Big5) are
    denied in `SET NAMES`, `client_encoding` and `collation_connection`, and
    so is MySQL latin1, which the proxy would mangle by forwarding query text
    as UTF-8. Postgres sessions stay UTF-8: any other `client_encoding` made a row
    decode panic, which aborted the whole daemon.
    `SET NAMES DEFAULT` is denied, and MySQL's
    `character_set_client`/`_connection` are off the allowlist. Under such a
    charset the server could read different string boundaries than the
    firewall checked.
  - Backend connections pin the settings that change how the server lexes
    SQL, whatever the server config says. MySQL sessions run in utf8mb4 with
    `NO_BACKSLASH_ESCAPES`, `ANSI_QUOTES` and `ANSI` removed from `sql_mode`;
    a connection where that doesn't take is refused. Postgres runs with
    `standard_conforming_strings=on`. Clients can't change them back.
- **Session state no longer leaks between clients.** Each client session now
  holds one backend connection for its whole life. When the session ends, that
  connection is closed instead of returning to the pool. Before, every
  statement could land on a different pooled connection. One client's
  `USE`/`SET`/`BEGIN` then reached the next client, and `BEGIN; UPDATE;
  ROLLBACK` could commit the UPDATE. `max_pool` now caps concurrent client
  sessions per env. A session idle for `idle_timeout_secs` (default 300s) is
  closed, so idle clients can't hold every slot; inside an open transaction
  the window counts from the last statement, so pings can't hold locks.
- **The Windows CLI verifies the control pipe before sending secrets.** It
  refuses a pipe whose owner isn't SYSTEM, Administrators,
  `NT SERVICE\<svc>`, or the caller. Before, any local user who created the
  pipe name while the service was down could receive passwords and keys from
  `cred add`/`bastion add`. The `middlewhere-admins` group can also no longer
  add pipe instances of its own while the service runs.
- **The Postgres cleartext-auth guard covers live adds.** `env add` and
  `import` over the admin channel now refuse a Postgres env on a non-loopback
  listen host before anything is saved. Before, such an env went live, and
  the next service restart then refused to start.
- **Two messages that crashed the whole daemon are fixed.** Any
  authenticated client, read-only included, could abort `mwsqld` for every
  env: a Postgres `Bind` message shorter than it claimed, or a denied MySQL
  query with a multibyte character across the 64-byte log cut.

### Fixed

- Postgres clients that ask for binary results work. pgjdbc (DBeaver,
  Spring, Hibernate) switches to binary once a prepared statement runs five
  times, and tokio-postgres and Npgsql ask for it on every column; all of
  them failed with decode errors. Results are now sent in binary for the
  common types (integers, floats, numeric, bool, text types, json/jsonb,
  bytea, uuid, date/time types, point/box, arrays). Other types get a clear
  error before the statement runs.
- Postgres startup settings (`TimeZone`, `DateStyle`, `application_name`,
  ...) are applied to the session, through the same allowlist as a `SET`,
  and the session's `TimeZone` is reported. Before, they were ignored and
  timestamps came back in the server's zone.
- Postgres `Parse` passes the client's declared parameter types to the
  backend. pgjdbc failed with "can't change resolved type" when the backend
  inferred a different type.
- MySQL clients that don't support `CLIENT_DEPRECATE_EOF` (PyMySQL and other
  pure-Python drivers) can read result sets. The proxy now uses the classic
  EOF framing every client supports.

- `env add --url` rejects a URL that requires TLS (`sslmode=require`,
  `ssl-mode=REQUIRED`, `useSSL=true`, `tls=true`, `ssl=on`, or any other
  `ssl*`/`tls*` parameter such as `ssl-ca` or `sslrootcert`) and says why.
  Before, the setting was dropped and the connection went unencrypted.
  Backend TLS is not supported yet; reach such hosts through a bastion. Parse
  errors no longer echo the URL, which may hold the password.
- Postgres simple-query statements with no result set (`SET`, `BEGIN`) no
  longer send an extended-protocol `NoData` message, which made clients such
  as tokio-postgres fail with "unexpected message". A zero-row `SELECT` still
  describes its columns.
- The transaction status reported to clients is now real: Postgres
  `ReadyForQuery` says `T`/`E` inside an open or failed transaction, and MySQL
  OK packets carry `IN_TRANS` and the actual autocommit flag. A `COMMIT` of a
  failed Postgres transaction reports `ROLLBACK`, as Postgres does.
- A MySQL server error in the middle of a result set no longer ends the client
  session; connection-level errors still do.
- MySQL writes report their real affected-row count and generated insert id.
  Both were always 0, which broke ORM optimistic locking and auto-increment
  keys under a writable policy.
- `SET autocommit` must use a plain value (`0`/`1`/`ON`/`OFF`); the proxy
  reports the autocommit state to the client from it. MySQL backend sessions
  start with autocommit on. A SET may change autocommit once, and not next
  to a value that may read a table (a subquery or function call). A Postgres
  batch of several statements may not contain BEGIN/COMMIT/ROLLBACK/`SET
  autocommit`; send those on their own. Under MySQL `autocommit=0`, plain
  `EXPLAIN`, `DESCRIBE`, `SHOW COLUMNS`, `SHOW INDEX`, `CREATE TEMPORARY TABLE
  ... AS SELECT`, and any `SET`/`SHOW` with a subquery or function call count
  as opening a transaction, as they do on the server.
- Postgres backend failures and an unreachable backend are audited as
  `error` with the server's SQLSTATE and message, as on MySQL. They were
  audited as `deny`, or not at all.
- A backend error reaches the client with the server's SQLSTATE (and MySQL
  error code) instead of a generic internal error, so driver retries on
  deadlocks and serialization failures work. The message stays hidden. A
  backend error that precedes a disconnect (shutdown, killed session, offline
  mode, idle timeouts) ends the session.
- A lost Postgres backend connection ends the client session with a FATAL
  error: `08007` (transaction resolution unknown) when a statement was in
  flight, `08006` during Parse, or the server's own code when it sent one.
  The proxy's idle timeout sends `25P03`/`57P05` and a failed login `28P01`
  as FATAL, as Postgres does. Writes to a client that stops reading time
  out instead of holding the session and its locks.
- MySQL requests may carry only one statement, whatever the policy. The proxy
  relays one result set, so a later statement's error was lost and a failed
  write in a batch was reported as success.
- A Postgres result value that isn't UTF-8 (a SQL_ASCII database) is reported
  as "the statement ran, but its result is not valid UTF-8" instead of a
  failure, so a client doesn't retry a write that already happened.

## [0.4.0] - 2026-07-18

### Changed

- **Config commands no longer elevate - the running daemon applies them.**
  `env`/`cred`/`bastion`/`policy`/`grant`/`import` and the standalone
  `mwsqlctl wizard` now send the change to the running `mwsqld` over a local
  control channel; the daemon (which already owns the master key and the sealed
  config) validates, re-seals, and applies it **live** to just the affected
  env - no `sudo`/UAC, no service restart, no root-owned config files. (The
  wizard offered inside `init`'s "Configure connections now?" prompt still runs
  in the elevated direct path and restarts the service at the end.) This
  replaces the 0.3.0 auto-elevation of config commands, which a security review
  found could target the wrong deployment (data loss), rotate a token the
  running service never saw (a revocation no-op), or leave `config.sealed`
  root-owned so the service user could not read it (crash loop).
  `init`/`uninstall` still elevate - they install/remove the OS service.
- **`mwsql <env> -e "SQL"` now works as documented.** A bare env name defaults
  to the `run` subcommand; `mwsql run <env>` still works.

### Added

- **`env add --url <connection-string>`** sets up a connection in one command.
  `mwsqlctl env add staging1 --url 'postgresql://appuser@db.internal:5432/app'`
  derives the engine, host, port, and database, stores the login as a credential
  named after the env, and mints the token - replacing a `cred add` plus an
  `env add` with five flags. Percent-encoded userinfo is decoded, so a password
  containing `@` or `/` survives. Omit the password to be prompted (a password
  in the URL is used but warned about, since it is already in your shell
  history), or pass `--password-stdin` for unattended runs. `--url` and
  `--credential` are mutually exclusive: the URL brings its own login, while
  `--credential` reuses one you already added.
- **Re-pinning a bastion fingerprint now takes effect without a restart.**
  `bastion set-fingerprint` forgets the daemon's cached SSH session and rebuilds
  every env using that bastion, so the next tunnel re-checks the host key
  against the new pin. Previously the old (possibly TOFU-accepted) session kept
  serving until a daemon restart. Graceful while the reconnect succeeds:
  in-flight sessions finish on the old tunnel, new connections get the
  re-checked one. If an env cannot reconnect under the new pin it is **stopped**
  rather than left serving through the tunnel that was just declared untrusted,
  and the CLI says which envs went offline and why. `bastion rm` also forgets
  the cached session, so a later bastion reusing the name cannot inherit the
  removed one's tunnel.
- **Successful admin reads are audited too.** `list`/`audit`/`env test` over
  the control channel now leave an audit line with the peer's OS identity, not
  just mutations and denials.

### Fixed

- `mwsqlctl bastion add --key-file` warns that SSH key auth is stored but not
  functional yet, instead of failing silently at first connect.
- `bastion add` now refuses a second `--fingerprint` instead of silently
  keeping the first and discarding the rest. One pin per bastion is what the
  config and control channel actually carry; the silent drop only surfaced
  later as an unexplained connection refusal.
- `mwsqlctl audit-tail` no longer writes its own audit entry on success. Reading the
  log used to push the mutations and denials being investigated out of the tail
  window it had just been asked to show.
- Loading `master.key` warns when the file is group/world accessible (a widened
  backup/restore copy should not be trusted silently).
- Removed the unused `min_idle` pool setting; it was never read by either
  engine's pool builder. Existing sealed configs load unchanged.

### Added

- **Local control channel on the daemon.** A Unix socket
  (`/run/middlewhere/<svc>.sock`, `/var/run/…` on macOS) or Windows named pipe
  (`\\.\pipe\middlewhere-<svc>-control`), authorized by **kernel
  peer-credentials** — `SO_PEERCRED` (Linux) / `getpeereid` (macOS) /
  `ImpersonateNamedPipeClient` + `CheckTokenMembership` (Windows). Access is
  granted to `root`/`Administrators` or members of the new **`middlewhere-admins`**
  group (created and joined at `init`); every other caller is denied at the door.
  The channel is loopback + local-peer only by design.
- **Live per-env config apply (no restart).** Adding an env binds its listener;
  removing one stops just that listener; a token/policy swap takes effect for new
  connections while existing sessions keep serving; a credential/bastion change
  rebuilds only that env's backend pool. Other envs' active sessions are never
  disturbed.
- **Admin-action audit.** Every config mutation and every denied control request
  is written to the same audit log as query decisions, with the peer's OS
  identity (uid/gid/user or SID).
- **`mwsqlctl --offline`** edits the sealed config directly (requires an already
  elevated process) as a recovery path when the service is not running.

### Notes

- v1 scope (deliberate deferrals): loopback + local-peer only (no remote
  control), and a single `middlewhere-admins` group (no read-only vs read-write
  admin roles).
- A credential/bastion rotation is graceful: in-flight sessions keep serving on
  their existing backend pool and SSH tunnels until they end, and only new
  connections pick up the rotated secret - no mid-session break.

## [0.3.0] - 2026-07-09

### Added

- **`mwsqlctl init` installs middleWHERE as a managed service in one step.** On
  Linux it self-elevates with `sudo` (elevate-first, so secrets are only ever
  entered in the root process — none crosses the sudo boundary; `current_exe()`
  is absolute, so the binary's extract location is irrelevant), creates the fixed
  `mwsqld` system user, seeds the sealed config, writes a hardened `User=mwsqld`
  unit, and runs `systemctl enable --now`. The daemon starts idle. `init` then
  offers **Configure connections now?** and runs the wizard inline while still
  elevated. `--user` seeds a per-user config (OS keychain, no service, no
  elevation) and leaves configuration to you.
- **`mwsqlctl uninstall` removes a deployment — the inverse of `init`.** Service
  mode self-elevates, stops and deletes the OS service, then wipes the sealed
  config and master key (file keystore or OS keychain entry); `--user` removes
  the per-user deployment with no elevation. The append-only audit log is
  **preserved by default** (`--purge-audit` removes it too). Destructive and
  irreversible, so it confirms first — before elevating, so the prompt is never
  hidden in a UAC child — and refuses to run unattended unless `--yes` is given.
  Idempotent: an already-absent service or state dir is reported, not an error.
- **`mwsqlctl wizard` (alias `setup`) configures an already-installed
  deployment.** Guided, masked prompts for bastions / credentials / environments,
  then it restarts the service so the daemon binds the new loopback listeners
  (the daemon reads config once at startup — there is no hot reload). Re-running
  offers add-more / show-current. Requires `init` to have run first.
- A fixed-system-user systemd unit variant (`User=mwsqld` + `ReadWritePaths`)
  alongside the existing `DynamicUser` one. Ownership is stable and inspectable
  with `ls -l`, so "seed as root, then `enable --now`" is predictable — the model
  `init` uses. `install-service` still emits the `DynamicUser` unit.
- `MW_STATE_DIR`, `MW_FILE_KEYSTORE`, and `MW_USER` environment variables back
  the corresponding global flags on `mwsqld` / `mwsqlctl`, so a service operator
  exports them once instead of repeating `--state-dir … --file-keystore`.
- **Connection validation on add.** Adding an environment now opens the bastion
  tunnel (if any) and forces a real connect+auth against the backend, so a wrong
  host / password / unreachable bastion is caught at setup, not at first query.
  The wizard reports the failure and offers keep / edit & retry / discard; the
  scripted `mwsqlctl env add` validates by default, keeps the env, and exits
  non-zero on failure (`--no-validate` skips it). New `mwsqld test --env <name>
  | --all [--json]` does the probe; new `mwsqlctl env test <env> | --all`
  re-checks an existing env. The probe lives in the daemon (which already has the
  SSH + DB stack); `mwsqlctl` shells out to it and stays networking-dependency-free.
- **Paste-ready connection output.** `env add` / `grant` / the wizard now print a
  DBeaver-style field list (host / port / database / user / password / SSL off)
  and a ready-to-use engine URL (`postgresql://…?sslmode=disable`, `mysql://…`)
  alongside the token, so a non-technical operator never has to translate the
  terse one-liner into a client's connection dialog.
- **Idle backend-connection timeout.** A pooled backend connection with no
  activity for `idle_timeout_secs` (per-env config, default **300s**) is closed
  and its server-side connection released, so the gateway does not hold idle
  connections open. A periodic reaper sweeps only idle pooled connections — an
  in-flight query is never interrupted, and any use resets the timer. `mwsqld
  run --idle-timeout-secs <N>` overrides every env (0 disables reaping).

### Changed

- **Setup is now two clear steps** — `init` installs the service, `wizard`
  configures it — instead of one all-in-one command, so each step's privileges
  and purpose are obvious. The shared elevation + service-management code lives in
  `mwsqlctl::service`; the elevation re-exec is generalized to forward any
  subcommand.
- **Service-first defaults (reverts the 0.2.2 per-user default).** A flagless
  `mwsqld` / `mwsqlctl` now targets the **system service** dir
  (`/var/lib/middlewhere`, etc.) and the **file** keystore, because the common
  deployment is a managed service. Pass `--user` for the per-user dir + OS
  keychain (the previous default). The shared resolution lives in
  `mw_core::state::resolve_cli_target`. An existing v0.2.x per-user deployment
  is still honored: when no explicit target is given and the system dir is
  unseeded, resolution falls back to the legacy per-user dir (its keystore
  detected from `master.key` presence) with a one-line deprecation warning, so
  upgrades don't orphan existing envs and credentials.

### Removed

- The `install.sh` / `install.ps1` one-line installers and their unit tests.
  Download the release archive, verify its SHA-256 against `SHA256SUMS`, and
  extract the binaries yourself; `mwsqlctl init` installs the service from
  wherever you put them. This drops the auto-install-into-`~/.local/bin` step
  whose result was not visible to the later `sudo`, which was the original cause
  of the broken service install.

### Fixed

- **`cred add --user` paniced** (clap "could not downcast to bool ... String"):
  the credential's backend-user flag collided with the global `--user`
  deployment flag added this release. Renamed to **`--db-user`**. A
  `Cli::command().debug_assert()` test now guards against this class of arg
  conflict.
- The one-time client token is printed as an **unmissable block** (env name,
  token, port, connection details) by `env add`, `grant`, and the wizard, so it
  can't be scrolled past. The block goes to **stderr**; stdout still carries
  exactly one line — the bare token — so `token=$(mwsqlctl grant dev)` keeps
  working (the 0.2.x scripting contract). On Windows the capture works from an
  interactive terminal even without pre-elevating: `grant` relaunches under UAC
  (one prompt) and mirrors the bare token back to the redirected stdout. Only a
  fully headless call (stdin not a terminal) can't auto-elevate — run those from
  an already-elevated context.
- On Windows the read/inspect and config commands self-elevate via UAC instead
  of failing against the admin-locked state dir. The relaunch **waits** for the
  elevated child, mirrors its output back into the calling terminal, and
  propagates its exit code (UAC cancel and a child that fails to launch both
  surface as non-zero, never a false success). The elevated command is delivered
  as an encoded script so argument values survive intact, the token round-trips
  without corruption, and the child's output temp files are created with a
  random name and fail-if-exists semantics so a same-user process can't pre-plant
  them. With stdin or stdout redirected the relaunch refuses and asks for an
  elevated terminal instead of silently detaching — so `grant > token.txt` can't
  produce an empty file and piped `--password-stdin` can't hang. Interactive
  flows (`wizard`, `bastion add --key-file`) ask for an elevated terminal rather
  than prompting invisibly inside the UAC child.
- The Windows service registered by `init --state-dir <custom>` now reads that
  state dir — `mwsqld` previously ignored the baked-in `--state-dir` and loaded
  the default location, leaving custom-dir installs with a service that saw
  none of the configured envs.
- macOS service-mode `init` / `wizard` / `uninstall` self-elevate via `sudo`
  like Linux — previously they never elevated and died with a raw
  "Permission denied" creating the system state dir.
- `env add --engine mssql` no longer exits non-zero on a successful add:
  engines the probe can't test yet report **validation skipped** (exit 0), and
  `env test` marks them SKIP without failing an `--all` run.
- The wizard no longer produces an unusable env when the bastion host-key
  fingerprint is left blank: it warns that connections will be refused until a
  key is pinned (with a `ssh-keyscan` hint), and the edit-&-retry loop can pin
  a fingerprint in place. Probes and generated service units still never use
  TOFU.
- The Windows README install snippet verifies the archive's SHA-256 against
  `SHA256SUMS` (parity with the removed `install.ps1` and the Linux snippet).
- **Config commands auto-elevate on Linux/macOS too, not just Windows.** With the
  service-first default, a flagless `env add` / `cred add` / `grant` targets the
  root-owned system dir; it now `sudo` re-execs (elevate-first, secrets only
  entered in the elevated process) instead of dying with a bare "Permission
  denied". `--user` and an already-elevated process still run without elevating.
- Non-interactive `init` (and `uninstall --yes`) that cannot elevate now exit
  **non-zero** after printing the manual `sudo` command, instead of returning
  success without doing anything — so provisioning scripts detect the no-op.
- `uninstall` classifies a system deployment correctly when `HOME` / `XDG_STATE_HOME`
  are unset (systemd unit, cron, container): it no longer misreads the system dir
  as per-user and so no longer risks deleting the master key while orphaning the
  registered service.
- Windows `uninstall` detects a stopped service by the numeric `sc` state code,
  not the English word "STOPPED", so it works on localized Windows instead of
  burning the stop-wait timeout.
- `mwsqld test --all` on a deployment with zero configured environments reports
  "no environments configured" instead of falsely succeeding as if connectivity
  were verified.
- The setup wizard unseals the sealed config once per screen instead of three
  times, so on a `--user` / OS-keychain deployment (notably macOS) it no longer
  triggers repeated keychain prompts for a single action.

### Security

- Bumped `tokio-postgres` to 0.7.18 and `postgres-protocol` to 0.6.12 to pick up
  RUSTSEC-2026-0178/0179/0180 — malicious/MITM-server denial-of-service fixes
  (DataRow/hstore decode panics and unbounded SCRAM iteration). middleWHERE only
  connects to operator-configured backends, so exposure is limited, but the
  gateway tunnels to those backends and the fix is free.

## [0.2.2] - 2026-05-29

### Changed

- Interactive `mwsqld` / `mwsqlctl` now default to a **per-user** state dir
  when `--state-dir` is omitted — `~/.local/state/middlewhere` (Linux, honors
  `$XDG_STATE_HOME`), `~/Library/Application Support/middlewhere` (macOS),
  `%LOCALAPPDATA%\middlewhere` (Windows). This matches where the binaries
  install by default and lets `init` / `run` work with no elevation. The
  system dir (`/var/lib/middlewhere`, etc.) is still the default that
  `install-service` bakes into generated service units and that the Windows
  service entrypoint uses; a service deployment overrides with an explicit
  `--state-dir`.
- Installer "Next steps" footer rewritten as init -> configure -> serve, with
  running as a managed service (auto-start) presented alongside a manual run.

## [0.2.1] - 2026-05-29

### Added

- `init` now locks the state directory to `0700` (owner-only) on Unix, so the
  audit log and file names are not readable by other local users. Previously
  only the sealed config and master key were owner-restricted.
- `mwsqlctl init` / `mwsqld init` print a clear, actionable error when the
  default state directory (under `/var/lib`, etc.) cannot be created
  unprivileged: re-run with `sudo`, or pass `--state-dir <a path you own>`.
- `mwsqlctl init` points at `install-service` on success for running as a
  managed service.

### Changed

- Installers (`install.sh` / `install.ps1`) print a "Next steps" footer after a
  successful install, including on the already-installed no-op re-run.

## [0.2.0] - 2026-05-27

Distribution and supply-chain release. No runtime behaviour changes.

### Added

- One-line installers `install.sh` (Linux/macOS) and `install.ps1` (Windows)
  that download the prebuilt binaries from GitHub Releases, verify the
  archive SHA-256, and install all three (`mwsqld`, `mwsqlctl`, `mwsql`).
- GitHub Actions CI (`fmt` + `clippy` + `cargo audit`, build + test across
  linux/macOS/windows x86_64/arm64) and a tag-driven Release workflow that
  builds all five targets, packages one archive per target, and publishes a
  GitHub Release with `SHA256SUMS`.
- Windows binaries now embed version-info (CompanyName, ProductName,
  FileDescription, version, copyright, OriginalFilename) and an `asInvoker`
  application manifest via a `winresource` build script, which removes the
  "unsigned, zero-metadata native executable" heuristic that triggers AV
  false positives on crypto/network binaries.
- Workspace package metadata (description, repository, homepage, keywords,
  categories, authors) and `cargo binstall --git` support.
- Pinned toolchain (`rust-toolchain.toml`, Rust 1.95.0).
- Unit tests for both installers and the release/build workflow logic
  (`tests/install_sh_test.sh`, `tests/install_ps1_test.ps1`,
  `tests/workflow_test.sh`), run by a CI job. Cover target detection, checksum
  verification (text + binary mode), pre-release selection, atomic
  all-or-nothing multi-binary install with rollback, and PATH handling.

### Security / dependencies

- Bumped `mysql_async` 0.34 → 0.37, which pulls `lru` 0.12 → 0.18 and resolves
  RUSTSEC-2026-0002 (lru `IterMut` unsoundness). No code changes required.
- `cargo audit` ignores RUSTSEC-2023-0071 (rsa "Marvin" timing sidechannel):
  transitive via russh SSH key auth, no patched version exists upstream.
- CI/release: `x86_64-apple-darwin` now builds on `macos-14` (cross-compile +
  Rosetta) instead of the deprecated Intel `macos-13` runner.

### Note

- Release binaries are **not code-signed**. Authenticode/SmartScreen
  reputation accrues over download volume; signing is out of scope for now.

## [0.1.0] - 2026-05-17

Initial release. A security-first SQL gateway that sits between a client
(human, BI tool, JDBC app, or LLM agent) and a real database so the client
runs queries without ever holding the backend credentials, the connection
topology, or write access. Multi-engine (MySQL + PostgreSQL), 150 tests
green, 0 warnings, three release binaries clean. Validated end to end against
live MySQL 9.x and PostgreSQL 16/17 (including Supabase) and against real
DBeaver / JDBC drivers (pgjdbc 42.7, mysql-connector-j 8.4).

### Components

- `mwsqld` - the daemon. Loads the sealed config, serves a per-env loopback
  listener per environment, enforces policy, audits, and runs as a Windows
  service via the SCM.
- `mwsqlctl` - offline admin CLI: init, bastion/credential/env CRUD,
  token rotation, `grant`, policy toggle, audit tail, config import, and
  service-artifact generation.
- `mwsql` - optional client wrapper (MySQL) that keeps the per-env token in
  the user's OS keyring. Any native client also works.
- Crates: `mw-core` (config, AEAD seal, keyring, policy, token, audit, state
  lifecycle) and `mw-net` (wire protocols, engine seam, backend pools,
  router, SSH bastions).

### Engines

- **MySQL / MariaDB** - full. Server-side handshake with
  `mysql_native_password`; automatic `AuthSwitchRequest` so clients that
  default to a non-native plugin (Connector/J -> `caching_sha2_password`)
  connect with no driver flags. Scramble constrained to nonzero printable
  ASCII (real-server behaviour) so NUL-terminated readers don't truncate the
  seed. Server banner advertises 8.4 so version-gated client setup SQL
  targets a modern server. `mysql_async` deadpool backend (5.6-9.x incl.
  `caching_sha2_password`, MariaDB 10/11).
- **PostgreSQL** - full. v3 wire protocol: startup, cleartext-password auth
  termination, Simple Query, and the Extended Query protocol
  (Parse/Bind/Describe/Execute/Sync/Close/Flush). Extended-query execution
  inlines bound parameters into the SQL (string/identifier/comment-aware,
  per-OID text and binary decoding incl. arrays and OID/register types) and
  runs them through the simple-query path so the firewall and audit are
  identical; metadata comes from a real backend Parse+Describe.
  `tokio-postgres` deadpool backend (PG 12-17, incl. Supabase).
- **Engine abstraction.** `Engine`/`Backend` traits with a
  `&'static dyn Engine` registry; the daemon dispatches per env and names no
  concrete engine type.

### Security

- **AST firewall, not regex.** sqlparser-based, parameterised per dialect
  (MySQL + PostgreSQL profiles). A recursive visitor walks the whole
  statement so dangerous functions (`LOAD_FILE`/`sys_exec`/`sys_eval`,
  PG `pg_read_file`/`pg_ls_dir`/`dblink`, `COPY ... PROGRAM`) are denied at any
  depth or clause. `SET` is allowlist-only. Default policy is read-only;
  writes, DDL, and multi-statement are firewalled regardless of client.
- **Sealed config.** All backend credentials, bastion keys, and env
  definitions live in a single ChaCha20-Poly1305 AEAD file with an Argon2id
  KDF. The master key is in the OS secret store, or an ACL/0700-locked
  `master.key` for service mode (a dedicated service identity has no usable
  login session, so the directory-ownership boundary is the protection, an
  equivalent guarantee). Atomic write with one backup; created mode 0600.
- **Per-env token auth.** Env name as username, high-entropy token as
  password; the real backend credentials never leave the daemon. MySQL
  verifies `mysql_native_password` challenge-response; PostgreSQL verifies
  SHA-256(token) over loopback without holding the token. Constant-time
  username compare combined with the constant-time token check via a
  non-short-circuit `&` (no env-name timing oracle). A non-loopback
  PostgreSQL bind refuses cleartext auth unless
  `MIDDLEWHERE_ALLOW_INSECURE_PG_CLEARTEXT=1`.
- **Bastions.** Native SSH tunnels (russh) with pinned host keys; TOFU is
  deny-by-default and never accepted in service mode.
- **Audit.** Every query is logged as JSON lines (decision, statement hash +
  first 64 chars, row count, duration); no secrets.
- Backend errors are not forwarded verbatim; recovered key material is
  zeroized; config import has a path-traversal guard.

### Tooling

- Service installers for systemd (`DynamicUser=yes` + full sandbox), launchd
  (dedicated daemon user), and Windows (virtual service account). A drift
  test pins the checked-in artifacts to the generators.
- `mwsqlctl import` ingests an existing `.env` + `secrets/` deployment into
  a sealed config (bastion/credential/env resolution from the env keys),
  then prints a checklist for retiring the old source.
- A Claude Code skill (`/middlewhere`) for read-only SQL through the `mwsql`
  wrapper, with hard rules that forbid reading the sealed config / master
  key / audit log or running the admin tooling.

### Known limitations

- PostgreSQL extended query is parameter-inlining over the simple-query path:
  no server-side cursors (`maxRows` ignored) and no `COPY`. A raw-backend
  extended-protocol passthrough is the planned long-term design.
- MySQL: only `COM_QUERY`/`COM_PING`/`COM_QUIT`; no server-side prepared
  statements (Connector/J's client-side prepared statements work).
- No TLS on the gateway front (loopback trust boundary), so clients disable SSL.
- Config changes require a daemon restart (online IPC reload deferred).
- russh: password auth only; key auth and keepalive/reconnect deferred.
