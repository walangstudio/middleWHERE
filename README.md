# middleWHERE

[![version](https://img.shields.io/github/v/release/walangstudio/middleWHERE?sort=semver)](https://github.com/walangstudio/middleWHERE/releases/latest)
![license](https://img.shields.io/badge/license-MIT-green)
![rust](https://img.shields.io/badge/rust-1.89%2B-orange)
![tests](https://img.shields.io/badge/tests-498%20passing-brightgreen)

middleWHERE sits between whoever runs queries and your real database. The
caller connects to a local port with a name and a token, and runs SQL. They
are never given the database password or how the connection is made.

## Why

Handing database access to tools and AI agents usually means handing them real
credentials in a config file or an environment variable. Anything that logs its
arguments or summarizes its context can leak them.

middleWHERE fixes this in two ways:

- **The caller does not hold the login.** It gets an environment name like
  `staging1` and a token. The password stays inside the daemon and is never
  sent to the client.
- **Read-only is enforced here as well as at the database.** Every statement
  is parsed. Writes, DDL, multi-statement payloads, and dangerous functions
  are rejected before they reach the backend. A stored function that writes is
  not recognised, so give the env a database account that can only read.

How much this protects you from an AI agent depends on how it is installed.
Follow [Safe setup for AI agents](#safe-setup-for-ai-agents).

## What works with it

- PostgreSQL 12 to 17 (including Supabase)
- MySQL 5.6 to 9.x, MariaDB 10 and 11

Connect with what you already use. Verified: `psql`, pgAdmin, `mysql`, MySQL
Workbench, DBeaver, JDBC (pgjdbc, mysql-connector-j).

Log in with the environment name as the username and the token as the
password. The local port is loopback-only and has no TLS, so turn SSL off in
the client.

## The three binaries

No extra runtime, no DLLs.

- `mwsqld` is the daemon. It holds the sealed config and the master key, opens
  one local port per environment, checks every query, and writes the audit
  log. It runs as a system service, including on Windows.
- `mwsqlctl` is the admin tool: bastions, credentials, environments, tokens,
  audit tail, service files. Against a running service it applies each change
  live over a local admin channel, no elevation needed. `--user` and
  `--offline` edit the sealed config file directly instead.
- `mwsql` is an optional client wrapper for MySQL. It keeps your token in the
  OS keyring so you do not paste it every time. Any native client works too.

## Install

Download the archive for your platform from the
[Releases](https://github.com/walangstudio/middleWHERE/releases) page, check
the SHA-256, and extract the three binaries to a folder only root or
Administrators can write to. The service runs `mwsqld` from there, so whoever
can replace that file gets your database logins.

Linux / macOS:

```sh
ver=v0.7.0; target=x86_64-unknown-linux-gnu      # or aarch64-…, x86_64-apple-darwin, aarch64-apple-darwin
curl -fsSLO "https://github.com/walangstudio/middleWHERE/releases/download/${ver}/middlewhere-${ver}-${target}.tar.gz"
curl -fsSLO "https://github.com/walangstudio/middleWHERE/releases/download/${ver}/SHA256SUMS"
sha256sum --ignore-missing -c SHA256SUMS         # macOS: shasum -a 256 -c SHA256SUMS
sudo mkdir -p /usr/local/bin
sudo tar --no-same-owner -xzf "middlewhere-${ver}-${target}.tar.gz" -C /usr/local/bin
sudo chmod 0755 /usr/local/bin/mwsqld /usr/local/bin/mwsqlctl /usr/local/bin/mwsql
ls -ld /usr/local /usr/local/bin                 # owned by root, not writable by group or others
```

Debian makes `/usr/local` writable by the `staff` group. Keep that group empty,
or `sudo chmod g-w /usr/local /usr/local/bin`.

On an Intel Mac with Homebrew, `/usr/local/bin` may belong to you. Use a folder
you create with `sudo mkdir -p /opt/middlewhere` instead.

Windows (PowerShell, run as administrator):

```powershell
$ver = 'v0.7.0'; $target = 'x86_64-pc-windows-msvc'
$asset = "middlewhere-$ver-$target.zip"
irm "https://github.com/walangstudio/middleWHERE/releases/download/$ver/$asset" -OutFile $asset
irm "https://github.com/walangstudio/middleWHERE/releases/download/$ver/SHA256SUMS" -OutFile SHA256SUMS
$expected = (Select-String -Path SHA256SUMS -Pattern ([regex]::Escape($asset))).Line.Split(' ')[0]
if ((Get-FileHash $asset -Algorithm SHA256).Hash -ne $expected) { throw "Checksum mismatch for $asset" }
Expand-Archive $asset -DestinationPath "$env:ProgramFiles\middleWHERE" -Force
```

The archive holds only the binaries. Nothing is registered or started yet.
`mwsqlctl init` installs the managed service; `mwsqld run` runs it by hand.
Or build from source (see [Build and test](#build-and-test)). Windows release
binaries are unsigned, so SmartScreen may warn at first.

## Safe setup for AI agents

middleWHERE keeps the database login away from an agent, and the agent away
from writes, only if the agent cannot administer middleWHERE or the machine.
All of these must hold:

1. **The agent has its own OS account**, not yours. That account has no `sudo`
   (on Windows: is not in Administrators) and is not in `docker`, `lxd`,
   `incus` or `middlewhere-admins`. An agent running as you can plant a fake
   `sudo` in your shell and take your password; nothing here can stop that.
2. **middleWHERE runs as the service** (`mwsqlctl init`), never `--user`. With
   `--user` the key and config belong to the account that runs it.
3. **Only root can replace the binaries.** The service starts `mwsqld` from
   where you put it. Whoever can replace that file, or a folder above it, gets
   the login. [Install](#install) uses paths that are safe by default.
4. **The database account can only read.** Read-only mode is a second lock,
   not the only one. See the grants below.
5. **The database asks for a password, also from the bastion.** An env behind
   a bastion opens a local tunnel port. On Linux only the service's own account
   gets through it, on Windows only the service itself. On macOS any account
   does, and with Postgres `trust` authentication that is full access.
6. **No other copy of the login on the machine** that the agent can read:
   `.env` files, `~/.my.cnf`, `~/.pgpass`, shell history, the agent's config.

Members of `middlewhere-admins` can turn read-only off, or point an env at
another server and receive the login there. Treat membership like root. Nobody
is a member unless you add them.

### Linux, step by step

As yourself, with `sudo`, after [installing](#install) to `/usr/local/bin`:

```sh
/usr/local/bin/mwsqlctl init              # asks for sudo
sudo useradd --create-home agent          # the account the agent will run as
sudo /usr/local/bin/mwsqlctl grant <env>  # prints the token to give the agent
```

Run the agent as `agent`, and give it only the host, port, env name and token.

Check it, as the agent's account:

```sh
sudo -H -u agent /usr/local/bin/mwsqlctl doctor   # exit 0: nothing unsafe found, 1: unsafe, 2: could not check everything
sudo -l -U agent                               # must say it may not run sudo
```

`doctor` changes nothing. It checks points 1 to 3 above: whether this account
can administer the service, is root in some other way, can read the service's
files or replace its binaries. It leaves one line in the audit log. It does not
look for other copies of the login, nor at the database account.

On Windows, create a standard (non-administrator) user for the agent and keep
the binaries in `C:\Program Files\middleWHERE`. On macOS, use a standard user.
Run `mwsqlctl doctor` in a shell of that user.

### The database account

MySQL:

```sql
CREATE USER 'mw_ro'@'%' IDENTIFIED BY '<password>';
GRANT SELECT ON app.orders TO 'mw_ro'@'%';      -- one line per table or view
GRANT SELECT ON app.customers TO 'mw_ro'@'%';
```

Grant nothing else: no `EXECUTE`, no `FILE`. `SELECT ON app.*` is shorter but
covers every view, and a view runs with its definer's rights by default: one
that calls a function that writes lets a `SELECT` write. List the views, and
check the functions they call before granting them:

```sql
SELECT table_name, definer, security_type, view_definition
FROM information_schema.views WHERE table_schema = 'app';
```

PostgreSQL, run by the role that creates the tables:

```sql
CREATE ROLE mw_ro LOGIN PASSWORD '<password>' NOSUPERUSER;
GRANT USAGE ON SCHEMA public TO mw_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO mw_ro;      -- views too
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO mw_ro;
```

PostgreSQL gives every role some rights by default. Take back what you do not
want, as the owner:

- Temporary tables: `REVOKE TEMPORARY ON DATABASE app FROM PUBLIC;`
- Tables in `public`, before version 15 and in databases upgraded from one:
  `REVOKE CREATE ON SCHEMA public FROM PUBLIC;`
- Calling functions: `REVOKE EXECUTE` from `PUBLIC` on every `SECURITY DEFINER`
  function that writes.

### What read-only means

A read-only env has two locks besides the account above. The firewall refuses
statements that write, and the database is told that every session is
read-only, so it refuses a write that got past the firewall, also one inside a
function. `SELECT` alone stays the first lock, because the others do not cover:

- temporary tables, and effects outside transactions, such as locks;
- a routine that switches its own session to read-write;
- a pooler between middleWHERE and the database in transaction mode
  (PgBouncer): it can lose the session setting.

Taking a right away with `mwsqlctl policy` closes the env's open sessions, rolls
back what they had not committed, and cancels what they were running. A request
that was already sent can still win that race and finish. Giving a right applies
to new sessions.

### Already installed?

Run the checks above. If the binaries were writable by an account an agent has
used, download the release again, verify the checksum, and reinstall to the
safe path; `chown` alone keeps a file that may already have been replaced.
Then point the service at it; the config is kept:

```sh
/usr/local/bin/mwsqlctl init && sudo systemctl restart mwsqld      # Linux
```

```powershell
# Windows, as administrator
Stop-Service mwsqld                       # waits until it has stopped
sc.exe delete mwsqld
& "$env:ProgramFiles\middleWHERE\mwsqlctl.exe" init
```

Delete the old copy. Change the database password if an agent could have read
it.

### What it does not hide

The agent can read everything the database account can read. It can also learn
where the data lives: `SELECT @@hostname` and `SELECT CURRENT_USER()` are
ordinary reads. What it does not get is the password.

While the service is stopped, any account can listen on an env's port and
collect the token of a client that connects. Do not let people with more access
than the agent share its machine and env; `mwsqlctl grant` replaces a token.

## Getting started

### The guided way

```sh
/usr/local/bin/mwsqlctl init
```

`init` installs middleWHERE as a service. It self-elevates (asking first),
creates the `mwsqld` system account, seeds the sealed config, writes a
hardened service unit, and starts it. It refuses to install an `mwsqld` that
anyone but root can replace.

Configuring it later needs `sudo` (Windows: an elevated shell). `init --admin
<user>` adds an account to the `middlewhere-admins` group, which can do it
without, from its next login on. Members control every env, so never run an AI
agent as such an account: see [Safe setup for AI agents](#safe-setup-for-ai-agents).

`init` then asks **Configure connections now?** Answer yes and it walks you
through bastions, credentials, and environments right there, still elevated,
and restarts the service at the end to apply them. Passwords are prompted and
masked, never typed on the command line.

To add or change connections later, run the wizard on its own. This form
talks to the running daemon and applies each change live, no restart:

```sh
mwsqlctl wizard
```

For each environment you can paste the connection URL your database provider
gave you, or enter the fields one by one; either way the wizard stores the
login for you, so there is no separate credential step. For a jump host it
fetches the SSH host key and shows its fingerprint for you to confirm.

After you add an environment the wizard validates it: it opens the bastion
tunnel and logs in to the real database. If that fails it shows the server's
reason (say, `password authentication failed`) and offers to re-enter the
password, edit the details, keep the entry, or discard it. Re-check any time:

```sh
mwsqlctl env test <env>      # or --all
```

### Per-user, no service

Handy for local development. No elevation, OS keychain instead of a key file.
Not a boundary against an agent running as the same user:

```sh
mwsqlctl --user init       # seed a per-user config
mwsqlctl --user wizard     # add bastions / credentials / environments
mwsqld   --user run        # run the daemon yourself
```

### Uninstall

`uninstall` is the inverse of `init`: it stops and removes the service and
wipes the sealed config and master key. It confirms first; `--yes` skips the
prompt in scripts. The audit log is **kept** by default, for compliance and
forensics; `--purge-audit` deletes that too.

```sh
mwsqlctl uninstall              # service deployment (self-elevates)
mwsqlctl --user uninstall       # per-user deployment
mwsqlctl uninstall --purge-audit  # also delete the audit log
```

### The manual way

The wizard just runs the commands below. Script them directly if you prefer.

`init` is the one privileged step. It seeds the state dir
(`/var/lib/middlewhere` on Linux, `/Library/Application Support/middlewhere`
on macOS, `C:\ProgramData\middlewhere` on Windows), locked to the service
account, with the master key in a locked file (`--file-keystore` is the
service default; a daemon account has no login session to reach an OS
keychain).

```sh
/usr/local/bin/mwsqlctl init   # self-elevates; installs + starts the mwsqld service
```

Once the service is up, run the configure commands below flagless: no `sudo`,
no `--state-dir`. They go to the running daemon over its admin channel, which
validates, re-seals, and applies each change live. You must be in the
`middlewhere-admins` group (or root).

Passing an explicit `--state-dir` means "edit this config file directly",
which would silently diverge from what the daemon is serving, so mutations
with `--state-dir` are refused while the service runs. The recovery path when
the service is stopped is `--offline` from an elevated shell:

```sh
sudo mwsqlctl --offline --state-dir /var/lib/middlewhere --file-keystore env add ...
```

`--user` targets the per-user dir (`~/.local/state/middlewhere` on Linux,
honoring `$XDG_STATE_HOME`; `~/Library/Application Support/middlewhere` on
macOS; `%LOCALAPPDATA%\middlewhere` on Windows) and the OS keychain.

To avoid repeating flags, export them once:

```sh
export MW_STATE_DIR=/var/lib/middlewhere MW_FILE_KEYSTORE=1
```

If you run `mwsqld` by hand, it and `mwsqlctl` must resolve the same state
dir: same default, same `MW_STATE_DIR`, or same `--state-dir` on both.
Flagless service config needs none of this; it dials the daemon's socket.

### The quick way: one command from a connection URL

If you already have a connection string, which is what Supabase, Neon, RDS, and
most `docker-compose` files hand you, pass it straight to `env add`. It fills in
the engine, host, port, and database, stores the login as a credential named
after the env, and prints the client token:

```sh
mwsqlctl env add staging1 --url 'postgresql://appuser@db.internal:5432/app' --listen-port 6433
# backend password: (typed, hidden)
```

Leave the password out of the URL, as above, and you are prompted for it with
echo off. A password inside the URL works but lands in your shell history, so
the command warns and you should rotate it. For scripts, pass
`--password-stdin` and feed it in (see
[Scripting credential setup](#scripting-credential-setup)).

Add `--bastion <name>` if the database sits behind a jump host. Use the longer
form below when several environments share one login, or when you want a
credential name of your own.

### A worked example

Two SSH jump hosts (staging and prod), two staging databases sharing one
login, a production database behind its own jump host, and a local database
in Docker. Values in `<angle brackets>` are yours; everything else is
literal. Commands are shown flagless (live, against the running service);
add `--user` for a per-user deployment.

**Bastions.** Add the jump hosts. Pinning the host key makes a swapped jump
host fail closed; a bastion with no pin is refused. Repeat `--fingerprint` to
pin each key the bastion presents (one per host-key algorithm).
`--trust-host-key` fetches the key and pins it, printing the fingerprint so
you can compare it with the server's own (`ssh-keygen -lf
/etc/ssh/ssh_host_ed25519_key.pub` there). Or pass it yourself with
`--fingerprint`, in the `SHA256:<b64>` form `ssh-keygen -l` prints. Run
without a password flag and you are prompted with echo off, so nothing secret
reaches shell history or the process table:

```sh
mwsqlctl bastion add <staging-bastion> --host <jump.staging.example> --ssh-user <tunnel-user> \
  --trust-host-key
# bastion password: (typed, hidden)

mwsqlctl bastion add <prod-bastion> --host <jump.prod.example> --ssh-user <prod-tunnel-user> \
  --key-file ~/.ssh/<prod-tunnel-key> --fingerprint SHA256:<b64>
# key has a passphrase? [y/N]
```

`--key-file` takes an OpenSSH or PEM private key. To pin a bastion added
without one: `mwsqlctl bastion pin <name> --trust-host-key` (or
`--fingerprint`). For CI, `--password-stdin` reads the password, or with
`--key-file` the key's passphrase, from stdin; see
[Scripting credential setup](#scripting-credential-setup).

**Credentials.** A credential is a backend database user plus its password.
The two staging environments will share this one:

```sh
mwsqlctl cred add <staging-cred> --db-user <db-user>
# backend password: (typed, hidden)
```

Production uses the same username with a different password. That is simply a
second credential:

```sh
mwsqlctl cred add <prod-cred> --db-user <db-user>
```

And the local Docker database's login:

```sh
mwsqlctl cred add <local-cred> --db-user <db-user>
```

**Environments.** The two staging envs name the same credential and bastion,
so they share that login and jump host. Each still gets its own port and its
own client token, and rotating `<staging-cred>` updates both. Sharing is by
name; two credentials that happen to hold the same database user are not
shared.

```sh
mwsqlctl env add <staging-1> \
  --engine <mysql|postgres> --backend-host <db1.staging.internal> --database <app> \
  --credential <staging-cred> --bastion <staging-bastion> --listen-port <6433>

mwsqlctl env add <staging-2> \
  --engine <mysql|postgres> --backend-host <db2.staging.internal> --database <app> \
  --credential <staging-cred> --bastion <staging-bastion> --listen-port <6434>
```

Production names its own credential and bastion, so it stays fully separate:

```sh
mwsqlctl env add <prod> \
  --engine <mysql|postgres> --backend-host <db.prod.internal> --database <app> \
  --credential <prod-cred> --bastion <prod-bastion> --listen-port <6543>
```

The local Docker database needs no jump host. Omit `--bastion` and point at
loopback:

```sh
mwsqlctl env add <local> \
  --engine <mysql|postgres> --backend-host 127.0.0.1 --backend-port <3306> \
  --database <app> --credential <local-cred> --listen-port <6033>
```

`env add` validates the connection and exits non-zero if the backend is
unreachable. The env is still saved, so fix the problem and re-check with
`mwsqlctl env test <env>`. Pass `--no-validate` to skip the probe.

Change an env later without minting a new token; only the flags you pass
change. A new port takes effect at once and ends that env's open sessions:

```sh
mwsqlctl env set <staging-1> --listen-port 7433 --max-pool 4 --idle-timeout-secs 900
```

`--query-timeout-secs N` cancels any statement still running after N seconds:
MySQL clients get error 3024, Postgres clients SQLSTATE 57014, and the session
stays open. MySQL has no out-of-band cancel, so each timeout opens one more
backend login to send `KILL QUERY`; if the account has a connection cap, keep
`--max-pool` at least one below it. A statement that still runs 5s after the
cancel ends the session. Off (0) by default; `import` sets 3600, the old
proxy's cap.

A session that ends outside a transaction hands its backend connection back
to the pool, so the next session skips the connect and login. Idle pooled
connections close after `--idle-timeout-secs`.

A session that may have left state behind gets its connection reset first
(`COM_RESET_CONNECTION` / the parts of `DISCARD ALL`). On MySQL, a session
that only read does not: `SELECT`, `SHOW`, `EXPLAIN` (not `EXPLAIN ANALYZE`,
which runs the query) or `DESCRIBE` calling only common built-in functions,
with no warning and no error. Picking a database (`mysql -D`, `USE`) is fine
too. Its connection goes back with no backend traffic, so over a busy bastion
the next session does not wait behind a reset. It stays on the database that
was picked. Before its first statement the next session is moved to its own,
which costs a `USE` only if that is another database, or if the last `USE` on
the connection is over a minute old (MySQL checks database privileges there).
A session gets a connection that is already on its database, if one is idle.
On an env with no default database, one that names none opens its own
connection, or at `max_pool` waits for a `COM_CHANGE_USER`; both are a new
login. If clients use such an env without `-D`, give it a default database:
`env set <env> --database <db>`.
What can still reach the next session on that connection: whatever a view or
stored function reached from such a `SELECT` leaves behind (a `GET_LOCK`, a
user variable), the session status counters, and `FOUND_ROWS()` / `ROW_COUNT()`. If an env's views or
functions do that, reset every session: `env set <env> --reset-on-release`
(`--reset-on-release=off` to undo), or `env add --reset-on-release`.

Every env starts read-only. Allow writes at creation with
`--policy read-write`, or flip it later:

```sh
mwsqlctl policy <env> --read-write --yolo
```

### Seeing and changing what you added

List what is configured. Secrets are never printed:

```sh
mwsqlctl env list        # every setting: backend, engine, policy, database, bastion,
                         # credential, port, pool, idle and query timeouts, reset_on_release (MySQL)
mwsqlctl cred list       # name and backend username only
mwsqlctl bastion list    # name, ssh endpoint, auth kind, pinned host keys
```

The output is one tab-separated line per item, the same with or without the
service.

Change things in place. Each takes effect on the running service at once:

```sh
mwsqlctl env set <env> --max-pool 32 --query-timeout-secs 60
mwsqlctl env set <env> --no-bastion        # connect directly; --no-database too
mwsqlctl bastion set <bastion> --host jump2.example.com --fingerprint <its key> --replace
mwsqlctl bastion rotate <bastion>          # new password; --key-file to use a key
mwsqlctl cred set <credential> --db-user app_ro
mwsqlctl cred rotate <credential>          # new backend password
mwsqlctl policy <env> --custom dml --yolo   # dml, ddl, admin or none
```

Remove things. A bastion or credential still referenced by an environment is
refused, so remove the environment first. `env rm` asks first; pass `--yes`
in a script:

```sh
mwsqlctl env rm <env>
mwsqlctl cred rm <credential>
mwsqlctl bastion rm <bastion>
```

See what the running daemon is serving: one line per env with its listener,
backend connections in use, its bastion's state (up, down and when it next
dials, or refused), and the last backend connect error:

```sh
mwsqlctl status
```

`status` asks the running service; it does not work with `--user`.

Read the audit log. Every query decision and every admin action is one JSON
line; this prints the tail:

```sh
mwsqlctl audit-tail            # last 20 events
mwsqlctl audit-tail -n 200     # last 200
```

In service mode the log lives in a root-owned directory, so `audit-tail` asks
the daemon for it rather than reading the file itself. That means it works
without `sudo`.

### Migrating an existing deployment

If you already run a `.env` plus `secrets/` layout, import it in one step
instead of re-entering everything:

```sh
mwsqlctl import --from-dir /path/to/deployment
```

Imported envs take client ports from 6033 up, the same as the proxy they
replace. To run both side by side during a migration, start elsewhere with
`--port-base 7033`. A port already taken by an existing env moves to the
next free one, and import prints the ports it used. Import refuses to
overwrite: a name that already exists is an error, so clear the target first
or rename.

### Keeping the config in a file

`export` writes the whole config as TOML, and `apply` makes a deployment
match such a file. The file holds no secret: each password or key names an
environment variable or a file that `apply` reads, and client tokens are
never in it.

```sh
mwsqlctl export -o middlewhere.toml
```

```toml
[bastions.jump]
host = "jump.example.com"
port = 22
ssh_user = "tunnel"
fingerprints = ["ssh-ed25519:AAAA..."]
password = { env = "MW_BASTION_JUMP_PASSWORD" }   # or key = { file = "/path/to/key" }

[credentials.app]
db_user = "app"
password = { file = "/run/secrets/app_db" }         # or { env = "..." }

[envs.staging]
engine = "postgres"
backend_host = "db.internal"
database = "app"
credential = "app"
bastion = "jump"
policy = "read-only"     # "read-write", or { allow_dml = true, allow_ddl = false, allow_admin = false }
listen_port = 6433
query_timeout_secs = 60
```

```sh
mwsqlctl apply -f middlewhere.toml --dry-run   # show the changes, read no secret
mwsqlctl apply -f middlewhere.toml             # make them
mwsqlctl grant staging                         # tokens are handed out separately
```

`apply` adds what is missing and changes what differs; it never removes
anything, and it lists what is configured but not in the file. A setting left
out of an env means its default (`listen_port` left out keeps the current
port). Secrets are read only for new bastions and credentials, all before the
first change; change an existing one with `bastion rotate` or `cred rotate`.
An unset variable is prompted for on a terminal, and stops `apply` without
one. A password typed into the file is refused. A policy that lets clients
write needs `--yolo`, and changing a pinned host key needs
`--replace-host-keys`. If a change fails midway, fix the cause and run
`apply` again: it picks up where it stopped.

Hosts and users are still topology. Keep the file private.

### Scripting credential setup

Interactive prompts are right for humans. For CI, pass `--password-stdin` and
feed the secret from a file you create out-of-band and destroy after. Never
inline the secret on the command line; it lands in shell history.

```sh
# Linux / macOS. tmpfs keeps it off disk; shred removes the trace.
umask 077
printf '%s' "$SECRET_FROM_VAULT" > /dev/shm/pw   # injected by your CI secret store
mwsqlctl cred add <staging-cred> --db-user <db-user> --password-stdin < /dev/shm/pw
shred -u /dev/shm/pw
```

```powershell
# Windows (PowerShell 7+). On Windows PowerShell 5.1 wrap in: cmd /c "mwsqlctl ... < pw.txt"
$env:SECRET_FROM_VAULT | Out-File -NoNewline -Encoding ascii pw.txt
mwsqlctl `
  cred add <staging-cred> --db-user <db-user> --password-stdin < pw.txt
Remove-Item pw.txt
```

`--password-stdin` keeps the secret out of the process table; the file keeps
it out of shell history. Do both.

### Handing out access

The token is all a caller ever holds. Give each client its own, so the audit
log names it and you can cut it off alone:

```sh
mwsqlctl grant <staging-1> --to <ci>      # a token for ci; others keep theirs
mwsqlctl revoke <staging-1> <ci>          # ci's token dies, its sessions end now
mwsqlctl grant <staging-1>                # rotates the env's unnamed token
```

Up to 16 clients per env; `env list` shows their names. Granting a client
again replaces its token, but its open sessions continue: `revoke` is what
ends them.

This prints the token once, plus the exact fields for a GUI client and a
paste-ready connection URL. `grant` asks before the old token dies; pass
`--yes` in a script. When stderr is not a terminal, as in CI, the banner
leaves the token out and only stdout carries it. `--token-file <path>` writes
it to a file instead (owner-only on Linux and macOS), so it reaches no log
(`env add` and `env rotate-token` take it too). `--quiet` prints the token
alone.

### Running queries

Start the daemon (foreground, or as the service):

```sh
mwsqld --state-dir <state-dir> --file-keystore run
```

Connect with any client. `env add` and `grant` print the fields, so nothing
needs translating:

```
  DBeaver / any SQL client — enter these fields:
    Host:      127.0.0.1
    Port:      6433
    Database:  app
    Username:  staging-1
    Password:  <token>
    SSL:       off / disable

  paste-ready URL (embeds the token — treat it like the password):
    postgresql://staging-1:<token>@127.0.0.1:6433/app?sslmode=disable
```

With `psql`:

```sh
PGPASSWORD=<token> psql -h 127.0.0.1 -p <6433> -U <staging-1> -d <app> -c 'SELECT 1'
```

Or the MySQL wrapper, which remembers the token:

```sh
mwsql login <staging-1> --port <6433>
mwsql <staging-1> -e "SELECT count(*) FROM <table>"
mwsql <staging-1> -D <other-db> -e "SHOW TABLES"
mwsql logout <staging-1>          # forget the stored token
```

`mwsql login` reads the token interactively; `--token-stdin` takes it on stdin
and `--token-file <path>` from a file, for scripts. `mwsql --file-store envs`
lists the stored envs; `mwsql ping <env>` exits 0 if the proxy takes the token.

Without a keyring on Linux or macOS (a headless account, a container), pass `--file-store` (or
set `MWSQL_FILE_STORE=1`) on every command: tokens then live in
`$XDG_CONFIG_HOME/middlewhere/client`, readable by that account only. Anything
running as that account can read them, as it can the keyring. `mwsql <env>` is shorthand for `mwsql run <env>`, and with no `-e`
it reads one statement from stdin.

Under read-only policy a write comes back denied, not executed, and the
denial lands in the audit log.

## State directory

Created by `mwsqlctl init`. Only the audit log is readable plaintext, and it
holds no secrets.

| File | Contents |
| --- | --- |
| `config.sealed` | All credentials, bastion keys, and environment definitions, sealed with ChaCha20-Poly1305. |
| `config.sealed.bak` | The previous sealed copy, kept for atomic writes. |
| `master.key` | Present with the file keystore (the service default), locked to the owner. With `--user` the key lives in the OS keychain and there is no file. |
| `audit/audit.jsonl.YYYY-MM-DD` | One JSON line per query: decision, statement hash, row count, duration. No statement text, no secrets. |

## Running as a service

`mwsqlctl init` is the one-command path; see
[Getting started](#getting-started). To run in the foreground instead:

```sh
sudo mwsqld --state-dir <state-dir> --file-keystore run
```

`run` takes three optional flags:

| Flag | Default | What it does |
| --- | --- | --- |
| `--listen-host <addr>` | `127.0.0.1` | Address the env listeners bind. Loopback is the safe default; a non-loopback bind exposes tokens on the wire and is refused for PostgreSQL unless you set `MIDDLEWHERE_ALLOW_INSECURE_PG_CLEARTEXT=1`. |
| `--allow-tofu` | off | Accept an unpinned bastion's host key on first use instead of refusing. Convenient for capturing a fingerprint to pin; insecure to leave on, since it is exactly the moment a machine-in-the-middle would be accepted. |
| `--idle-timeout-secs <n>` | per-env, 300 | Override every env's idle backend timeout. `0` disables reaping. An in-flight query is never interrupted. |

For full control, `mwsqlctl install-service` generates the platform file (a
systemd unit with `DynamicUser=yes`, a launchd plist, or a Windows PowerShell
script) and you apply it yourself. It never escalates or enables anything on
its own.

Linux:

```sh
# 1. Generate the unit (prints to stdout; --write needs an already-elevated shell):
sudo mwsqlctl install-service \
  --service-name mwsqld \
  --exec-path /usr/local/bin/mwsqld \
  --state-dir <state-dir> --file-keystore \
  --write /etc/systemd/system/mwsqld.service

# 2. Enable and start it:
sudo systemctl daemon-reload
sudo systemctl enable --now mwsqld
sudo systemctl status mwsqld
```

macOS (launchd):

```sh
# 1. Generate the plist (run on a Mac; --write needs sudo):
sudo mwsqlctl install-service \
  --service-name mwsqld \
  --exec-path /usr/local/bin/mwsqld \
  --state-dir <state-dir> --file-keystore \
  --write com.middlewhere.mwsqld.plist

# 2. The emitted file's leading comments include the one-time steps to create the
#    dedicated `_middlewhere` account and lock the state dir; run them, then:
sudo install -m0644 com.middlewhere.mwsqld.plist \
  /Library/LaunchDaemons/com.middlewhere.mwsqld.plist
sudo launchctl load -w /Library/LaunchDaemons/com.middlewhere.mwsqld.plist
```

Windows, in an elevated PowerShell:

```powershell
# 1. Generate the install script (on the target host):
mwsqlctl install-service `
  --service-name mwsqld `
  --exec-path 'C:\Program Files\middleWHERE\mwsqld.exe' `
  --state-dir <state-dir> --file-keystore `
  --write install-mwsqld.ps1

# 2. Run it elevated. It registers the service under the NT SERVICE\mwsqld
#    virtual account, locks the state dir to that account + Administrators,
#    and sets auto-start + restart-on-fail:
.\install-mwsqld.ps1
sc.exe start mwsqld
```

On Windows the sealed config must be initialized as the service account (or
pre-seeded) before first start; the generated script prints the exact
`mwsqlctl ... init` line to run.

The daemon then runs as an account your client user cannot read, so the
master key and sealed config stay out of reach. The reference files and the
reasoning live in `installers/`.

### Admin control channel

`mwsqlctl` applies config changes through a local admin channel the daemon
exposes: a Unix socket (`/run/middlewhere/mwsqld.sock`, `/var/run/…` on
macOS) or a Windows named pipe (`\\.\pipe\middlewhere-mwsqld-control`). The
daemon owns the master key, so it re-seals and applies each change itself.
The CLI never elevates, and no config file is left root-owned.

Callers are authorized by kernel peer credentials: `SO_PEERCRED` on Linux,
`getpeereid` on macOS, `ImpersonateNamedPipeClient` plus
`CheckTokenMembership` on Windows. Access is limited to root/Administrators,
the service account, and the `middlewhere-admins` group; everyone else is
denied at the door. Every mutation, denial, and read is written to the audit
log with the peer's OS identity. The channel is local-only; there is no
remote administration. When the daemon is stopped, `mwsqlctl --offline` edits
the sealed config directly from an elevated shell.

Service mode must use `--file-keystore`: the daemon account has no login
session, so the OS keyring is unreachable. The master key lives in a
`0700`/ACL-locked state dir instead.

For a non-loopback PostgreSQL bind the daemon refuses cleartext auth unless
you set `MIDDLEWHERE_ALLOW_INSECURE_PG_CLEARTEXT=1`. Use a tunnel instead.

## Build and test

Rust 1.89 or newer.

```sh
cargo build --release
cargo test --workspace
```

Tests that need a live database are skipped unless you point them at one:

```sh
MYSQL_TEST_URL='mysql://user:pass@127.0.0.1:3306/db' \
PG_TEST_URL='postgres://user:pass@127.0.0.1:5432/db' \
cargo test --workspace
```

`.cargo/config.toml` pins `http.check-revoke = false` (Windows schannel
cannot reach the revocation endpoints here).

## Versioning

One version in `Cargo.toml` covers all three binaries; `--version` reports
it. Before 1.0, minor versions may break compatibility and patch versions are
fixes only. See [CHANGELOG.md](CHANGELOG.md).

## Good to know

- PostgreSQL prepared statements and parameters work. Parameters are inlined
  and run through the simple-query path, so there are no server-side cursors
  (`maxRows` is ignored, the whole result comes back) and no `COPY`.
- PostgreSQL gets each statement rebuilt from what the firewall parsed, not the
  client's text. Comments are dropped, so hints in them have no effect, and a
  few rare spellings (`N'...'`, `U&"..."`) are refused.
- MySQL handles normal queries. No server-side prepared statements; client-side
  prepared statements (the Connector/J default) work. Quoted variable names
  (`@'x'`) are refused; `@x` works.
- The local port has no TLS because it is loopback-only. Turn SSL off client
  side.
- There is no TLS to the backend yet. Put a bastion in front of a remote
  database, and the SSH tunnel encrypts the hop. `env add --url` refuses a URL
  that requires TLS (`sslmode=require` and friends) rather than silently
  connecting in the clear.
- Each client connection gets its own backend connection for its whole
  session, so `USE`, `SET`, transactions and temp tables behave as they would
  on a direct connection. When the client disconnects outside a transaction,
  the backend connection is kept for the next session, reset first if it may
  hold state (what MySQL can still carry over: see `--reset-on-release`
  above); otherwise it is closed. `max_pool` (default 16) caps concurrent client sessions per environment.
- Read-only is the default and is enforced for every client. Back it with a
  database account that can only read.
- Config changes from `mwsqlctl` or the standalone wizard apply live over the
  admin channel, no restart. The wizard inside `init` applies its changes with
  one service restart at the end. `--user`/`--offline` edit the sealed config
  file directly; restart a running `mwsqld` to pick those up.
- MySQL clients pick the database as usual: `mysql -D <db>`, `USE <db>`, or a
  GUI's database picker. A database that cannot be selected fails every
  statement with the backend's error (`1049` for an unknown database) rather
  than running it against the env's default.
- Re-pinning a bastion's host key takes effect without a restart: the daemon
  forgets the cached SSH session, so new connections reconnect under the new
  pin. Sessions already running finish on the old tunnel. If an environment
  cannot reconnect under the new pin it is stopped rather than left on the old
  one, and the command tells you which went offline.
- A client session that sends nothing for 5 minutes is closed, which frees its
  backend connection (per-env `idle_timeout_secs`, default 300s;
  `mwsqld run --idle-timeout-secs <N>` overrides every env, `0` disables). An
  in-flight query is never interrupted. Clients that stay connected for long
  idle stretches (DBeaver, IDEs) should enable keep-alive or reconnect. A
  session sitting in an open transaction gets the same window counted from its
  last statement, so pings can't keep its locks held.
- A dropped bastion link (sleep, VPN flap, NAT timeout, bastion restart)
  heals without a restart. An SSH keepalive notices a silent drop within about
  a minute; the next connection redials once, re-checking the host key, and
  failed dials back off up to 30s. A rejected password is retried after 5
  minutes, so a shared account is not locked out; an unpinned host key stops
  redialing until the bastion is changed. An unpinned bastion accepted with
  `--allow-tofu` stays held to the key it first presented.
- SSH bastions take a password or a private key.
- Sessions behind one bastion share its SSH connection. A client that stops
  reading a large result stops only its own session: up to 8 MiB is held for
  it, and the others go on. This needs a patched copy of the SSH library,
  kept in `vendor/` until upstream has the fix.

## License

MIT. See [LICENSE](LICENSE).
