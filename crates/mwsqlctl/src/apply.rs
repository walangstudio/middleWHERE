//! `mwsqlctl export` and `apply`: the config as a TOML file with no secret in
//! it. Apply diffs the file against the live config and sends the same
//! requests the edit commands do, so live apply, validation and the audit log
//! come for free. It is not atomic but converges: after a failure, fix the
//! cause and run it again. A change the service saved but could not put live
//! counts as applied and apply goes on; it ends with an error naming each
//! one, since a rerun has nothing to redo: fix the cause, restart mwsqld.

use std::collections::BTreeMap;
use std::io::IsTerminal;

use anyhow::{anyhow, bail, Context, Result};

use mw_core::config::Policy;
use mw_core::control::SAVED_BUT;
use mw_core::manifest::{self, Action, Manifest, SecretRef};
use mw_core::mutate::BastionAuthInput;
use mw_core::secret::{SecretBytes, SecretStr};

use crate::backend::Backend;
use crate::ops;

const HEADER: &str = "\
# middleWHERE config, written by `mwsqlctl export`. It holds no secret:
# each password or key names an environment variable ({ env = \"...\" }) or a
# file ({ file = \"...\" }) that `mwsqlctl apply` reads. Client tokens are
# never here; hand them out with `mwsqlctl grant <env>`. Hosts and users are
# still topology: keep this file private.

";

pub fn export_toml(backend: &Backend) -> Result<String> {
    Ok(format!("{HEADER}{}", to_toml(&backend.export()?)?))
}

/// TOML with each secret reference and custom policy as an inline table on
/// its own line (`password = { env = "..." }`), not a section of its own.
fn to_toml(m: &Manifest) -> Result<String> {
    let mut doc: toml_edit::DocumentMut = toml::to_string(m)?.parse()?;
    for (_, kind) in doc.iter_mut() {
        let Some(objects) = kind.as_table_mut() else {
            continue;
        };
        for (_, object) in objects.iter_mut() {
            let Some(fields) = object.as_table_mut() else {
                continue;
            };
            for key in ["password", "key", "passphrase", "policy"] {
                if let Some(item) = fields.get_mut(key) {
                    if let Some(t) = item.as_table() {
                        let inline = t.clone().into_inline_table();
                        *item = toml_edit::value(inline);
                        // A section header's key has no space before `=`.
                        if let Some(mut k) = fields.key_mut(key) {
                            k.leaf_decor_mut().set_suffix(" ");
                        }
                    }
                }
            }
        }
    }
    Ok(doc.to_string())
}

pub struct ApplyOpts {
    pub dry_run: bool,
    /// `--i-know-what-im-doing`: allow a policy that lets clients write.
    pub confirm_writes: bool,
    /// `--replace-host-keys`: allow changing a bastion's pinned keys.
    pub replace_host_keys: bool,
}

/// The error names the line, never quotes it: the line may hold a password
/// someone typed in by mistake.
pub fn parse(text: &str) -> Result<Manifest> {
    toml::from_str(text).map_err(|e| {
        let line = e
            .span()
            .map(|s| text[..s.start].matches('\n').count() + 1)
            .map_or(String::new(), |l| format!("line {l}: "));
        anyhow!("{line}{}", e.message())
    })
}

/// Read a relative `{ file = ... }` against the file's own directory, not the
/// shell's.
pub fn resolve_files(m: &mut Manifest, dir: &std::path::Path) {
    let refs = m
        .bastions
        .values_mut()
        .flat_map(|b| [&mut b.password, &mut b.key, &mut b.passphrase])
        .chain(m.credentials.values_mut().map(|c| &mut c.password));
    for r in refs {
        if let Some(SecretRef::File(p)) = r {
            if p.is_relative() {
                *p = dir.join(&*p);
            }
        }
    }
}

/// Returns whether anything changed.
pub fn apply(backend: &Backend, desired: &Manifest, opts: ApplyOpts) -> Result<bool> {
    let current = backend.export()?;
    let plan = manifest::plan(&current, desired)?;
    for u in &plan.unmanaged {
        eprintln!("note: {u} is not in the file; apply leaves it alone");
    }
    if !plan.blocked.is_empty() {
        for b in &plan.blocked {
            eprintln!("cannot apply: {b}");
        }
        bail!("nothing applied");
    }
    if plan.changes.is_empty() {
        check_served(backend, desired)?;
        eprintln!("nothing to change");
        return Ok(false);
    }
    for c in &plan.changes {
        println!("{}", c.summary);
    }
    if opts.dry_run {
        eprintln!("dry run: nothing applied");
        return Ok(false);
    }
    if plan.allows_writes() && !opts.confirm_writes {
        bail!("the file lets an env write; pass --i-know-what-im-doing to apply it");
    }
    if plan.replaces_pins(&current) && !opts.replace_host_keys {
        bail!(
            "the file changes a bastion's pinned host keys. A changed key means the server \
             was rebuilt, or someone is intercepting the connection: confirm the new \
             fingerprints with the server's owner, then pass --replace-host-keys"
        );
    }
    // Read every secret before the first change, so a missing one stops
    // apply with nothing half-done.
    let mut secrets = Secrets::default();
    for c in &plan.changes {
        match &c.action {
            Action::AddBastion(n) => {
                let b = &desired.bastions[n];
                secrets.bastions.insert(n.clone(), bastion_auth(n, b)?);
            }
            Action::AddCred(n) => {
                let r = desired.credentials[n]
                    .password
                    .as_ref()
                    .ok_or_else(|| anyhow!("credential {n}: no password"))?;
                let what = format!("credential {n} password");
                secrets.creds.insert(n.clone(), secret_str(r, &what)?);
            }
            _ => {}
        }
    }
    let total = plan.changes.len();
    let mut not_live = Vec::new();
    for (i, c) in plan.changes.into_iter().enumerate() {
        match run(backend, desired, c.action, &mut secrets) {
            Ok(()) => {}
            Err(e) if e.root_cause().to_string().contains(SAVED_BUT) => {
                eprintln!("{}: {e:#}", c.summary);
                not_live.push(c.summary);
            }
            Err(e) => {
                return Err(e.context(format!(
                    "{} failed; {i} of {total} changes applied. Fix it and run apply again",
                    c.summary
                )))
            }
        }
    }
    eprintln!(
        "applied {total} change{}",
        if total == 1 { "" } else { "s" }
    );
    if !not_live.is_empty() {
        bail!(
            "saved, but the service could not put live: {}. Fix the cause above, then restart mwsqld (a rerun has nothing to redo)",
            not_live.join("; ")
        );
    }
    check_served(backend, desired)?;
    Ok(true)
}

/// The file's envs the running service is not serving. The config already
/// matches, so a rerun has nothing to change: say so instead of passing.
fn check_served(backend: &Backend, desired: &Manifest) -> Result<()> {
    let down: Vec<String> = backend
        .unserved_envs()?
        .into_iter()
        .filter(|n| desired.envs.contains_key(n))
        .collect();
    if down.is_empty() {
        return Ok(());
    }
    bail!(
        "the config matches the file, but the service is not serving env {}. \
         `mwsqlctl status` and the mwsqld log say why (a listen port in use, say); \
         fix that, then restart the service",
        down.join(", ")
    )
}

#[derive(Default)]
struct Secrets {
    bastions: BTreeMap<String, BastionAuthInput>,
    creds: BTreeMap<String, SecretStr>,
}

fn run(backend: &Backend, desired: &Manifest, action: Action, secrets: &mut Secrets) -> Result<()> {
    match action {
        Action::AddBastion(n) => {
            let b = &desired.bastions[&n];
            let auth = secrets.bastions.remove(&n).expect("resolved above");
            let input = ops::BastionInput {
                name: n,
                host: b.host.clone(),
                port: b.port,
                ssh_user: b.ssh_user.clone(),
                key_file: None,
                password_stdin: false,
                fingerprints: b.fingerprints.clone(),
            };
            backend.add_bastion_with(&input, auth)
        }
        Action::SetBastion(n, patch) => backend.set_bastion(&n, patch),
        Action::PinBastion(n, fps) => backend.set_fingerprints(&n, fps),
        Action::AddCred(n) => {
            let pw = secrets.creds.remove(&n).expect("resolved above");
            backend.add_credential(&n, &desired.credentials[&n].db_user, Some(pw))
        }
        Action::SetCredUser(n, user) => backend.set_cred_user(&n, &user),
        Action::AddEnv(n) => {
            let e = &desired.envs[&n];
            let out = backend.add_env(ops::EnvInput {
                name: n.clone(),
                backend_host: e.backend_host.clone(),
                backend_port: e.backend_port,
                engine: e.engine,
                database: e.database.clone(),
                bastion: e.bastion.clone(),
                credential: e.credential.clone(),
                policy: Policy::ReadOnly,
                listen_port: e.listen_port,
                max_pool: e.max_pool,
                reset_on_release: e.reset_on_release.unwrap_or(false),
            })?;
            // The minted token is dropped: tokens never pass through apply.
            eprintln!(
                "env {n} listens on port {}; hand out access with `mwsqlctl grant {}`",
                out.listen_port,
                mw_core::mutate::paste_safe(&n, "<env>")
            );
            match out.note {
                Some(note) => bail!("{SAVED_BUT} not served yet ({note})"),
                None => Ok(()),
            }
        }
        Action::SetEnv(n, patch) => backend.set_env(&n, patch),
        Action::SetPolicy(n, target) => backend.set_policy(&n, target, true),
    }
}

fn bastion_auth(name: &str, b: &manifest::BastionSpec) -> Result<BastionAuthInput> {
    if let Some(r) = &b.password {
        return Ok(BastionAuthInput::Password(secret_str(
            r,
            &format!("bastion {name} password"),
        )?));
    }
    let key = b
        .key
        .as_ref()
        .ok_or_else(|| anyhow!("bastion {name}: no password or key"))?;
    let passphrase = b
        .passphrase
        .as_ref()
        .map(|r| secret_str(r, &format!("bastion {name} key passphrase")))
        .transpose()?;
    let pem = match key {
        SecretRef::File(path) => {
            // Catch a wrong passphrase or a non-key file now, not at first connect.
            ops::check_key(path, passphrase.as_ref())?;
            std::fs::read(path).with_context(|| format!("read key {}", path.display()))?
        }
        // Not checked here like a key file: the check reads a path. A bad
        // key fails the bastion's first connect.
        SecretRef::Env(var) => std::env::var(var)
            .ok()
            .filter(|k| !k.trim().is_empty())
            .ok_or_else(|| anyhow!("bastion {name} key: set {var}"))?
            .into_bytes(),
    };
    Ok(BastionAuthInput::Key {
        pem: SecretBytes::new(pem),
        passphrase,
    })
}

/// A secret from its variable or file. An unset variable is prompted for on a
/// terminal; with no terminal, apply stops and names the variable.
fn secret_str(r: &SecretRef, what: &str) -> Result<SecretStr> {
    let s = match r {
        SecretRef::Env(var) => match std::env::var(var) {
            Ok(v) => v,
            Err(_) if std::io::stdin().is_terminal() => {
                rpassword::prompt_password(format!("{what} ({var} is unset): "))?
            }
            Err(_) => bail!("{what}: set {var}"),
        },
        SecretRef::File(path) => std::fs::read_to_string(path)
            .with_context(|| format!("{what}: read {}", path.display()))?
            .trim_end_matches(['\n', '\r'])
            .to_string(),
    };
    if s.is_empty() {
        bail!("{what} is empty");
    }
    Ok(SecretStr::new(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_secret_files_are_read_from_the_file_s_directory() {
        let abs = std::env::temp_dir().join("c.pw");
        let text = format!(
            "[credentials.a]
db_user = \"a\"
password = {{ file = \"pw/a\" }}
             [credentials.b]
db_user = \"b\"
password = {{ file = {abs:?} }}
"
        );
        let mut m = parse(&text).unwrap();
        let dir = std::path::Path::new("conf");
        resolve_files(&mut m, dir);
        let file = |n: &str| match &m.credentials[n].password {
            Some(SecretRef::File(p)) => p.clone(),
            other => panic!("{other:?}"),
        };
        assert_eq!(file("a"), dir.join("pw/a"));
        assert_eq!(file("b"), abs);
    }

    #[test]
    fn literal_password_in_the_file_is_a_parse_error() {
        let text = r#"
[credentials.app]
db_user = "app"
password = "hunter2"
"#;
        let err = parse(text).unwrap_err().to_string();
        assert!(!err.contains("hunter2"), "{err}");
        assert!(err.starts_with("line 4: "), "{err}");
        assert!(parse(&text.replace("\"hunter2\"", "{ env = \"X\" }")).is_ok());
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(parse(
            "[envs.a]\nengine = \"mysql\"\nbackend_host = \"h\"\ncredential = \"c\"\ntypo = 1\n"
        )
        .is_err());
    }

    #[test]
    fn secret_from_file_drops_the_newline() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("pw");
        std::fs::write(&p, "s3cret\n").unwrap();
        let s = secret_str(&SecretRef::File(p), "x").unwrap();
        assert_eq!(s.expose(), "s3cret");
    }
}
