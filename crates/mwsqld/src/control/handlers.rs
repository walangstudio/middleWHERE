//! Control-request dispatch: apply one CLI-sent mutation or read to the live
//! daemon. Every mutation runs under `daemon.config_write` (serializing the
//! load -> mutate -> save -> apply cycle), persists via
//! [`mw_core::state::with_config`] (validate + atomic reseal), then reflects the
//! change onto the running env table through the `Daemon::apply_*` methods.
//!
//! Persist-then-apply ordering: `with_config` writes the sealed config first; if
//! the live apply then fails (e.g. a port is momentarily taken) the config is
//! already durable, so we return an error telling the operator to restart the
//! service rather than panicking or leaving disk and memory disagreeing.

use std::sync::Arc;

use anyhow::Result;
use tracing::warn;

use mw_core::audit::Decision;
use mw_core::config::Config;
use mw_core::control::{
    BastionInputDto, CredInputDto, EnvInputDto, ProbeResultDto, Request, Response, SAVED_BUT,
};
use mw_core::listing::{bastion_row, cred_row, engine_label, env_row};
use mw_core::mutate::{
    add_bastion, add_cred, add_env, grant_env, merge_import, revoke_env, rm_bastion, rm_cred,
    rm_env, rotate_bastion, rotate_cred, set_bastion, set_cred_user, set_env, set_fingerprints,
    set_policy, BastionAddArgs, EnvAddArgs, PolicyTarget,
};
use mw_core::state::{load_config, with_config};

use super::peercred::PeerIdentity;
use super::{admin_event, Daemon};
use crate::{refuse_pg_cleartext, test_envs, Probe};

/// Apply one request. Returns the [`Response`] to frame back to the client;
/// never panics on client input.
pub(crate) async fn dispatch(daemon: &Arc<Daemon>, peer: &PeerIdentity, req: Request) -> Response {
    match req {
        // A stray second Hello is a protocol error, not a mutation.
        Request::Hello { .. } => Response::Error("unexpected Hello after handshake".into()),

        // ---- bastion mutations ----
        Request::AddBastion(dto) => add_bastion_req(daemon, peer, dto).await,
        Request::RmBastion { name } => {
            let target = name.clone();
            let resp = simple_mutation(daemon, peer, "rm_bastion", &target, move |cfg| {
                rm_bastion(cfg, &name)
            })
            .await;
            // Drop any cached SSH session so a later bastion of the same name
            // cannot silently inherit the removed one's tunnel. rm_bastion only
            // succeeds when no env references it, so nothing needs rebuilding.
            if matches!(resp, Response::Ok) {
                daemon.bastions.evict(&target).await;
            }
            resp
        }
        Request::SetFingerprints {
            bastion,
            fingerprints,
        } => {
            let name = bastion.clone();
            bastion_change(daemon, peer, "set_fingerprints", bastion, move |cfg| {
                set_fingerprints(cfg, &name, fingerprints)
            })
            .await
        }
        Request::SetBastion { name, patch } => {
            let target = name.clone();
            bastion_change(daemon, peer, "set_bastion", name, move |cfg| {
                set_bastion(cfg, &target, patch)
            })
            .await
        }
        Request::RotateBastion { name, auth } => {
            let target = name.clone();
            bastion_change(daemon, peer, "rotate_bastion", name, move |cfg| {
                rotate_bastion(cfg, &target, auth)
            })
            .await
        }

        // ---- credential mutations ----
        Request::AddCred(dto) => {
            let CredInputDto {
                name,
                backend_user,
                password,
            } = dto;
            let target = name.clone();
            simple_mutation(daemon, peer, "add_cred", &target, move |cfg| {
                add_cred(cfg, &name, &backend_user, password)
            })
            .await
        }
        Request::RotateCred { name, password } => {
            let target = name.clone();
            cred_change(daemon, peer, "rotate_cred", name, move |cfg| {
                rotate_cred(cfg, &target, password)
            })
            .await
        }
        Request::SetCredUser { name, backend_user } => {
            let target = name.clone();
            cred_change(daemon, peer, "set_cred_user", name, move |cfg| {
                set_cred_user(cfg, &target, &backend_user)
            })
            .await
        }
        Request::RmCred { name } => {
            simple_mutation(daemon, peer, "rm_cred", &name.clone(), move |cfg| {
                rm_cred(cfg, &name)
            })
            .await
        }

        // ---- env + token lifecycle ----
        Request::AddEnv(dto) => add_env_req(daemon, peer, dto).await,
        Request::RmEnv { name } => rm_env_req(daemon, peer, name).await,
        Request::SetEnv { name, patch } => set_env_req(daemon, peer, name, patch).await,
        Request::Grant { env, label } => grant_req(daemon, peer, env, label).await,
        Request::Revoke { env, label } => revoke_req(daemon, peer, env, label).await,
        Request::SetPolicy {
            env,
            target,
            confirm_unsafe,
        } => set_policy_req(daemon, peer, env, target, confirm_unsafe).await,
        Request::Import(cfg) => import_req(daemon, peer, *cfg).await,

        // ---- reads ----
        Request::Export => export(daemon, peer),
        Request::ListBastions => list_bastions(daemon, peer),
        Request::ListCreds => list_creds(daemon, peer),
        Request::ListEnvs => list_envs(daemon, peer),
        Request::Status => status(daemon, peer).await,
        Request::AuditTail { n } => audit_tail(daemon, peer, n),
        Request::Probe { env, all } => probe_req(daemon, peer, env, all).await,
    }
}

// ---------------------------------------------------------------------------
// mutation helpers
// ---------------------------------------------------------------------------

/// A mutation whose only live effect is the persisted config (no env-table
/// apply): add/remove an unreferenced bastion/credential.
/// Runs the transform under the config-write lock and audits the outcome.
async fn simple_mutation<F>(
    daemon: &Arc<Daemon>,
    peer: &PeerIdentity,
    action: &str,
    target: &str,
    transform: F,
) -> Response
where
    F: FnOnce(&mut Config) -> Result<()> + Send,
{
    let _guard = daemon.config_write.lock().await;
    match with_config(&daemon.state_dir, &daemon.ks, transform) {
        Ok(()) => {
            admin_event(peer, action, target, Decision::Allow, None).emit();
            Response::Ok
        }
        Err(e) => fail(peer, action, target, e),
    }
}

async fn add_bastion_req(
    daemon: &Arc<Daemon>,
    peer: &PeerIdentity,
    dto: BastionInputDto,
) -> Response {
    let target = dto.name.clone();
    let _guard = daemon.config_write.lock().await;
    let result = with_config(&daemon.state_dir, &daemon.ks, |cfg| {
        add_bastion(
            cfg,
            BastionAddArgs {
                name: &dto.name,
                host: &dto.host,
                port: dto.port,
                ssh_user: &dto.ssh_user,
                auth: dto.auth,
                fingerprints: dto.fingerprints,
            },
        )
    });
    match result {
        // A brand-new bastion is referenced by no env yet, so nothing on the
        // live env table needs rebuilding.
        Ok(()) => {
            admin_event(peer, "add_bastion", &target, Decision::Allow, None).emit();
            Response::Ok
        }
        Err(e) => fail(peer, "add_bastion", &target, e),
    }
}

/// Change how a bastion is reached (its pins, address, user or secret) and
/// make it bite without a restart: forget the cached SSH session, then rebuild
/// every env that references the bastion so its next tunnel re-runs the
/// host-key check against the current pins. Without the evict+rebuild a TOFU-accepted (possibly MITM'd)
/// session would keep serving until the daemon restarted, which is exactly what
/// pinning exists to stop.
///
/// Graceful while the rebuild SUCCEEDS: sessions already in flight finish on
/// the old tunnel, only new connections get the re-checked one. Cutting live
/// sessions would mean blocking on each forward's read guard, wedging every
/// admin command behind the longest-running query.
///
/// A rebuild that FAILS must fail closed. `apply_rebuild_backend` builds before
/// it publishes, so a rejected host key leaves the old runtime in place - and
/// that old runtime is the tunnel the operator just declared untrusted. Serving
/// new connections through it would invert the whole point of re-pinning, so
/// the env is taken offline instead and the operator is told so plainly.
async fn bastion_change<F>(
    daemon: &Arc<Daemon>,
    peer: &PeerIdentity,
    action: &str,
    bastion: String,
    transform: F,
) -> Response
where
    F: FnOnce(&mut Config) -> Result<()> + Send,
{
    let _guard = daemon.config_write.lock().await;
    if let Err(e) = with_config(&daemon.state_dir, &daemon.ks, transform) {
        return fail(peer, action, &bastion, e);
    }
    daemon.bastions.evict(&bastion).await;
    let cfg = match load_config(&daemon.state_dir, &daemon.ks) {
        Ok(c) => c,
        Err(e) => return fail(peer, action, &bastion, e),
    };
    let affected: Vec<String> = cfg
        .envs
        .iter()
        .filter(|(_, e)| e.bastion.as_deref() == Some(bastion.as_str()))
        .map(|(n, _)| n.clone())
        .collect();
    // Check the new pin here: a key the bastion does not present stops its
    // envs and says so, rather than leaving them up and refusing every
    // client. A bastion that is merely down keeps them up, as at start.
    let mut live = Vec::new();
    for env_name in &affected {
        if daemon.has_env(env_name).await {
            live.push(env_name.clone());
        }
    }
    // Any other dial failure (a wrong password, a dead port) is reported
    // after the rebuild, so `rotate` with a bad secret does not pass quietly.
    // Dialed whenever an env uses it, served or not: serving one tolerates a
    // failed login, so it would not say.
    let mut unreachable = None;
    if let (false, Some(b)) = (affected.is_empty(), cfg.bastions.get(&bastion)) {
        if let Err(e) = daemon
            .bastions
            .get_or_open(&bastion, b, daemon.allow_tofu)
            .await
            .map(drop)
            .or_else(|e| {
                if mw_net::ssh::is_host_key_rejection(&e) {
                    Err(e)
                } else {
                    unreachable = Some(format!("{e:#}"));
                    Ok(())
                }
            })
        {
            if live.is_empty() {
                return fail_msg(
                    peer,
                    action,
                    &bastion,
                    &format!(
                        "bastion {bastion} change {SAVED_BUT} it presents a host key that is \
                         not pinned ({e:#}). Its envs stay down: verify the real key, then pin it."
                    ),
                );
            }
            let mut stopped = Vec::new();
            for env_name in &live {
                daemon.apply_rm_env(env_name).await;
                stopped.push(format!("{env_name}: {e:#}"));
            }
            return stopped_after_failed_repin(peer, action, &bastion, &stopped);
        }
    }
    // Rebuild every affected env even if one fails: bailing early would leave
    // the rest still pinned to the old key with nothing to retry them.
    let mut stopped = Vec::new();
    let mut down = Vec::new();
    for env_name in &affected {
        let Some(env) = cfg.envs.get(env_name) else {
            continue;
        };
        // An env not served (say, stopped by an earlier bad pin) may come up
        // now that the pin is right.
        if !daemon.has_env(env_name).await {
            try_serve(daemon, &cfg, env, env_name, &mut down).await;
            continue;
        }
        if let Err(e) = daemon.apply_rebuild_backend(&cfg, env, env_name).await {
            daemon.apply_rm_env(env_name).await;
            stopped.push(format!("{env_name}: {e:#}"));
        }
    }
    if !stopped.is_empty() {
        return stopped_after_failed_repin(peer, action, &bastion, &stopped);
    }
    if let Some(e) = unreachable {
        down.insert(
            0,
            format!("bastion {bastion} did not take the connection ({e}); its envs retry it"),
        );
    }
    saved_unless_down(peer, action, &bastion, &down)
}

/// Bring up an env the daemon is not serving (its start failed), after a
/// change that may have fixed it. One that still fails (or an engine the
/// daemon does not serve) stays down; its reason is added to `down`.
async fn try_serve(
    daemon: &Arc<Daemon>,
    cfg: &mw_core::config::Config,
    env: &mw_core::config::Env,
    name: &str,
    down: &mut Vec<String>,
) {
    if let Err(e) = daemon.apply_add_env(cfg, env, name).await {
        warn!(env = name, err = %format!("{e:#}"), "env still not served");
        down.push(format!(
            "env {name} is not served (restart mwsqld once fixed): {e:#}"
        ));
    }
}

/// Ok, unless an env [`try_serve`] tried is still down: the change is saved
/// either way, but the operator must hear that the env is not serving.
fn saved_unless_down(peer: &PeerIdentity, action: &str, target: &str, down: &[String]) -> Response {
    if down.is_empty() {
        admin_event(peer, action, target, Decision::Allow, None).emit();
        return Response::Ok;
    }
    fail_msg(
        peer,
        action,
        target,
        &format!("{SAVED_BUT} not working yet: {}", down.join("; ")),
    )
}

/// Change a credential (its password or backend user). The change only
/// reaches live sessions once each env that uses it rebuilds its backend pool,
/// so every affected env is rebuilt.
async fn cred_change<F>(
    daemon: &Arc<Daemon>,
    peer: &PeerIdentity,
    action: &str,
    name: String,
    transform: F,
) -> Response
where
    F: FnOnce(&mut Config) -> Result<()> + Send,
{
    let _guard = daemon.config_write.lock().await;
    if let Err(e) = with_config(&daemon.state_dir, &daemon.ks, transform) {
        return fail(peer, action, &name, e);
    }
    let cfg = match load_config(&daemon.state_dir, &daemon.ks) {
        Ok(c) => c,
        Err(e) => return fail(peer, action, &name, e),
    };
    // Every env is tried: stopping at the first failure would leave the rest
    // on the old credential with nothing to retry them.
    let mut down = Vec::new();
    for (env_name, env) in cfg.envs.iter().filter(|(_, e)| e.credential == name) {
        if !daemon.has_env(env_name).await {
            try_serve(daemon, &cfg, env, env_name, &mut down).await;
        } else if let Err(e) = daemon.apply_rebuild_backend(&cfg, env, env_name).await {
            down.push(format!(
                "{env_name} still uses the old credential (restart mwsqld once fixed): {e:#}"
            ));
        }
    }
    saved_unless_down(peer, action, &name, &down)
}

async fn add_env_req(daemon: &Arc<Daemon>, peer: &PeerIdentity, dto: EnvInputDto) -> Response {
    let target = dto.name.clone();
    if let Err(e) = refuse_pg_cleartext(&dto.name, dto.engine, &daemon.listen_host) {
        return fail(peer, "add_env", &target, e);
    }
    let _guard = daemon.config_write.lock().await;
    let backend_port = dto
        .backend_port
        .unwrap_or_else(|| dto.engine.default_port());
    let out = {
        let dto = &dto;
        with_config(&daemon.state_dir, &daemon.ks, |cfg| {
            add_env(
                cfg,
                EnvAddArgs {
                    name: &dto.name,
                    backend_host: &dto.backend_host,
                    backend_port,
                    default_database: dto.database.as_deref(),
                    bastion: dto.bastion.as_deref(),
                    credential: &dto.credential,
                    policy: dto.policy.clone(),
                    listen_port: dto.listen_port,
                    max_pool: dto.max_pool,
                    reset_on_release: dto.reset_on_release,
                    engine: dto.engine,
                },
            )
        })
    };
    let out = match out {
        Ok(o) => o,
        Err(e) => return fail(peer, "add_env", &target, e),
    };
    // Spin the new env up on the live daemon: this binds its listener, so a port
    // conflict surfaces here (after the config is already durable).
    let cfg = match load_config(&daemon.state_dir, &daemon.ks) {
        Ok(c) => c,
        Err(e) => return fail(peer, "add_env", &target, e),
    };
    match cfg.envs.get(&target) {
        Some(env) => {
            if let Err(e) = daemon.apply_add_env(&cfg, env, &target).await {
                // The env + its token hash are already durable. The minted token
                // is ONE-TIME — never swallow it, or the operator is locked out
                // of an env that now exists. Return it with the not-yet-live
                // condition recorded in the audit log; a restart binds the env.
                return token_but_not_live(peer, "add_env", &target, out, e);
            }
        }
        None => return fail_msg(peer, "add_env", &target, "env vanished after save"),
    }
    admin_event(peer, "add_env", &target, Decision::Allow, None).emit();
    Response::Token(out.into())
}

/// Change an env's settings and apply them live. A new port is bound BEFORE
/// anything is saved, so a taken port changes nothing. Then the env's runtime
/// is rebuilt: in-flight sessions keep the old one, except on a port change,
/// where the old listener's sessions end with it.
async fn set_env_req(
    daemon: &Arc<Daemon>,
    peer: &PeerIdentity,
    name: String,
    patch: mw_core::mutate::EnvPatch,
) -> Response {
    let _guard = daemon.config_write.lock().await;
    let mut cfg = match load_config(&daemon.state_dir, &daemon.ks) {
        Ok(c) => c,
        Err(e) => return fail(peer, "set_env", &name, e),
    };
    let old_port = cfg.envs.get(&name).map(|e| e.listen_port);
    // Validate against a copy first, so the bind below uses the final port.
    if let Err(e) = set_env(&mut cfg, &name, patch.clone()) {
        return fail(peer, "set_env", &name, e);
    }
    let env = cfg.envs[&name].clone();
    if let Err(e) = refuse_pg_cleartext(&name, env.engine, &daemon.listen_host) {
        return fail(peer, "set_env", &name, e);
    }
    let live = daemon.has_env(&name).await;
    // Its own current port is no change: binding it again would fail.
    let new_listener = match (live, patch.listen_port) {
        (true, Some(p)) if Some(p) != old_port => {
            match daemon.bind_env_port(&name, env.listen_port).await {
                Ok(l) => Some(l),
                Err(e) => return fail(peer, "set_env", &name, e),
            }
        }
        _ => None,
    };
    {
        let name_for_tx = name.clone();
        if let Err(e) = with_config(&daemon.state_dir, &daemon.ks, move |c| {
            set_env(c, &name_for_tx, patch)
        }) {
            return fail(peer, "set_env", &name, e);
        }
    }
    // An env not served (its start failed) is brought up with the new
    // settings, which may be what fixes it.
    let applied = match (live, new_listener) {
        (true, Some(l)) => daemon.apply_replace_env(&cfg, &env, &name, l).await,
        (true, None) => daemon.apply_rebuild_backend(&cfg, &env, &name).await,
        (false, _) => daemon.apply_add_env(&cfg, &env, &name).await,
    };
    if let Err(e) = applied {
        let what = if live {
            "not applied live"
        } else {
            "still not served"
        };
        return fail_msg(
            peer,
            "set_env",
            &name,
            &format!("{SAVED_BUT} {what} (restart mwsqld once fixed): {e:#}"),
        );
    }
    admin_event(peer, "set_env", &name, Decision::Allow, None).emit();
    Response::Ok
}

async fn rm_env_req(daemon: &Arc<Daemon>, peer: &PeerIdentity, name: String) -> Response {
    let _guard = daemon.config_write.lock().await;
    {
        let name_for_tx = name.clone();
        if let Err(e) = with_config(&daemon.state_dir, &daemon.ks, move |cfg| {
            rm_env(cfg, &name_for_tx)
        }) {
            return fail(peer, "rm_env", &name, e);
        }
    }
    daemon.apply_rm_env(&name).await;
    admin_event(peer, "rm_env", &name, Decision::Allow, None).emit();
    Response::Ok
}

async fn grant_req(
    daemon: &Arc<Daemon>,
    peer: &PeerIdentity,
    env: String,
    label: Option<String>,
) -> Response {
    let _guard = daemon.config_write.lock().await;
    let out = {
        let env = env.clone();
        with_config(&daemon.state_dir, &daemon.ks, move |cfg| {
            grant_env(cfg, &env, label.as_deref())
        })
    };
    let out = match out {
        Ok(o) => o,
        Err(e) => return fail(peer, "grant", &env, e),
    };
    // Publish the new token set so new client connections must present a token
    // in it. Sessions already open keep running, also those on a token just
    // replaced (pool reused); `revoke` is what ends a client's sessions.
    let cfg = match load_config(&daemon.state_dir, &daemon.ks) {
        Ok(c) => c,
        Err(e) => return fail(peer, "grant", &env, e),
    };
    match cfg.envs.get(&env) {
        Some(e) => {
            if let Err(err) = daemon.apply_swap_authz(&env, e.auth_set()).await {
                // The rotated token hash is durable; the cleartext is one-time.
                // Return it rather than stranding the operator with a token they
                // just invalidated but never received.
                return token_but_not_live(peer, "grant", &env, out, err);
            }
        }
        None => return fail_msg(peer, "grant", &env, "env vanished after save"),
    }
    admin_event(peer, "grant", &env, Decision::Allow, None).emit();
    Response::Token(out.into())
}

async fn revoke_req(
    daemon: &Arc<Daemon>,
    peer: &PeerIdentity,
    env: String,
    label: String,
) -> Response {
    let target = format!("{env}/{label}");
    let _guard = daemon.config_write.lock().await;
    {
        let (env, label) = (env.clone(), label.clone());
        if let Err(e) = with_config(&daemon.state_dir, &daemon.ks, move |cfg| {
            revoke_env(cfg, &env, &label)
        }) {
            return fail(peer, "revoke", &target, e);
        }
    }
    let cfg = match load_config(&daemon.state_dir, &daemon.ks) {
        Ok(c) => c,
        Err(e) => return fail(peer, "revoke", &target, e),
    };
    let Some(e) = cfg.envs.get(&env) else {
        return fail_msg(peer, "revoke", &target, "env vanished after save");
    };
    if !daemon.has_env(&env).await {
        // Nothing serves it, so no session to end; the next start reads the
        // saved token set.
        admin_event(peer, "revoke", &target, Decision::Allow, None).emit();
        return Response::Ok;
    }
    // The token goes first, so no new session starts with it while the open
    // ones end.
    if let Err(err) = daemon.apply_swap_authz(&env, e.auth_set()).await {
        return persisted_but_apply_failed(peer, "revoke", &target, &env, err);
    }
    match daemon.apply_revoke(&env, &label).await {
        Ok(0) => {}
        Ok(n) => {
            let msg = format!(
                "{SAVED_BUT} {n} session(s) of {label} did not end cleanly: a request they                  sent before the revoke may still be running on the server. The token no                  longer works, and every session that used it is closed."
            );
            return fail_msg(peer, "revoke", &target, &msg);
        }
        Err(err) => return persisted_but_apply_failed(peer, "revoke", &target, &env, err),
    }
    admin_event(peer, "revoke", &target, Decision::Allow, None).emit();
    Response::Ok
}

async fn set_policy_req(
    daemon: &Arc<Daemon>,
    peer: &PeerIdentity,
    env: String,
    target: PolicyTarget,
    confirm_unsafe: bool,
) -> Response {
    // Enforce the write confirmation daemon-side, mirroring the CLI gate: a
    // client that omits confirm_unsafe cannot let an env write.
    if target.allows_writes() && !confirm_unsafe {
        let reason = "a policy that allows writes requires explicit confirmation".to_string();
        admin_event(
            peer,
            "set_policy",
            &env,
            Decision::Deny,
            Some(reason.clone()),
        )
        .emit();
        return Response::Denied(reason);
    }
    let _guard = daemon.config_write.lock().await;
    {
        let env_for_tx = env.clone();
        if let Err(e) = with_config(&daemon.state_dir, &daemon.ks, move |cfg| {
            set_policy(cfg, &env_for_tx, target)
        }) {
            return fail(peer, "set_policy", &env, e);
        }
    }
    let cfg = match load_config(&daemon.state_dir, &daemon.ks) {
        Ok(c) => c,
        Err(e) => return fail(peer, "set_policy", &env, e),
    };
    let Some(e) = cfg.envs.get(&env) else {
        return fail_msg(peer, "set_policy", &env, "env vanished after save");
    };
    if !daemon.has_env(&env).await {
        let err = anyhow::anyhow!("env {env} is not being served");
        return persisted_but_apply_failed(peer, "set_policy", &env, &env, err);
    }
    match daemon.apply_policy(&cfg, e, &env).await {
        Ok(0) => {}
        Ok(n) => {
            let msg = format!(
                "{SAVED_BUT} {n} session(s) did not end cleanly: a request they sent before \
                 the change may still be running on the server. The new policy is live, and \
                 every session from before is closed."
            );
            return fail_msg(peer, "set_policy", &env, &msg);
        }
        Err(err) if daemon.has_env(&env).await => {
            return persisted_but_apply_failed(peer, "set_policy", &env, &env, err);
        }
        Err(err) => {
            let msg = format!(
                "{SAVED_BUT} env {env} could not be brought up with the new policy, so it was \
                 stopped (restart mwsqld once fixed): {err:#}"
            );
            return fail_msg(peer, "set_policy", &env, &msg);
        }
    }
    admin_event(peer, "set_policy", &env, Decision::Allow, None).emit();
    Response::Ok
}

async fn import_req(daemon: &Arc<Daemon>, peer: &PeerIdentity, fragment: Config) -> Response {
    let new_envs: Vec<String> = fragment.envs.keys().cloned().collect();
    let target = new_envs.join(",");
    for (name, env) in &fragment.envs {
        if let Err(e) = refuse_pg_cleartext(name, env.engine, &daemon.listen_host) {
            return fail(peer, "import", &target, e);
        }
    }
    let _guard = daemon.config_write.lock().await;
    let ports = match with_config(&daemon.state_dir, &daemon.ks, move |cfg| {
        merge_import(cfg, fragment)
    }) {
        Ok(p) => p,
        Err(e) => return fail(peer, "import", &target, e),
    };
    // Every imported env is new (merge_import refuses name collisions), so each
    // needs to be brought up on the live daemon.
    let cfg = match load_config(&daemon.state_dir, &daemon.ks) {
        Ok(c) => c,
        Err(e) => return fail(peer, "import", &target, e),
    };
    for env_name in &new_envs {
        if let Some(env) = cfg.envs.get(env_name) {
            if let Err(e) = daemon.apply_add_env(&cfg, env, env_name).await {
                return persisted_but_apply_failed(peer, "import", &target, env_name, e);
            }
        }
    }
    admin_event(peer, "import", &target, Decision::Allow, None).emit();
    // The final ports: a taken one moved to the next free port.
    Response::Rows(ports.iter().map(|(n, p)| format!("{n}\t{p}")).collect())
}

// ---------------------------------------------------------------------------
// reads
// ---------------------------------------------------------------------------
//
// Successful reads are audited too (not just denials/errors): an authorized
// but compromised admin account enumerating the topology, credential names,
// or audit history should leave a forensic trail.

fn list_bastions(daemon: &Arc<Daemon>, peer: &PeerIdentity) -> Response {
    let cfg = match load_config(&daemon.state_dir, &daemon.ks) {
        Ok(c) => c,
        Err(e) => return fail(peer, "list_bastions", "", e),
    };
    // Secret-free: name, ssh endpoint, auth kind, pinned fingerprints.
    let rows = cfg
        .bastions
        .iter()
        .map(|(n, b)| bastion_row(n, b))
        .collect();
    admin_event(peer, "list_bastions", "", Decision::Allow, None).emit();
    Response::Rows(rows)
}

fn list_creds(daemon: &Arc<Daemon>, peer: &PeerIdentity) -> Response {
    let cfg = match load_config(&daemon.state_dir, &daemon.ks) {
        Ok(c) => c,
        Err(e) => return fail(peer, "list_creds", "", e),
    };
    // Secret-free: name + backend user only; the password never leaves the seal.
    let rows = cfg
        .credentials
        .iter()
        .map(|(n, c)| cred_row(n, c))
        .collect();
    admin_event(peer, "list_creds", "", Decision::Allow, None).emit();
    Response::Rows(rows)
}

fn list_envs(daemon: &Arc<Daemon>, peer: &PeerIdentity) -> Response {
    let cfg = match load_config(&daemon.state_dir, &daemon.ks) {
        Ok(c) => c,
        Err(e) => return fail(peer, "list_envs", "", e),
    };
    let rows = cfg.envs.iter().map(|(n, e)| env_row(n, e)).collect();
    admin_event(peer, "list_envs", "", Decision::Allow, None).emit();
    Response::Rows(rows)
}

fn export(daemon: &Arc<Daemon>, peer: &PeerIdentity) -> Response {
    let cfg = match load_config(&daemon.state_dir, &daemon.ks) {
        Ok(c) => c,
        Err(e) => return fail(peer, "export", "", e),
    };
    admin_event(peer, "export", "", Decision::Allow, None).emit();
    Response::Manifest(Box::new(mw_core::manifest::export(&cfg)))
}

async fn status(daemon: &Arc<Daemon>, peer: &PeerIdentity) -> Response {
    let cfg = match load_config(&daemon.state_dir, &daemon.ks) {
        Ok(c) => c,
        Err(e) => return fail(peer, "status", "", e),
    };
    let mut rows = Vec::new();
    for (name, e) in &cfg.envs {
        let pool = daemon
            .envs
            .lock()
            .await
            .get(name)
            .map(|h| h.current.borrow().clone())
            .map(|rt| (rt.listen_addr, rt.backend.status()));
        let mut row = match &pool {
            Some((addr, p)) => {
                format!(
                    "{name}\tlistening {}\t{}\tconns {} open ({} idle) of {}",
                    addr,
                    engine_label(e.engine),
                    p.open,
                    p.idle,
                    p.max
                )
            }
            None => format!(
                "{name}\tNOT SERVED (see the mwsqld log)\t{}\t-",
                engine_label(e.engine)
            ),
        };
        if let Some(b) = &e.bastion {
            let state = daemon
                .bastions
                .status(b)
                .await
                .unwrap_or_else(|| "not dialed yet".into());
            row.push_str(&format!("\tbastion {b}: {state}"));
        }
        if let Some((at, why)) = pool.and_then(|(_, p)| p.last_error) {
            let ago = at.elapsed().map(|d| d.as_secs()).unwrap_or(0);
            row.push_str(&format!("\tlast backend error {ago}s ago: {why}"));
        }
        rows.push(row);
    }
    admin_event(peer, "status", "", Decision::Allow, None).emit();
    Response::Rows(rows)
}

/// Tail the daemon's own audit JSONL. The CLI cannot read the (root-owned) audit
/// dir, so it asks the daemon. `tracing_appender::rolling::daily` names files
/// `audit.jsonl.YYYY-MM-DD`; lexicographic order gives the most recent day.
/// Deliberately NOT audited on success. This handler reads the very file
/// `admin_event` writes to, so emitting per read would push the mutations and
/// denials an operator is hunting straight out of the tail window they asked
/// for. Failures are still audited: those are rare and do not self-pollute.
fn audit_tail(daemon: &Arc<Daemon>, peer: &PeerIdentity, n: usize) -> Response {
    let target = format!("n={n}");
    let dir = daemon.state_dir.join("audit");
    if !dir.exists() {
        return Response::AuditLines(Vec::new());
    }
    let entries = match std::fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) => return fail_msg(peer, "audit_tail", &target, &format!("read audit dir: {e}")),
    };
    let mut files: Vec<_> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("audit.jsonl"))
        .collect();
    files.sort_by_key(|e| e.file_name());
    let Some(latest) = files.last() else {
        return Response::AuditLines(Vec::new());
    };
    let body = match std::fs::read_to_string(latest.path()) {
        Ok(b) => b,
        Err(e) => {
            return fail_msg(
                peer,
                "audit_tail",
                &target,
                &format!("read audit file: {e}"),
            )
        }
    };
    let lines: Vec<&str> = body.lines().filter(|l| !l.is_empty()).collect();
    let start = lines.len().saturating_sub(n);
    Response::AuditLines(lines[start..].iter().map(|s| (*s).to_string()).collect())
}

async fn probe_req(
    daemon: &Arc<Daemon>,
    peer: &PeerIdentity,
    env: Option<String>,
    all: bool,
) -> Response {
    let which = if all {
        Probe::All
    } else if let Some(e) = env {
        Probe::One(e)
    } else {
        return fail_msg(peer, "probe", "", "specify an env or set all=true");
    };
    let cfg = match load_config(&daemon.state_dir, &daemon.ks) {
        Ok(c) => c,
        Err(e) => return fail(peer, "probe", "", e),
    };
    let target = match &which {
        Probe::All => "all".to_string(),
        Probe::One(e) => e.clone(),
    };
    let results = test_envs(&cfg, which, daemon.allow_tofu).await;
    admin_event(peer, "probe", &target, Decision::Allow, None).emit();
    Response::ProbeResults(
        results
            .into_iter()
            .map(|r| ProbeResultDto {
                env: r.env,
                ok: r.ok,
                supported: r.supported,
                reason: r.reason,
            })
            .collect(),
    )
}

// ---------------------------------------------------------------------------
// failure paths (all audited)
// ---------------------------------------------------------------------------

/// A mutation/read that failed before touching the live env table. Audited as a
/// deny with the error; returned to the client as `Response::Error`.
fn fail(peer: &PeerIdentity, action: &str, target: &str, e: anyhow::Error) -> Response {
    let msg = format!("{e:#}");
    admin_event(peer, action, target, Decision::Error, Some(msg.clone())).emit();
    Response::Error(msg)
}

fn fail_msg(peer: &PeerIdentity, action: &str, target: &str, msg: &str) -> Response {
    admin_event(peer, action, target, Decision::Error, Some(msg.to_string())).emit();
    Response::Error(msg.to_string())
}

/// The config change is durable but the env isn't serving yet; shared by the
/// audit note and the user-facing advisory so the two never drift.
const NOT_YET_LIVE: &str = "persisted but not yet live";

/// A token-minting mutation (add_env / grant) whose config persisted but whose
/// live apply then failed. The minted cleartext is ONE-TIME, so it must reach
/// the operator even though the env isn't live yet — dropping it would strand an
/// env that now exists. Audit the not-yet-live condition + warn, and surface it
/// to the operator via the token response's `NewEnvOutputDto.note`, which the CLI
/// renders alongside the token; the daemon log carries the fuller detail.
fn token_but_not_live(
    peer: &PeerIdentity,
    action: &str,
    target: &str,
    out: mw_core::mutate::NewEnvOutput,
    e: anyhow::Error,
) -> Response {
    let note =
        format!("{action} on {target} {NOT_YET_LIVE} (restart the service to bind it): {e:#}");
    admin_event(peer, action, target, Decision::Error, Some(note.clone())).emit();
    warn!("{note}");
    // Carry a user-facing advisory in the token response so the CLI can warn the
    // operator that the env isn't serving yet (vs a clean success, note=None).
    let mut dto: mw_core::control::NewEnvOutputDto = out.into();
    dto.note = Some(format!(
        "{NOT_YET_LIVE}; restart the service to bind this env"
    ));
    Response::Token(dto)
}

/// The config was persisted but the live apply failed. The two now disagree
/// until a restart re-reads the durable config; say so plainly instead of
/// panicking or silently dropping the change.
/// A re-pin whose rebuild failed: the env was STOPPED rather than left serving
/// through the tunnel whose host key was just rejected. Says that outright -
/// "could not be applied" would read as a warning when the gateway has actually
/// taken an env offline, and the operator needs to know which ones and why.
fn stopped_after_failed_repin(
    peer: &PeerIdentity,
    action: &str,
    bastion: &str,
    stopped: &[String],
) -> Response {
    let msg = format!(
        "bastion {bastion} change {SAVED_BUT} {} env(s) could not reconnect \
         under it and were STOPPED rather than left on the old, now-untrusted \
         tunnel: {}. Verify the bastion's real host key, then re-add or \
         restart to bring them back.",
        stopped.len(),
        stopped.join("; ")
    );
    admin_event(peer, action, bastion, Decision::Error, Some(msg.clone())).emit();
    warn!("{msg}");
    Response::Error(msg)
}

fn persisted_but_apply_failed(
    peer: &PeerIdentity,
    action: &str,
    target: &str,
    env: &str,
    e: anyhow::Error,
) -> Response {
    let msg = format!(
        "config persisted but env {env} could not be applied live \
         (restart the service to finish applying): {e:#}"
    );
    admin_event(peer, action, target, Decision::Error, Some(msg.clone())).emit();
    Response::Error(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::config::EngineKind;
    use mw_core::config::{ClientAuth, HostKeyFingerprint, Policy};
    use mw_core::control::PROTOCOL_VERSION;
    use mw_core::mutate::BastionAuthInput;
    use mw_core::secret::SecretStr;
    use mw_core::state::{init, KeystoreChoice};

    /// A live, env-less daemon with a sealed empty config on disk, mirroring
    /// `control::tests::empty_daemon`. The returned `TempDir` must be kept in
    /// scope for the daemon's lifetime.
    async fn empty_daemon() -> (Arc<Daemon>, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let ks = KeystoreChoice::default_file(tmp.path());
        init(tmp.path(), &ks).unwrap();
        let daemon = Daemon::bind(
            tmp.path().to_path_buf(),
            &Config::default(),
            "127.0.0.1",
            false,
            ks,
        )
        .await
        .unwrap();
        (Arc::new(daemon), tmp)
    }

    fn peer() -> PeerIdentity {
        PeerIdentity::default()
    }

    fn bastion_dto(name: &str) -> BastionInputDto {
        BastionInputDto {
            name: name.into(),
            host: "h".into(),
            port: 22,
            ssh_user: "u".into(),
            auth: BastionAuthInput::Password(SecretStr::new("pw")),
            fingerprints: Vec::new(),
        }
    }

    fn cred_dto(name: &str) -> CredInputDto {
        CredInputDto {
            name: name.into(),
            backend_user: "u".into(),
            password: SecretStr::new("p"),
        }
    }

    /// backend_host 127.0.0.1 + listen_port 0 so this never touches a real
    /// backend (the pool build is lazy, no connect) and never collides with
    /// another test's listener: the OS picks a free ephemeral port for us.
    fn env_dto(name: &str, credential: &str) -> EnvInputDto {
        EnvInputDto {
            name: name.into(),
            backend_host: "127.0.0.1".into(),
            backend_port: None,
            engine: EngineKind::MySql,
            database: None,
            bastion: None,
            credential: credential.into(),
            policy: Policy::ReadOnly,
            listen_port: Some(0),
            max_pool: None,
            reset_on_release: false,
        }
    }

    async fn add_cred_and_env(daemon: &Arc<Daemon>, cred_name: &str, env_name: &str) {
        let resp = dispatch(daemon, &peer(), Request::AddCred(cred_dto(cred_name))).await;
        assert!(matches!(&resp, Response::Ok), "add_cred failed: {resp:?}");
        let resp = dispatch(
            daemon,
            &peer(),
            Request::AddEnv(env_dto(env_name, cred_name)),
        )
        .await;
        assert!(
            matches!(&resp, Response::Token(_)),
            "add_env failed: {resp:?}"
        );
    }

    /// `env set --listen-port` moves the env live without minting a token, and
    /// a port that is taken changes nothing: neither the config nor the
    /// listener.
    #[tokio::test]
    async fn set_env_moves_the_port_live_and_keeps_the_token() {
        let (daemon, _tmp) = empty_daemon().await;
        add_cred_and_env(&daemon, "c", "e").await;
        let before = load_config(&daemon.state_dir, &daemon.ks).unwrap();
        let auth = format!("{:?}", before.envs["e"].client_auth);

        let taken = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let taken_port = taken.local_addr().unwrap().port();
        let resp = dispatch(
            &daemon,
            &peer(),
            Request::SetEnv {
                name: "e".into(),
                patch: mw_core::mutate::EnvPatch {
                    listen_port: Some(taken_port),
                    ..Default::default()
                },
            },
        )
        .await;
        assert!(matches!(&resp, Response::Error(_)), "{resp:?}");
        let cfg = load_config(&daemon.state_dir, &daemon.ks).unwrap();
        assert_eq!(cfg.envs["e"].listen_port, before.envs["e"].listen_port);
        drop(taken);

        let free = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let new_port = free.local_addr().unwrap().port();
        drop(free);
        let resp = dispatch(
            &daemon,
            &peer(),
            Request::SetEnv {
                name: "e".into(),
                patch: mw_core::mutate::EnvPatch {
                    listen_port: Some(new_port),
                    ..Default::default()
                },
            },
        )
        .await;
        assert!(matches!(&resp, Response::Ok), "{resp:?}");
        let cfg = load_config(&daemon.state_dir, &daemon.ks).unwrap();
        assert_eq!(cfg.envs["e"].listen_port, new_port);
        assert_eq!(format!("{:?}", cfg.envs["e"].client_auth), auth);
        tokio::net::TcpStream::connect(("127.0.0.1", new_port))
            .await
            .expect("the env serves on its new port");
        assert_eq!(daemon.env_count().await, 1);
    }

    /// `status` shows each env's listener and, behind a bastion that is down,
    /// the bastion's state and the backend error a connect ran into.
    #[tokio::test]
    async fn status_reports_a_down_bastion_and_the_last_error() {
        let (daemon, _tmp) = empty_daemon().await;
        let mut b = bastion_dto("b");
        b.host = "127.0.0.1".into();
        b.port = 1;
        let resp = dispatch(&daemon, &peer(), Request::AddBastion(b)).await;
        assert!(matches!(&resp, Response::Ok), "{resp:?}");
        let resp = dispatch(&daemon, &peer(), Request::AddCred(cred_dto("c"))).await;
        assert!(matches!(&resp, Response::Ok), "{resp:?}");
        let mut env = env_dto("e", "c");
        env.bastion = Some("b".into());
        let resp = dispatch(&daemon, &peer(), Request::AddEnv(env)).await;
        assert!(matches!(&resp, Response::Token(_)), "{resp:?}");

        // A client connect: the pool dials through the dead bastion.
        let rt = daemon.envs.lock().await["e"].current.borrow().clone();
        assert!(rt.engine.probe(rt.backend.as_ref()).await.is_err());

        let Response::Rows(rows) = dispatch(&daemon, &peer(), Request::Status).await else {
            panic!("expected rows")
        };
        let [row] = rows.as_slice() else {
            panic!("one env: {rows:?}")
        };
        for part in [
            "e\tlistening 127.0.0.1:",
            "bastion b: down",
            "last backend error",
        ] {
            assert!(row.contains(part), "{part:?} missing from {row}");
        }
    }

    /// `env set` on an env the daemon is not serving (its start failed)
    /// brings it up; naming its own current port changes nothing.
    #[tokio::test]
    async fn set_env_serves_an_unserved_env_and_accepts_its_own_port() {
        let (daemon, _tmp) = empty_daemon().await;
        add_cred_and_env(&daemon, "c", "e").await;
        let port = load_config(&daemon.state_dir, &daemon.ks).unwrap().envs["e"].listen_port;
        let same = |p| Request::SetEnv {
            name: "e".into(),
            patch: mw_core::mutate::EnvPatch {
                listen_port: Some(p),
                ..Default::default()
            },
        };
        let resp = dispatch(&daemon, &peer(), same(port)).await;
        assert!(matches!(&resp, Response::Ok), "own port: {resp:?}");

        daemon.apply_rm_env("e").await;
        assert_eq!(daemon.env_count().await, 0);
        let resp = dispatch(
            &daemon,
            &peer(),
            Request::SetEnv {
                name: "e".into(),
                patch: mw_core::mutate::EnvPatch {
                    max_pool: Some(4),
                    ..Default::default()
                },
            },
        )
        .await;
        assert!(matches!(&resp, Response::Ok), "{resp:?}");
        assert_eq!(daemon.env_count().await, 1, "the env is served again");
    }

    /// Online: `env add --reset-on-release` and `env set` with it omitted, on and
    /// off persist, and each set replaces the live pool with one built for
    /// the new value, retiring the old.
    #[tokio::test]
    async fn reset_on_release_add_and_set_live() {
        use mw_net::engine::mysql::MySqlBackend;
        use std::sync::atomic::Ordering::Relaxed;
        let (daemon, _tmp) = empty_daemon().await;
        let resp = dispatch(&daemon, &peer(), Request::AddCred(cred_dto("c"))).await;
        assert!(matches!(&resp, Response::Ok), "{resp:?}");
        let mut dto = env_dto("e", "c");
        dto.reset_on_release = true;
        let resp = dispatch(&daemon, &peer(), Request::AddEnv(dto)).await;
        assert!(matches!(&resp, Response::Token(_)), "{resp:?}");

        let live = || async {
            daemon.envs.lock().await["e"]
                .current
                .borrow()
                .backend
                .clone()
        };
        let pool_flag = |b: &Arc<dyn mw_net::engine::Backend>| {
            let pool = &b.as_any().downcast_ref::<MySqlBackend>().unwrap().0;
            pool.manager().reset_on_release()
        };
        let saved = || {
            load_config(&daemon.state_dir, &daemon.ks).unwrap().envs["e"]
                .pool
                .reset_on_release
        };
        assert!(saved());
        assert!(pool_flag(&live().await));

        for (patch, want) in [
            (None, true),
            (Some(false), false),
            (None, false),
            (Some(true), true),
        ] {
            let before = live().await;
            let resp = dispatch(
                &daemon,
                &peer(),
                Request::SetEnv {
                    name: "e".into(),
                    patch: mw_core::mutate::EnvPatch {
                        reset_on_release: patch,
                        idle_timeout_secs: Some(60),
                        ..Default::default()
                    },
                },
            )
            .await;
            assert!(matches!(&resp, Response::Ok), "{patch:?}: {resp:?}");
            assert_eq!(saved(), want, "{patch:?}");
            let after = live().await;
            assert!(!Arc::ptr_eq(&before, &after), "{patch:?}: pool replaced");
            assert_eq!(pool_flag(&after), want, "{patch:?}");
            let old = &before.as_any().downcast_ref::<MySqlBackend>().unwrap().0;
            assert!(
                old.manager().retired.load(Relaxed),
                "{patch:?}: old pool retired"
            );
        }
    }

    #[tokio::test]
    async fn add_bastion_persists() {
        let (daemon, _tmp) = empty_daemon().await;
        let resp = dispatch(&daemon, &peer(), Request::AddBastion(bastion_dto("b"))).await;
        match resp {
            Response::Ok => {}
            other => panic!("expected Ok, got {other:?}"),
        }
        let cfg = load_config(&daemon.state_dir, &daemon.ks).unwrap();
        assert!(cfg.bastions.contains_key("b"));
    }

    #[tokio::test]
    async fn add_cred_persists() {
        let (daemon, _tmp) = empty_daemon().await;
        let resp = dispatch(&daemon, &peer(), Request::AddCred(cred_dto("c"))).await;
        match resp {
            Response::Ok => {}
            other => panic!("expected Ok, got {other:?}"),
        }
        let cfg = load_config(&daemon.state_dir, &daemon.ks).unwrap();
        assert_eq!(cfg.credentials["c"].backend_user, "u");
    }

    #[tokio::test]
    async fn add_env_on_free_port_goes_live_and_persists() {
        let (daemon, _tmp) = empty_daemon().await;
        let resp = dispatch(&daemon, &peer(), Request::AddCred(cred_dto("c"))).await;
        assert!(matches!(&resp, Response::Ok), "add_cred failed: {resp:?}");
        assert_eq!(daemon.env_count().await, 0);

        let resp = dispatch(&daemon, &peer(), Request::AddEnv(env_dto("e", "c"))).await;
        match resp {
            Response::Token(dto) => {
                assert!(!dto.token.expose().is_empty());
                assert!(dto.note.is_none(), "clean add must carry no advisory");
            }
            other => panic!("expected Token, got {other:?}"),
        }
        assert_eq!(daemon.env_count().await, 1);
        let cfg = load_config(&daemon.state_dir, &daemon.ks).unwrap();
        assert!(cfg.envs.contains_key("e"));
    }

    #[tokio::test]
    async fn live_pg_add_on_non_loopback_bind_refused_before_persist() {
        let tmp = tempfile::tempdir().unwrap();
        let ks = KeystoreChoice::default_file(tmp.path());
        init(tmp.path(), &ks).unwrap();
        let daemon = Arc::new(
            Daemon::bind(
                tmp.path().to_path_buf(),
                &Config::default(),
                "0.0.0.0",
                false,
                ks,
            )
            .await
            .unwrap(),
        );
        add_cred_and_env(&daemon, "c", "mysql_ok").await;
        let mut dto = env_dto("pg", "c");
        dto.engine = EngineKind::Postgres;
        let resp = dispatch(&daemon, &peer(), Request::AddEnv(dto)).await;
        assert!(
            matches!(&resp, Response::Error(m) if m.contains("cleartext")),
            "expected cleartext refusal, got {resp:?}"
        );
        let cfg = load_config(&daemon.state_dir, &daemon.ks).unwrap();
        assert!(!cfg.envs.contains_key("pg"), "refused env must not persist");
    }

    #[tokio::test]
    async fn grant_issues_new_token_and_persists_new_client_auth() {
        let (daemon, _tmp) = empty_daemon().await;
        add_cred_and_env(&daemon, "c", "e").await;
        let before = load_config(&daemon.state_dir, &daemon.ks).unwrap();
        let old_hash = match &before.envs["e"].client_auth {
            ClientAuth::NativePassword { double_sha1 } => *double_sha1,
            other => panic!("expected native password, got {other:?}"),
        };

        let resp = dispatch(
            &daemon,
            &peer(),
            Request::Grant {
                env: "e".into(),
                label: None,
            },
        )
        .await;
        let new_token = match resp {
            Response::Token(dto) => dto.token,
            other => panic!("expected Token, got {other:?}"),
        };
        assert!(!new_token.expose().is_empty());

        let after = load_config(&daemon.state_dir, &daemon.ks).unwrap();
        let new_hash = match &after.envs["e"].client_auth {
            ClientAuth::NativePassword { double_sha1 } => *double_sha1,
            other => panic!("expected native password, got {other:?}"),
        };
        assert_ne!(old_hash, new_hash, "grant must rotate the stored auth hash");
    }

    #[tokio::test]
    async fn set_policy_read_write_without_confirm_is_denied() {
        let (daemon, _tmp) = empty_daemon().await;
        add_cred_and_env(&daemon, "c", "e").await;
        let resp = dispatch(
            &daemon,
            &peer(),
            Request::SetPolicy {
                env: "e".into(),
                target: PolicyTarget::ReadWrite,
                confirm_unsafe: false,
            },
        )
        .await;
        match resp {
            Response::Denied(reason) => assert!(reason.contains("confirm"), "{reason}"),
            other => panic!("expected Denied, got {other:?}"),
        }
        let cfg = load_config(&daemon.state_dir, &daemon.ks).unwrap();
        assert!(matches!(cfg.envs["e"].policy, Policy::ReadOnly));
    }

    #[tokio::test]
    async fn set_policy_read_write_with_confirm_persists() {
        let (daemon, _tmp) = empty_daemon().await;
        add_cred_and_env(&daemon, "c", "e").await;
        let resp = dispatch(
            &daemon,
            &peer(),
            Request::SetPolicy {
                env: "e".into(),
                target: PolicyTarget::ReadWrite,
                confirm_unsafe: true,
            },
        )
        .await;
        match resp {
            Response::Ok => {}
            other => panic!("expected Ok, got {other:?}"),
        }
        let cfg = load_config(&daemon.state_dir, &daemon.ks).unwrap();
        assert!(matches!(cfg.envs["e"].policy, Policy::ReadWrite));
    }

    #[tokio::test]
    async fn rm_env_removes_live_and_persisted() {
        let (daemon, _tmp) = empty_daemon().await;
        add_cred_and_env(&daemon, "c", "e").await;
        assert_eq!(daemon.env_count().await, 1);

        let resp = dispatch(&daemon, &peer(), Request::RmEnv { name: "e".into() }).await;
        match resp {
            Response::Ok => {}
            other => panic!("expected Ok, got {other:?}"),
        }
        assert_eq!(daemon.env_count().await, 0);
        let cfg = load_config(&daemon.state_dir, &daemon.ks).unwrap();
        assert!(!cfg.envs.contains_key("e"));
    }

    #[tokio::test]
    async fn rm_bastion_persists_and_leaves_no_cached_session() {
        let (daemon, _tmp) = empty_daemon().await;
        let resp = dispatch(&daemon, &peer(), Request::AddBastion(bastion_dto("b"))).await;
        assert!(
            matches!(&resp, Response::Ok),
            "add_bastion failed: {resp:?}"
        );

        let resp = dispatch(&daemon, &peer(), Request::RmBastion { name: "b".into() }).await;
        match resp {
            Response::Ok => {}
            other => panic!("expected Ok, got {other:?}"),
        }
        let cfg = load_config(&daemon.state_dir, &daemon.ks).unwrap();
        assert!(!cfg.bastions.contains_key("b"));
        // No env ever referenced "b", so no session was ever cached; the
        // eviction the handler already ran is a no-op here (evict returns
        // false), proving it doesn't error on a bastion with nothing cached.
        assert!(!daemon.bastions.evict("b").await);
    }

    #[tokio::test]
    async fn export_holds_no_secret() {
        let (daemon, _tmp) = empty_daemon().await;
        let mut b = bastion_dto("b");
        b.auth = BastionAuthInput::Password(SecretStr::new("ssh-secret"));
        dispatch(&daemon, &peer(), Request::AddBastion(b)).await;
        let mut c = cred_dto("c");
        c.password = SecretStr::new("db-secret");
        dispatch(&daemon, &peer(), Request::AddCred(c)).await;
        let m = match dispatch(&daemon, &peer(), Request::Export).await {
            Response::Manifest(m) => m,
            other => panic!("{other:?}"),
        };
        let text = format!("{m:?}");
        assert!(m.bastions.contains_key("b") && m.credentials.contains_key("c"));
        for secret in ["ssh-secret", "db-secret"] {
            assert!(!text.contains(secret), "{text}");
        }
    }

    #[tokio::test]
    async fn bastion_and_credential_edits_persist() {
        let (daemon, _tmp) = empty_daemon().await;
        dispatch(&daemon, &peer(), Request::AddBastion(bastion_dto("b"))).await;
        dispatch(&daemon, &peer(), Request::AddCred(cred_dto("c"))).await;
        for req in [
            Request::SetBastion {
                name: "b".into(),
                patch: mw_core::mutate::BastionPatch {
                    host: Some("h2".into()),
                    port: Some(2222),
                    ..Default::default()
                },
            },
            Request::RotateBastion {
                name: "b".into(),
                auth: BastionAuthInput::Password(SecretStr::new("pw2")),
            },
            Request::SetCredUser {
                name: "c".into(),
                backend_user: "u2".into(),
            },
        ] {
            let resp = dispatch(&daemon, &peer(), req).await;
            assert!(matches!(resp, Response::Ok), "{resp:?}");
        }
        let cfg = load_config(&daemon.state_dir, &daemon.ks).unwrap();
        let b = &cfg.bastions["b"];
        assert_eq!(
            (b.host.as_str(), b.port, b.ssh_user.as_str()),
            ("h2", 2222, "u")
        );
        match &b.auth {
            mw_core::config::BastionAuth::Password { password } => {
                assert_eq!(password.expose(), "pw2")
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(cfg.credentials["c"].backend_user, "u2");
        let resp = dispatch(
            &daemon,
            &peer(),
            Request::SetCredUser {
                name: "nope".into(),
                backend_user: "u".into(),
            },
        )
        .await;
        assert!(matches!(resp, Response::Error(_)), "{resp:?}");
    }

    #[tokio::test]
    async fn set_fingerprint_persists_new_pin_for_unreferenced_bastion() {
        let (daemon, _tmp) = empty_daemon().await;
        let resp = dispatch(&daemon, &peer(), Request::AddBastion(bastion_dto("b"))).await;
        assert!(
            matches!(&resp, Response::Ok),
            "add_bastion failed: {resp:?}"
        );

        let resp = dispatch(
            &daemon,
            &peer(),
            Request::SetFingerprints {
                bastion: "b".into(),
                fingerprints: vec![HostKeyFingerprint {
                    algo: "ssh-ed25519".into(),
                    sha256_b64: "AAAA".into(),
                }],
            },
        )
        .await;
        match resp {
            Response::Ok => {}
            other => panic!("expected Ok, got {other:?}"),
        }
        let cfg = load_config(&daemon.state_dir, &daemon.ks).unwrap();
        let pins = &cfg.bastions["b"].pinned_host_keys;
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0].sha256_b64, "AAAA");
    }

    /// An env can sit in the config without being served: `bind` skips engines
    /// that are not implemented. Re-pinning its bastion has nothing to rebuild
    /// for it, and must not report a healthy re-pin as a failure that sends the
    /// operator off to restart a working daemon. Drop the `has_env` guard in
    /// `bastion_change` and this fails with "no such env".
    #[tokio::test]
    async fn set_fingerprint_ignores_an_env_that_was_never_brought_up() {
        let (daemon, _tmp) = empty_daemon().await;
        assert!(matches!(
            dispatch(&daemon, &peer(), Request::AddBastion(bastion_dto("b"))).await,
            Response::Ok
        ));
        dispatch(&daemon, &peer(), Request::AddCred(cred_dto("c"))).await;

        // MsSql is stubbed, so bind/apply skip it: in the config, never live.
        let mut dto = env_dto("stub", "c");
        dto.engine = EngineKind::MsSql;
        dto.bastion = Some("b".into());
        dispatch(&daemon, &peer(), Request::AddEnv(dto)).await;
        assert!(!daemon.has_env("stub").await, "precondition: not live");

        let resp = dispatch(
            &daemon,
            &peer(),
            Request::SetFingerprints {
                bastion: "b".into(),
                fingerprints: vec![HostKeyFingerprint {
                    algo: "ssh-ed25519".into(),
                    sha256_b64: "BBBB".into(),
                }],
            },
        )
        .await;
        match resp {
            Response::Ok => {}
            other => panic!("a non-live env must not fail the re-pin, got {other:?}"),
        }
    }

    /// Minimal in-process sshd: a host key and password auth, nothing else.
    /// Enough for `build_env_runtime`, which opens the session and binds a
    /// local forward but never opens a channel until a client connects, and the
    /// backend pool is lazy so no database is needed either.
    mod sshd {
        use russh::server::{self, Auth, Handler, Server as _};
        use std::sync::Arc;

        const HOST_KEY: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBjYB3+5hdIxwZUQWix9vH/LSQ2C+nvZaftFvADx4FEMgAAAJDWMN3Q1jDd
0AAAAAtzc2gtZWQyNTUxOQAAACBjYB3+5hdIxwZUQWix9vH/LSQ2C+nvZaftFvADx4FEMg
AAAEBc1+jlhd4Rab8V08LKYQ66QNsuuZIn9lArqKEKd08EUGNgHf7mF0jHBlRBaLH28f8t
JDYL6e9lp+0W8APHgUQyAAAACXRlc3Qtb25seQECAwQ=
-----END OPENSSH PRIVATE KEY-----
";
        pub const USER: &str = "tester";
        pub const PASSWORD: &str = "tunnel-pw-9f7a1d";

        #[derive(Clone)]
        struct Srv;
        #[derive(Default)]
        pub struct H;

        impl server::Server for Srv {
            type Handler = H;
            fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> H {
                H
            }
        }

        impl Handler for H {
            type Error = russh::Error;
            async fn auth_password(&mut self, u: &str, p: &str) -> Result<Auth, Self::Error> {
                if u == USER && p == PASSWORD {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }
        }

        /// The pin for this server's host key.
        pub fn fingerprint() -> mw_core::config::HostKeyFingerprint {
            use base64::Engine as _;
            use sha2::Digest as _;
            let key = russh::keys::PrivateKey::from_openssh(HOST_KEY).unwrap();
            let blob = key.public_key().to_bytes().unwrap();
            mw_core::config::HostKeyFingerprint {
                algo: key.algorithm().to_string(),
                sha256_b64: base64::engine::general_purpose::STANDARD_NO_PAD
                    .encode(sha2::Sha256::digest(&blob)),
            }
        }

        /// Start on an ephemeral port and return it. The task is detached; it
        /// dies with the test runtime.
        pub async fn start() -> u16 {
            let key = russh::keys::PrivateKey::from_openssh(HOST_KEY).unwrap();
            let config = Arc::new(server::Config {
                keys: vec![key],
                ..Default::default()
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                let _ = Srv.run_on_socket(config, &listener).await;
            });
            port
        }
    }

    /// The security-critical path: a re-pin whose reconnect FAILS must take the
    /// env offline, never leave it serving through the tunnel the operator just
    /// declared untrusted. Revert the `apply_rm_env` in `bastion_change`
    /// and this fails with the env still live.
    #[tokio::test]
    async fn failed_repin_stops_the_env_instead_of_serving_the_old_tunnel() {
        let port = sshd::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let ks = KeystoreChoice::default_file(tmp.path());
        init(tmp.path(), &ks).unwrap();

        // Bastion with no pins + allow_tofu, so the FIRST connect succeeds.
        mw_core::state::with_config(tmp.path(), &ks, |cfg| {
            mw_core::mutate::add_bastion(
                cfg,
                BastionAddArgs {
                    name: "b",
                    host: "127.0.0.1",
                    port,
                    ssh_user: sshd::USER,
                    auth: BastionAuthInput::Password(SecretStr::new(sshd::PASSWORD)),
                    fingerprints: Vec::new(),
                },
            )?;
            mw_core::mutate::add_cred(cfg, "c", "u", SecretStr::new("p"))?;
            mw_core::mutate::add_env(
                cfg,
                EnvAddArgs {
                    name: "e",
                    backend_host: "127.0.0.1",
                    backend_port: 3306,
                    default_database: None,
                    bastion: Some("b"),
                    credential: "c",
                    policy: Policy::ReadOnly,
                    listen_port: Some(0),
                    max_pool: None,
                    reset_on_release: false,
                    engine: EngineKind::MySql,
                },
            )?;
            Ok(())
        })
        .unwrap();

        let cfg = load_config(tmp.path(), &ks).unwrap();
        let daemon = Arc::new(
            Daemon::bind(tmp.path().to_path_buf(), &cfg, "127.0.0.1", true, ks)
                .await
                .unwrap(),
        );
        assert!(daemon.has_env("e").await, "precondition: env is serving");

        // Pin a fingerprint the test sshd cannot present: the reconnect is
        // refused by check_server_key, exactly as a MITM'd host would be.
        let resp = dispatch(
            &daemon,
            &peer(),
            Request::SetFingerprints {
                bastion: "b".into(),
                fingerprints: vec![HostKeyFingerprint {
                    algo: "ssh-ed25519".into(),
                    sha256_b64: "definitely-not-the-real-key".into(),
                }],
            },
        )
        .await;

        match resp {
            Response::Error(msg) => assert!(msg.contains("STOPPED"), "{msg}"),
            other => panic!("a failed re-pin must not report success: {other:?}"),
        }
        assert!(
            !daemon.has_env("e").await,
            "env still serving through the rejected tunnel: fail-open regression"
        );

        // Pinning the right key brings the stopped env back.
        let resp = dispatch(
            &daemon,
            &peer(),
            Request::SetFingerprints {
                bastion: "b".into(),
                fingerprints: vec![sshd::fingerprint()],
            },
        )
        .await;
        assert!(matches!(&resp, Response::Ok), "{resp:?}");
        assert!(
            daemon.has_env("e").await,
            "the right pin serves the env again"
        );
    }

    #[tokio::test]
    async fn second_hello_is_a_protocol_error() {
        let (daemon, _tmp) = empty_daemon().await;
        let resp = dispatch(
            &daemon,
            &peer(),
            Request::Hello {
                version: PROTOCOL_VERSION,
            },
        )
        .await;
        match resp {
            Response::Error(msg) => assert!(msg.contains("Hello"), "{msg}"),
            other => panic!("expected Error, got {other:?}"),
        }
    }
}
