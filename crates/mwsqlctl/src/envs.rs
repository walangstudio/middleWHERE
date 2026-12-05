//! Env CRUD + token lifecycle — thin offline wrappers over
//! [`mw_core::mutate`]. The transforms (token minting, port picking, ref
//! checks) live in mw-core so the daemon applies the exact same logic online;
//! this module keeps only the load/save glue.

use std::path::Path;

use anyhow::Result;

use mw_core::state::KeystoreChoice;

use crate::store::with_config;

pub use mw_core::mutate::{EnvAddArgs, NewEnvOutput};

pub fn add(state_dir: &Path, ks: &KeystoreChoice, args: EnvAddArgs<'_>) -> Result<NewEnvOutput> {
    with_config(state_dir, ks, |cfg| mw_core::mutate::add_env(cfg, args))
}

pub fn set(
    state_dir: &Path,
    ks: &KeystoreChoice,
    name: &str,
    patch: mw_core::mutate::EnvPatch,
) -> Result<()> {
    with_config(state_dir, ks, |cfg| {
        mw_core::mutate::set_env(cfg, name, patch)
    })
}

pub fn rm(state_dir: &Path, ks: &KeystoreChoice, name: &str) -> Result<()> {
    with_config(state_dir, ks, |cfg| mw_core::mutate::rm_env(cfg, name))
}

/// Rotate the env token and return it together with the env's listen port,
/// so the operator can hand a client identity everything `mwsql login`
/// needs. Rotation invalidates the previous token — one env, one live token,
/// delivered to one place.
pub fn grant(state_dir: &Path, ks: &KeystoreChoice, name: &str) -> Result<NewEnvOutput> {
    with_config(state_dir, ks, |cfg| mw_core::mutate::grant_env(cfg, name))
}
