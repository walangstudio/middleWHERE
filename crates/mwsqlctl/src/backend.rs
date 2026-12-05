//! Where a command applies config: the running daemon over the control
//! channel (service mode), or the sealed config file in-process (`--user`,
//! `--offline`). One method per operation, so the wizard, `apply` and the
//! edit commands share both paths.

use std::path::Path;

use anyhow::{bail, Result};

use mw_core::config::HostKeyFingerprint;
use mw_core::control::{CredInputDto, NewEnvOutputDto, Request, Response};
use mw_core::manifest::Manifest;
use mw_core::mutate::{BastionAuthInput, BastionPatch, EnvPatch, PolicyTarget};
use mw_core::secret::SecretStr;

use crate::ops::{self, Target};
use crate::store::with_config;
use crate::{bastion, control_client, cred, envs};

#[derive(Clone, Copy)]
pub enum Backend<'a> {
    Direct(Target<'a>),
    Channel(&'a Path),
}

/// Send a request whose only success is [`Response::Ok`].
fn expect_ok(sd: &Path, req: &Request) -> Result<()> {
    match control_client::checked_call(sd, req)? {
        Response::Ok => Ok(()),
        other => bail!("unexpected response from the service: {other:?}"),
    }
}

impl Backend<'_> {
    pub fn bastion_infos(&self) -> Result<Vec<control_client::BastionInfo>> {
        match self {
            Backend::Direct(t) => Ok(bastion::list(t.state_dir, t.ks)?
                .into_iter()
                .map(|b| control_client::BastionInfo {
                    name: b.name,
                    host: b.host,
                    port: b.port,
                    pinned: b.pinned_fingerprints,
                    keys: b.pinned_keys,
                })
                .collect()),
            Backend::Channel(sd) => Ok(control_client::rows(sd, &Request::ListBastions)?
                .iter()
                .filter_map(|r| control_client::parse_bastion_row(r))
                .collect()),
        }
    }

    pub fn cred_names(&self) -> Result<Vec<String>> {
        match self {
            Backend::Direct(t) => Ok(cred::list(t.state_dir, t.ks)?
                .into_iter()
                .map(|c| c.name)
                .collect()),
            Backend::Channel(sd) => Ok(control_client::rows(sd, &Request::ListCreds)?
                .iter()
                .filter_map(|r| control_client::parse_cred_name(r))
                .collect()),
        }
    }

    /// The bastion, credential and env listings, in the one row format.
    pub fn list_rows(&self) -> Result<[Vec<String>; 3]> {
        use mw_core::listing::{bastion_row, cred_row, env_row};
        match self {
            Backend::Direct(t) => {
                // One unseal (one keychain unlock in --user mode) for all three.
                let cfg = mw_core::state::load_config(t.state_dir, t.ks)?;
                Ok([
                    cfg.bastions
                        .iter()
                        .map(|(n, b)| bastion_row(n, b))
                        .collect(),
                    cfg.credentials
                        .iter()
                        .map(|(n, c)| cred_row(n, c))
                        .collect(),
                    cfg.envs.iter().map(|(n, e)| env_row(n, e)).collect(),
                ])
            }
            Backend::Channel(sd) => Ok([
                control_client::rows(sd, &Request::ListBastions)?,
                control_client::rows(sd, &Request::ListCreds)?,
                control_client::rows(sd, &Request::ListEnvs)?,
            ]),
        }
    }

    /// One of the bastion (0), credential (1) or env (2) listings: one
    /// request to the service, one audited read.
    pub fn rows(&self, which: usize) -> Result<Vec<String>> {
        match self {
            Backend::Direct(_) => Ok(std::mem::take(&mut self.list_rows()?[which])),
            Backend::Channel(sd) => {
                let req = [Request::ListBastions, Request::ListCreds, Request::ListEnvs];
                control_client::rows(sd, &req[which])
            }
        }
    }

    /// Envs the running service has configured but is not serving. Without a
    /// service there is nothing to ask: the config is all there is.
    pub fn unserved_envs(&self) -> Result<Vec<String>> {
        match self {
            Backend::Direct(_) => Ok(Vec::new()),
            Backend::Channel(sd) => Ok(control_client::rows(sd, &Request::Status)?
                .iter()
                .filter_map(|r| r.split_once("\tNOT SERVED"))
                .map(|(name, _)| name.to_string())
                .collect()),
        }
    }

    pub fn export(&self) -> Result<Manifest> {
        match self {
            Backend::Direct(t) => Ok(mw_core::manifest::export(&mw_core::state::load_config(
                t.state_dir,
                t.ks,
            )?)),
            Backend::Channel(sd) => match control_client::checked_call(sd, &Request::Export)? {
                Response::Manifest(m) => Ok(*m),
                other => bail!("unexpected response from the service: {other:?}"),
            },
        }
    }

    /// Prompts for the secret (or reads the key file) first.
    pub fn add_bastion(&self, input: ops::BastionInput) -> Result<()> {
        let auth = ops::resolve_bastion_auth(&input)?;
        self.add_bastion_with(&input, auth)
    }

    /// `input`'s secret flags are ignored: `auth` is already resolved.
    pub fn add_bastion_with(
        &self,
        input: &ops::BastionInput,
        auth: BastionAuthInput,
    ) -> Result<()> {
        let dto = control_client::bastion_dto(input, auth)?;
        match self {
            Backend::Direct(t) => bastion::add(
                t.state_dir,
                t.ks,
                bastion::BastionAddArgs {
                    name: &dto.name,
                    host: &dto.host,
                    port: dto.port,
                    ssh_user: &dto.ssh_user,
                    auth: dto.auth,
                    fingerprints: dto.fingerprints,
                },
            ),
            Backend::Channel(sd) => expect_ok(sd, &Request::AddBastion(dto)),
        }
    }

    pub fn set_bastion(&self, name: &str, patch: BastionPatch) -> Result<()> {
        match self {
            Backend::Direct(t) => with_config(t.state_dir, t.ks, |cfg| {
                mw_core::mutate::set_bastion(cfg, name, patch)
            }),
            Backend::Channel(sd) => expect_ok(
                sd,
                &Request::SetBastion {
                    name: name.to_string(),
                    patch,
                },
            ),
        }
    }

    pub fn rotate_bastion(&self, name: &str, auth: BastionAuthInput) -> Result<()> {
        match self {
            Backend::Direct(t) => with_config(t.state_dir, t.ks, |cfg| {
                mw_core::mutate::rotate_bastion(cfg, name, auth)
            }),
            Backend::Channel(sd) => expect_ok(
                sd,
                &Request::RotateBastion {
                    name: name.to_string(),
                    auth,
                },
            ),
        }
    }

    pub fn set_fingerprints(&self, name: &str, fps: Vec<HostKeyFingerprint>) -> Result<()> {
        match self {
            Backend::Direct(t) => bastion::set_fingerprints(t.state_dir, t.ks, name, fps),
            Backend::Channel(sd) => expect_ok(
                sd,
                &Request::SetFingerprints {
                    bastion: name.to_string(),
                    fingerprints: fps,
                },
            ),
        }
    }

    /// `password` None prompts for it (masked).
    pub fn add_credential(
        &self,
        name: &str,
        user: &str,
        password: Option<SecretStr>,
    ) -> Result<()> {
        let password = match password {
            Some(pw) => pw,
            None => SecretStr::new(ops::read_secret("backend password: ", false)?),
        };
        match self {
            Backend::Direct(t) => cred::add(t.state_dir, t.ks, name, user, password),
            Backend::Channel(sd) => expect_ok(
                sd,
                &Request::AddCred(CredInputDto {
                    name: name.to_string(),
                    backend_user: user.to_string(),
                    password,
                }),
            ),
        }
    }

    pub fn rotate_credential(&self, name: &str, password: SecretStr) -> Result<()> {
        match self {
            Backend::Direct(t) => cred::rotate(t.state_dir, t.ks, name, password),
            Backend::Channel(sd) => expect_ok(
                sd,
                &Request::RotateCred {
                    name: name.to_string(),
                    password,
                },
            ),
        }
    }

    pub fn set_cred_user(&self, name: &str, user: &str) -> Result<()> {
        match self {
            Backend::Direct(t) => with_config(t.state_dir, t.ks, |cfg| {
                mw_core::mutate::set_cred_user(cfg, name, user)
            }),
            Backend::Channel(sd) => expect_ok(
                sd,
                &Request::SetCredUser {
                    name: name.to_string(),
                    backend_user: user.to_string(),
                },
            ),
        }
    }

    pub fn rm_credential(&self, name: &str) -> Result<()> {
        match self {
            Backend::Direct(t) => cred::rm(t.state_dir, t.ks, name),
            Backend::Channel(sd) => expect_ok(
                sd,
                &Request::RmCred {
                    name: name.to_string(),
                },
            ),
        }
    }

    /// Returns the control-channel DTO so the daemon's persisted-but-not-live
    /// `note` survives to the render (the direct path has no live apply, so its
    /// `From` conversion sets `note = None`).
    pub fn add_env(&self, input: ops::EnvInput) -> Result<NewEnvOutputDto> {
        match self {
            Backend::Direct(t) => Ok(ops::add_env(*t, input)?.into()),
            Backend::Channel(sd) => {
                let dto = control_client::env_dto(&input);
                match control_client::checked_call(sd, &Request::AddEnv(dto))? {
                    Response::Token(d) => Ok(d),
                    other => bail!("unexpected response from the service: {other:?}"),
                }
            }
        }
    }

    pub fn set_env(&self, name: &str, patch: EnvPatch) -> Result<()> {
        match self {
            Backend::Direct(t) => envs::set(t.state_dir, t.ks, name, patch),
            Backend::Channel(sd) => expect_ok(
                sd,
                &Request::SetEnv {
                    name: name.to_string(),
                    patch,
                },
            ),
        }
    }

    pub fn set_policy(&self, env: &str, target: PolicyTarget, confirm_unsafe: bool) -> Result<()> {
        match self {
            Backend::Direct(t) => {
                crate::policy::set(t.state_dir, t.ks, env, target, confirm_unsafe)
            }
            Backend::Channel(sd) => expect_ok(
                sd,
                &Request::SetPolicy {
                    env: env.to_string(),
                    target,
                    confirm_unsafe,
                },
            ),
        }
    }

    pub fn rm_env(&self, name: &str) -> Result<()> {
        match self {
            Backend::Direct(t) => envs::rm(t.state_dir, t.ks, name),
            Backend::Channel(sd) => expect_ok(
                sd,
                &Request::RmEnv {
                    name: name.to_string(),
                },
            ),
        }
    }

    pub fn validate(&self, env: &str) -> crate::probe::Validation {
        use crate::probe::Validation;
        match self {
            Backend::Direct(t) => crate::probe::validate(t.state_dir, t.ks, Some(env)),
            Backend::Channel(sd) => {
                match control_client::checked_call(
                    sd,
                    &Request::Probe {
                        env: Some(env.to_string()),
                        all: false,
                    },
                ) {
                    Ok(Response::ProbeResults(rs)) => match rs.into_iter().next() {
                        Some(r) if r.ok => Validation::Ok,
                        Some(r) if !r.supported => Validation::Skipped(r.reason),
                        Some(r) => Validation::Failed(if r.reason.is_empty() {
                            "connection failed".to_string()
                        } else {
                            r.reason
                        }),
                        None => Validation::Skipped("no environments configured".to_string()),
                    },
                    Ok(_) => {
                        Validation::Skipped("unexpected response from the service".to_string())
                    }
                    Err(e) => Validation::Skipped(format!("probe could not run: {e}")),
                }
            }
        }
    }
}
