//! Pointing proxies to implementations that already stand on the chain:
//! one `upgradeToAndCall` each, and no deployment.

use std::{
    fmt,
    str::FromStr,
};

use alloy::{
    contract::RawCallBuilder,
    eips::BlockId,
    primitives::{
        Address,
        Bytes,
    },
    providers::Provider,
    sol_types::SolCall,
};
use anyhow::{
    anyhow,
    bail,
    Context,
    Result,
};
use libid_contracts::{
    bindings::{
        ceremony::{
            CeremonyProofVerifier,
            GooglePlatformVerifier,
            JwtRoots,
            NotaryService,
            PlatformVerifierBase,
        },
        escrow::HandleEscrow,
        identity::IdentityRegistry,
        proxy::IUUPSUpgradeable,
        referral::ReferralSplitterV2,
    },
    deploy::ProxyReads,
};

use super::{
    Applier,
    Upgrade,
};
use crate::{
    config::DeclaredAddress,
    platforms::LAUNCH_VERIFIER_VERSION,
    releases::Releases,
    rpc::Reverted,
};

/// A component and the implementation its proxy is to run, written
/// `<component>=<address>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    /// The component, by the name `--upgrade` gives it.
    pub component: Upgrade,
    /// Where its implementation stands.
    pub implementation: Address,
}

impl FromStr for Target {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let (component, implementation) = s
            .split_once('=')
            .with_context(|| format!("'{s}' is not <component>=<address>"))?;
        Ok(Self {
            component: component.parse()?,
            implementation: implementation
                .parse()
                .with_context(|| format!("'{implementation}' is not an address"))?,
        })
    }
}

/// One proxy a [`Repoint`] moves, with everything about it checked.
struct Step {
    component: Upgrade,
    proxy: Address,
    from: Address,
    to: Address,
    /// The `libid-contracts` releases whose code stands at `to`.
    releases: String,
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at {:#x}: {:#x} -> {:#x}, the code of libid-contracts {}",
            self.component, self.proxy, self.from, self.to, self.releases
        )
    }
}

/// A run whose every step passed its checks; [`Repoint::send`] sends them.
pub struct Repoint<'a> {
    applier: Applier<'a>,
    /// The block every check read.
    block: u64,
    steps: Vec<Step>,
    /// The proxies that ran what they are to run at that block.
    kept: Vec<Step>,
}

/// What a [`Repoint`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Repointed {
    /// Every proxy named runs its implementation, and this many were moved.
    Moved(usize),
    /// Nothing was sent: at this block every proxy named ran its
    /// implementation. An endpoint that lags answers so too.
    Nothing { block: u64 },
}

/// One value a proxy holds, by the getter that reads it.
struct Setting {
    getter: &'static str,
    call: Bytes,
    /// Whether every release in the table has the getter.
    everywhere: bool,
}

impl Setting {
    /// A getter that every release has: code that reverts on it is broken.
    fn read_by<C: SolCall>(call: C) -> Self {
        Self {
            getter: C::SIGNATURE,
            call: call.abi_encode().into(),
            everywhere: true,
        }
    }

    /// A getter that some releases, or some of the contracts asked, lack.
    fn read_by_some<C: SolCall>(call: C) -> Self {
        Self {
            everywhere: false,
            ..Self::read_by(call)
        }
    }
}

impl<'a> Applier<'a> {
    /// Checks every target before anything is sent: a declared proxy that the
    /// signer owns, and at the implementation's address a published release's
    /// code of that very contract. Refuses all of them for one that fails.
    pub async fn repoint(self, targets: &[Target]) -> Result<Repoint<'a>> {
        let releases = Releases::embedded()?;
        let block = self.provider.get_block_number().await?;
        let mut steps = Vec::new();
        let mut kept = Vec::new();
        for (i, target) in targets.iter().enumerate() {
            let component = target.component;
            if targets[..i].iter().any(|t| t.component == component) {
                bail!("{component} is named twice — nothing was sent");
            }
            let step = self
                .checked(target, &releases, BlockId::number(block))
                .await
                .with_context(|| format!("{component}: refused, nothing was sent"))?;
            if step.from == step.to {
                kept.push(step);
            } else {
                steps.push(step);
            }
        }
        Ok(Repoint {
            applier: self,
            block,
            steps,
            kept,
        })
    }

    async fn checked(
        &self,
        target: &Target,
        releases: &Releases,
        block: BlockId,
    ) -> Result<Step> {
        let Target {
            component,
            implementation: to,
        } = *target;
        let (key, contract) = (component.contracts_key(), component.contract());
        let proxy = self
            .cfg
            .contracts
            .declared(key)
            .and_then(DeclaredAddress::get)
            .with_context(|| {
                format!("{} declares no contracts.{key}", self.cfg.network.name)
            })?;
        let from = self.provider.implementation_of(proxy, block).await?;
        if from == Address::ZERO {
            bail!("contracts.{key} {proxy:#x} is no proxy: it has no implementation");
        }
        let owner = PlatformVerifierBase::new(proxy, &self.provider)
            .owner()
            .block(block)
            .call()
            .await
            .map_err(|e| anyhow!("owner() of {proxy:#x} failed: {e}"))?;
        if owner != self.sender {
            bail!(
                "{proxy:#x} is owned by {owner:#x}, and the signer is {:#x}",
                self.sender
            );
        }
        let code = self
            .provider
            .get_code_at(to)
            .block_id(block)
            .await
            .map_err(|e| anyhow!("get_code({to:#x}) failed: {e}"))?;
        if code.is_empty() {
            bail!("{to:#x} has no code");
        }
        let releases = releases
            .of(contract, to, &code, &self.stack)
            .with_context(|| {
                format!(
                    "the code at {to:#x} is {contract} of no published release of \
                     libid-contracts, built for this network"
                )
            })?
            .join(", ");
        IUUPSUpgradeable::new(proxy, &self.provider)
            .upgradeToAndCall(to, Bytes::new())
            .from(self.sender)
            .block(block)
            .call()
            .await
            .map_err(|e| anyhow!("{proxy:#x} would not take {to:#x}: {e}"))?;
        Ok(Step {
            component,
            proxy,
            from,
            to,
            releases,
        })
    }

    /// What `component`'s proxy holds that a change of code must leave as it
    /// is.
    fn settings(&self, component: Upgrade) -> Result<Vec<Setting>> {
        let mut settings = vec![
            Setting::read_by(PlatformVerifierBase::ownerCall {}),
            Setting::read_by(PlatformVerifierBase::pendingOwnerCall {}),
        ];
        settings.extend(match component {
            Upgrade::NotaryService => {
                let accounts = &self.cfg.accounts;
                let mut held = vec![
                    Setting::read_by(NotaryService::feeCall {}),
                    Setting::read_by_some(NotaryService::feeRecipientCall {}),
                ];
                for notary in std::iter::once(accounts.notary_address()?)
                    .chain(accounts.retired_notaries.iter().copied())
                {
                    held.push(Setting::read_by(NotaryService::isTrustedNotaryCall {
                        key: notary,
                    }));
                }
                held
            }
            Upgrade::ProofVerifier => self
                .cfg
                .contracts
                .launched()?
                .into_iter()
                .map(|platform| {
                    Setting::read_by(CeremonyProofVerifier::verifierOfCall {
                        platformId: platform.id(),
                        verifierVersion: LAUNCH_VERIFIER_VERSION,
                    })
                })
                .collect(),
            Upgrade::IdentityRegistry => {
                vec![Setting::read_by(IdentityRegistry::proofVerifierCall {})]
            }
            Upgrade::HandleEscrow => vec![
                Setting::read_by(HandleEscrow::registryCall {}),
                Setting::read_by_some(HandleEscrow::sourceFeeRecipientCall {}),
            ],
            Upgrade::GoogleJwtRoots | Upgrade::TelegramJwtRoots => vec![
                Setting::read_by(JwtRoots::notaryServiceCall {}),
                Setting::read_by(JwtRoots::currentKeysCall {}),
                Setting::read_by(JwtRoots::freshestObservedAtCall {}),
            ],
            Upgrade::XPlatformVerifier
            | Upgrade::GitHubPlatformVerifier
            | Upgrade::GooglePlatformVerifier
            | Upgrade::TelegramPlatformVerifier => vec![
                Setting::read_by(PlatformVerifierBase::honkVerifierCall {}),
                Setting::read_by(PlatformVerifierBase::notaryServiceCall {}),
                // The two that notarize nothing read their keys from a list.
                Setting::read_by_some(GooglePlatformVerifier::jwtRootsCall {}),
            ],
            Upgrade::ReferralSplitter => vec![
                Setting::read_by(ReferralSplitterV2::treasuryCall {}),
                Setting::read_by(ReferralSplitterV2::shareBpsCall {}),
                Setting::read_by(ReferralSplitterV2::feeCall {}),
                Setting::read_by_some(ReferralSplitterV2::discountsCall {}),
            ],
        });
        Ok(settings)
    }

    /// Fails unless the proxy of `step` runs `expected` now.
    async fn still_runs(&self, step: &Step, expected: Address) -> Result<()> {
        let (component, proxy) = (step.component, step.proxy);
        let found = self
            .provider
            .implementation_of(proxy, BlockId::latest())
            .await?;
        if found != expected {
            bail!(
                "{component} at {proxy:#x} runs {found:#x}, and ran {expected:#x} at the \
                 checks: start the run again"
            );
        }
        Ok(())
    }

    /// What `proxy` answers for `setting` at `block`; none where the code it
    /// ran then has no such getter.
    async fn setting(
        &self,
        proxy: Address,
        setting: &Setting,
        block: u64,
    ) -> Result<Option<Bytes>> {
        let read = RawCallBuilder::new_raw(&self.provider, setting.call.clone())
            .to(proxy)
            .block(BlockId::number(block))
            .call()
            .await;
        match read {
            Ok(value) => Ok(Some(value)),
            Err(e) if e.reverted() => Ok(None),
            Err(e) => Err(anyhow!("{} of {proxy:#x} failed: {e}", setting.getter)),
        }
    }
}

impl Repoint<'_> {
    /// What it would send, for the operator to confirm.
    pub fn render(&self) -> String {
        let kept = self.kept.iter().map(|step| {
            format!(
                "  keep  {} on {:#x}, which it runs at block {}\n",
                step.component, step.to, self.block
            )
        });
        let steps = self.steps.iter().map(|step| format!("  point {step}\n"));
        kept.chain(steps).collect()
    }

    /// Sends each step in the order it was named, and stops at the first
    /// whose proxy does not run the new code with every setting as it was.
    /// What moved until then is moved; the same run again starts after it.
    /// A proxy that another run moved since the checks is an error.
    pub async fn send(self) -> Result<Repointed> {
        for step in &self.steps {
            let (component, proxy) = (step.component, step.proxy);
            self.applier.still_runs(step, step.from).await?;
            let receipt = self.applier.point(component, proxy, step.to).await?;
            let mined = receipt
                .block_number
                .with_context(|| format!("the receipt of {component} names no block"))?;
            for setting in self.applier.settings(component)? {
                let getter = setting.getter;
                let uncompared = || {
                    format!(
                        "{component} at {proxy:#x} runs {:#x} now, and its settings \
                         are not all compared; a run started again leaves it as it is, \
                         so read them with `plan`",
                        step.to
                    )
                };
                let before = self
                    .applier
                    .setting(proxy, &setting, mined - 1)
                    .await
                    .with_context(uncompared)?;
                let after = self
                    .applier
                    .setting(proxy, &setting, mined)
                    .await
                    .with_context(uncompared)?;
                match (before, after) {
                    (Some(before), Some(after)) if before != after => bail!(
                        "{component} at {proxy:#x} runs {:#x} now, and {getter} moved \
                         from {before} to {after}; it ran {:#x} before",
                        step.to,
                        step.from
                    ),
                    (Some(value), None) if setting.everywhere => bail!(
                        "{component} at {proxy:#x} runs {:#x} now, and {getter} \
                         reverts; it answered {value} on {:#x}",
                        step.to,
                        step.from
                    ),
                    (Some(value), None) => tracing::warn!(
                        %component, getter, %value,
                        "a setting the new code does not read"
                    ),
                    _ => {}
                }
            }
            tracing::info!(%component, %proxy, from = %step.from, to = %step.to, "repointed");
        }
        if self.steps.is_empty() {
            return Ok(Repointed::Nothing { block: self.block });
        }
        // A backend that lagged at the checks answers for the newest receipt's block now.
        for step in &self.kept {
            self.applier.still_runs(step, step.to).await?;
        }
        Ok(Repointed::Moved(self.steps.len()))
    }
}
