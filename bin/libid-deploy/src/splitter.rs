//! The referral splitter: the fee receiver of a bind, which takes exactly
//! its fee. With a referral it pays the referrer's handle its share of the
//! fee through the handle escrow, and the treasury the rest. It comes in the
//! two [`Version`]s a network file can declare; its owner, the identity
//! registry's owner when apply deploys it, keeps the settings below.

use std::fmt;

use alloy::{
    contract::Error as ContractError,
    eips::BlockId,
    primitives::{
        Address,
        Bytes,
        B256,
        U256,
    },
    providers::Provider,
    sol_types::{
        SolCall,
        SolConstructor,
    },
};
use anyhow::{
    anyhow,
    bail,
    Result,
};
use libid_contracts::{
    bindings::{
        identity::IdentityRegistry,
        referral::{
            ReferralSplitter,
            ReferralSplitterV2,
        },
    },
    Artifacts,
};

use crate::{
    config::Stack,
    names,
};

/// `ReferralSplitterV2.WAIVED`: the fee a waived bind pays, which carries no
/// share.
pub const WAIVED: U256 = U256::from_limbs([1, 0, 0, 0]);

/// The splitter contract a network declares, told by the factory name its
/// address carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version {
    /// Its factory name.
    pub name: &'static str,
    /// The contract its code, or its implementation's, compiles from.
    pub contract: &'static str,
    /// How it deploys.
    pub shape: Shape,
    /// The highest fee it cannot charge: zero, which the registry refuses
    /// to pay, or [`WAIVED`], which only a waived bind pays.
    pub fee_floor: U256,
}

/// How a splitter version deploys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// One contract whose constructor takes its registry, escrow, owner and
    /// settings.
    Constructor,
    /// An `ERC1967Proxy` whose creation call sends `initialize` with its
    /// owner and settings, to an implementation whose constructor takes its
    /// registry and escrow.
    Proxy,
}

impl Version {
    /// `ReferralSplitter`.
    pub const FIRST: Self = Self {
        name: names::REFERRAL_SPLITTER,
        contract: "ReferralSplitter",
        shape: Shape::Constructor,
        fee_floor: U256::ZERO,
    };
    /// `ReferralSplitterV2`, which also takes a waived fee of [`WAIVED`].
    pub const UPGRADEABLE: Self = Self {
        name: names::REFERRAL_SPLITTER_2,
        contract: "ReferralSplitterV2",
        shape: Shape::Proxy,
        fee_floor: WAIVED,
    };
    const ALL: [Self; 2] = [Self::UPGRADEABLE, Self::FIRST];

    /// The version deployed under the factory name `name`.
    pub fn of(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|version| version.name == name)
    }
}

impl Shape {
    /// What sets a splitter's settings when apply deploys it.
    pub fn setter(self) -> &'static str {
        match self {
            Self::Constructor => "the constructor",
            Self::Proxy => "initialize",
        }
    }

    /// What moves a deployed splitter to the declared registry and escrow.
    pub fn rewiring(self) -> &'static str {
        match self {
            Self::Constructor => {
                "neither moves: a new canonical splitter name deploys another"
            }
            Self::Proxy => {
                "`--upgrade referral-splitter` builds its implementation on the \
                 declared pair"
            }
        }
    }
}

/// The transactions that deploy a splitter under its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Deployment {
    /// The factory deploys this creation code.
    Direct(Bytes),
    /// A plain CREATE deploys the implementation from `implementation`, then
    /// the factory deploys an `ERC1967Proxy` to it whose creation call sends
    /// `init`.
    Proxied {
        /// The implementation's creation code and constructor arguments.
        implementation: Bytes,
        /// The `initialize` call.
        init: Bytes,
    },
}

/// The settings a splitter's owner changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// Where every part of a fee that is not a delivered share goes.
    pub treasury: Address,
    /// The referrer's part of a referred fee, in basis points.
    pub share_bps: u16,
    /// What a bind through the splitter pays, in wei; the splitter reverts
    /// any other amount.
    pub fee: U256,
}

impl Settings {
    /// The owner calls that move these settings onto `declared`.
    pub fn changes_to(&self, declared: &Settings) -> Vec<Change> {
        [
            (self.treasury != declared.treasury)
                .then_some(Change::Treasury(declared.treasury)),
            (self.share_bps != declared.share_bps)
                .then_some(Change::Share(declared.share_bps)),
            (self.fee != declared.fee).then_some(Change::Fee(declared.fee)),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

impl fmt::Display for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "treasury {:#x}, share {} bps, fee {} wei",
            self.treasury, self.share_bps, self.fee
        )
    }
}

/// One owner call and the value it sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// `setTreasury`.
    Treasury(Address),
    /// `setShare`.
    Share(u16),
    /// `setFee`.
    Fee(U256),
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Treasury(treasury) => write!(f, "setTreasury({treasury:#x})"),
            Self::Share(share_bps) => write!(f, "setShare({share_bps})"),
            Self::Fee(fee) => write!(f, "setFee({fee})"),
        }
    }
}

/// A splitter the network file declares.
#[derive(Debug, Clone, Copy)]
pub struct Splitter {
    /// Its canonical address.
    pub address: Address,
    /// The contract at that address.
    pub version: Version,
    /// The settings it holds.
    pub settings: Settings,
}

impl Splitter {
    /// How apply deploys the splitter paid by `stack`'s identity registry and
    /// paying through its escrow, owned by `owner`.
    pub fn deployment(
        &self,
        artifacts: &Artifacts,
        stack: &Stack,
        owner: Address,
    ) -> Result<Deployment> {
        let Settings {
            treasury,
            share_bps,
            fee,
        } = self.settings;
        Ok(match self.version.shape {
            Shape::Constructor => {
                let mut code = artifacts.bytecode(self.version.contract)?.to_vec();
                code.extend(
                    ReferralSplitter::constructorCall {
                        registry: stack.identity_registry,
                        escrow: stack.handle_escrow,
                        owner_: owner,
                        treasury_: treasury,
                        shareBps_: share_bps,
                        fee_: fee,
                    }
                    .abi_encode(),
                );
                Deployment::Direct(code.into())
            }
            Shape::Proxy => Deployment::Proxied {
                implementation: self.implementation(artifacts, stack)?,
                init: ReferralSplitterV2::initializeCall {
                    owner_: owner,
                    treasury_: treasury,
                    shareBps_: share_bps,
                    fee_: fee,
                }
                .abi_encode()
                .into(),
            },
        })
    }

    /// The creation code and constructor arguments of the implementation
    /// behind the proxy, taking fees from `stack`'s identity registry and
    /// paying through its escrow. Refused for a splitter that is no proxy.
    pub fn implementation(&self, artifacts: &Artifacts, stack: &Stack) -> Result<Bytes> {
        if self.version.shape != Shape::Proxy {
            bail!(
                "contracts.referral_splitter {:#x} is {}, which is no proxy: it has no \
                 implementation to replace",
                self.address,
                self.version.contract
            );
        }
        let mut code = artifacts.bytecode(self.version.contract)?.to_vec();
        code.extend(
            ReferralSplitterV2::constructorCall {
                registry: stack.identity_registry,
                escrow: stack.handle_escrow,
            }
            .abi_encode(),
        );
        Ok(code.into())
    }

    /// What the chain holds at its address, at `block`. Both versions answer
    /// the same getters.
    pub async fn on_chain<P: Provider>(
        &self,
        provider: &P,
        block: BlockId,
    ) -> Result<OnChain> {
        let contract = ReferralSplitter::new(self.address, provider);
        let (registry, escrow, owner, treasury, share_bps, fee) = (
            contract.REGISTRY().block(block),
            contract.ESCROW().block(block),
            contract.owner().block(block),
            contract.treasury().block(block),
            contract.shareBps().block(block),
            contract.fee().block(block),
        );
        let (registry, escrow, owner, treasury, share_bps, fee) = tokio::try_join!(
            registry.call(),
            escrow.call(),
            owner.call(),
            treasury.call(),
            share_bps.call(),
            fee.call(),
        )
        .map_err(|e| {
            anyhow!(
                "{} read at {:#x} failed: {e}",
                self.version.contract,
                self.address
            )
        })?;
        Ok(OnChain {
            registry,
            escrow,
            owner,
            settings: Settings {
                treasury,
                share_bps,
                fee,
            },
        })
    }
}

/// What a deployed splitter holds.
#[derive(Debug, Clone, Copy)]
pub struct OnChain {
    /// The identity registry it takes fees from.
    pub registry: Address,
    /// The escrow it delivers shares through.
    pub escrow: Address,
    /// Its owner.
    pub owner: Address,
    /// Its settings.
    pub settings: Settings,
}

impl OnChain {
    /// Whether it takes fees from `stack`'s identity registry and delivers
    /// through its escrow.
    pub fn wired_to(&self, stack: &Stack) -> bool {
        self.registry == stack.identity_registry && self.escrow == stack.handle_escrow
    }
}

/// Whether an identity registry pays a fee receiver through `onBindFee`.
pub(crate) trait FeeCall {
    /// `bindWithFeeCall` naming no fee reverts `NoFee` on an implementation
    /// that has it, and reverts otherwise on one that predates it.
    async fn calls_fee_receiver(&self) -> Result<bool>;
}

impl<P: Provider> FeeCall for IdentityRegistry::IdentityRegistryInstance<P> {
    async fn calls_fee_receiver(&self) -> Result<bool> {
        let probe = self.bindWithFeeCall(
            B256::ZERO,
            0,
            Bytes::new(),
            String::new(),
            false,
            U256::ZERO,
            Address::ZERO,
            Bytes::new(),
        );
        match probe.call().await {
            Ok(_) => Ok(false),
            Err(e) if e.as_decoded_error::<IdentityRegistry::NoFee>().is_some() => {
                Ok(true)
            }
            Err(ContractError::TransportError(e))
                if e.as_error_resp()
                    .is_some_and(|r| r.message.to_lowercase().contains("revert")) =>
            {
                Ok(false)
            }
            Err(e) => Err(anyhow!(
                "IdentityRegistry.bindWithFeeCall probe at {:#x} failed: {e}",
                self.address()
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TREASURY: Address = Address::repeat_byte(0x7e);

    fn settings() -> Settings {
        Settings {
            treasury: TREASURY,
            share_bps: 3_000,
            fee: U256::from(3_700_000_000_000_000u64),
        }
    }

    /// Every name a network file may declare its splitter under is a
    /// version apply deploys and reads.
    #[test]
    fn every_splitter_name_is_a_version() {
        let key = names::CANONICAL_CONTRACTS
            .iter()
            .find(|c| c.key == "referral_splitter")
            .expect("the splitter key");
        assert_eq!(Version::of(key.name), Some(Version::UPGRADEABLE));
        for name in key.names() {
            assert_eq!(Version::of(name).map(|v| v.name), Some(name));
        }
    }

    /// Equal settings need no call.
    #[test]
    fn equal_settings_change_nothing() {
        assert!(settings().changes_to(&settings()).is_empty());
    }

    /// Each differing setting is one call carrying the declared value.
    #[test]
    fn each_differing_setting_is_one_call() {
        let declared = Settings {
            share_bps: 2_500,
            fee: U256::from(1u64),
            ..settings()
        };
        let changes = settings().changes_to(&declared);
        assert_eq!(
            changes,
            [Change::Share(2_500), Change::Fee(U256::from(1u64))]
        );
        assert_eq!(changes[1].to_string(), "setFee(1)");
    }
}
