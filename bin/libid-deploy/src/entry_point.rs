//! The ERC-4337 EntryPoint v0.9 a network can declare beside the stack.
//!
//! It lands at the address Ethereum's v0.9 deploy used: the keyless CREATE2
//! deployer with v0.9's salt and init code, so the address follows from the
//! init code alone and any sender lands the same contract there.

use alloy::primitives::{
    b256,
    keccak256,
    Address,
    Bytes,
    B256,
};
use anyhow::{
    anyhow,
    bail,
    Result,
};
use libid_contracts::factory::CREATE2_DEPLOYER;
use serde::Deserialize;

/// The EntryPoint release a network declares: `[erc4337] entry_point`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum EntryPointRelease {
    /// v0.9.0, `eth-infinitism/account-abstraction`.
    #[serde(rename = "0.9")]
    V0_9,
}

/// `[erc4337]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Erc4337 {
    /// The EntryPoint the network holds.
    pub entry_point: EntryPointRelease,
}

/// The plan line and summary entry of the EntryPoint.
pub const COMPONENT: &str = "erc4337.entry_point";
/// The plan line and summary entry of the SenderCreator its constructor
/// deploys.
pub const SENDER_CREATOR_COMPONENT: &str = "erc4337.sender_creator";

/// What one EntryPoint release deploys from.
struct Release {
    /// The CREATE2 salt Ethereum's deploy of the release used.
    salt: B256,
    /// `keccak256` of its init code.
    init_code_hash: B256,
    /// Its init code as hex.
    init_code: &'static str,
}

const V0_9: Release = Release {
    salt: b256!("7702864008ddeab30aa67b7adc3d2653bc8d162714b1fe8fe4582df814f3bf61"),
    init_code_hash: b256!(
        "02025307db5c9d7eeccd47fb6367c13def38d851a60dc851df2089ab61d45068"
    ),
    init_code: include_str!("../entrypoint-0.9/EntryPoint.initcode.hex"),
};

impl EntryPointRelease {
    fn release(self) -> &'static Release {
        match self {
            Self::V0_9 => &V0_9,
        }
    }

    /// The CREATE2 salt Ethereum's deploy of this release used.
    pub fn salt(self) -> B256 {
        self.release().salt
    }

    /// `keccak256` of this release's init code; the vendored code is
    /// refused unless it matches.
    pub fn init_code_hash(self) -> B256 {
        self.release().init_code_hash
    }

    /// The EntryPoint's address: the CREATE2 deployer, salt and init code
    /// hash.
    pub fn address(self) -> Address {
        CREATE2_DEPLOYER.create2(self.salt(), self.init_code_hash())
    }

    /// The SenderCreator the EntryPoint's constructor deploys, its first
    /// CREATE.
    pub fn sender_creator(self) -> Address {
        self.address().create(1)
    }

    /// The vendored init code, refused unless it hashes to
    /// [`Self::init_code_hash`].
    pub fn init_code(self) -> Result<Bytes> {
        let code: Bytes =
            self.release().init_code.trim().parse().map_err(|e| {
                anyhow!("the EntryPoint {self:?} init code is not hex: {e}")
            })?;
        let hash = keccak256(&code);
        if hash != self.init_code_hash() {
            bail!(
                "the EntryPoint {self:?} init code hashes to {hash:#x}, not {:#x}",
                self.init_code_hash()
            );
        }
        Ok(code)
    }

    /// What the CREATE2 deployer takes: salt ++ init code.
    pub fn deploy_input(self) -> Result<Bytes> {
        Ok([self.salt().as_slice(), &self.init_code()?].concat().into())
    }
}
