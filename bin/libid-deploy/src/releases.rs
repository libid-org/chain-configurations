//! The runtime code of every implementation the published `libid-contracts`
//! releases put behind a proxy, so the code at an address can be named by
//! its release. `releases.toml` holds it, written by the `releases` example.

use alloy::primitives::{
    keccak256,
    Address,
    B256,
};
use anyhow::{
    Context,
    Result,
};
use serde::{
    Deserialize,
    Serialize,
};

use crate::config::Stack;

/// The code of one contract, the same in each release it names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleasedCode {
    /// The contract it compiles from.
    pub contract: String,
    /// The `libid-contracts` releases that carry it.
    pub releases: Vec<String>,
    /// The keccak256 of the code with each word below zeroed.
    pub hash: B256,
    /// Where the constructor wrote the code's own address: the offset of each
    /// 32-byte word.
    pub own: Vec<usize>,
    /// Where it wrote the identity registry it was given.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registry: Vec<usize>,
    /// Where it wrote the handle escrow it was given.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub escrow: Vec<usize>,
}

impl ReleasedCode {
    /// Whether `code` at `address` is this code byte for byte, built for that
    /// address and, where its constructor takes them, for `stack`'s registry
    /// and escrow.
    fn is(&self, address: Address, code: &[u8], stack: &Stack) -> bool {
        let written = [
            (&self.own, address),
            (&self.registry, stack.identity_registry),
            (&self.escrow, stack.handle_escrow),
        ];
        let mut code = code.to_vec();
        for (offsets, value) in written {
            for offset in offsets {
                match code.get_mut(*offset..offset + 32) {
                    Some(word) if *word == *value.into_word() => word.fill(0),
                    _ => return false,
                }
            }
        }
        keccak256(&code) == self.hash
    }
}

/// Every published implementation's code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Releases {
    /// One entry for each code of each contract, oldest release first.
    pub code: Vec<ReleasedCode>,
}

impl Releases {
    /// The table this binary carries.
    pub fn embedded() -> Result<Self> {
        toml::from_str(include_str!("../releases.toml"))
            .context("releases.toml does not parse")
    }

    /// The releases whose `contract` is `code`, deployed at `address` for
    /// `stack`; none when no release's is.
    pub fn of(
        &self,
        contract: &str,
        address: Address,
        code: &[u8],
        stack: &Stack,
    ) -> Option<&[String]> {
        self.code
            .iter()
            .find(|released| {
                released.contract == contract && released.is(address, code, stack)
            })
            .map(|released| released.releases.as_slice())
    }
}
