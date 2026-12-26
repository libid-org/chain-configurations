//! The authoritative canonical-name table.
//!
//! Every top-level (entry) contract is deployed through the deterministic
//! `LibidFactory` via CREATE3 with `salt = keccak256(name)`, so its address
//! is a pure function of the factory's deployer and the name: the same on
//! every EVM network that deployer deploys to, computable before anything
//! is deployed.
//!
//! CRITICAL: renaming an entry here = a NEW address, forever, on every
//! network. Names are append-only; a name already deployed on any real
//! network must never change.
//!
//! A name is unique per factory: a new factory gives every name a new
//! address, so a stack under a new factory keeps the plain names.
//!
//! The `.2` names are the stack of libid-contracts 0.19: an Authorization
//! Digest without a chain id and one primary handle per wallet. The Notary
//! Service and the Google JWT root list serve both stacks under their plain
//! names. `libid.HandleEscrow.4` is the escrow of libid-contracts 0.21, whose
//! refunds open `REFUND_GRACE` after the sender's last deposit;
//! `libid.HandleEscrow.3` is the 0.19 escrow, and `libid.HandleEscrow.2`
//! belongs to the factory before this one.
//!
//! Two kinds of contract are NOT in this table. Proxy implementations
//! deploy via plain CREATE: their addresses are referenced by a proxy
//! slot, and an upgrade replaces one without moving any entry address. The
//! ceremony circuits' Honk verifiers do go through the factory — see
//! [`FactoryNamed::factory_name`] — but under a name carrying the
//! circuits release rather than a frozen one, because a Honk verifier IS
//! its verification key: a release with new code must be a new address,
//! not a silent replacement. Neither is declared in a network file.

use std::fmt::Write;

use alloy::primitives::Address;
use anyhow::{
    anyhow,
    Result,
};
use libid_contracts::{
    factory::{
        predict_address,
        FactoryGenesis,
        CREATE2_DEPLOYER,
    },
    Artifacts,
};

use crate::{
    circuits::FactoryNamed,
    platforms,
};

/// One canonical (factory-deployed) contract.
#[derive(Debug, Clone, Copy)]
pub struct CanonicalContract {
    /// Key inside the network file's `[contracts]` table.
    pub key: &'static str,
    /// The factory name — the ONLY input to the address.
    pub name: &'static str,
    /// Whether every network file declares it. An optional contract is on
    /// the networks whose file declares it, and only there.
    pub required: bool,
}

impl CanonicalContract {
    /// Every name its key accepts: `name`, then its [`EARLIER_NAMES`].
    pub fn names(self) -> impl Iterator<Item = &'static str> {
        std::iter::once(self.name).chain(
            EARLIER_NAMES
                .iter()
                .filter(move |(key, _)| *key == self.key)
                .map(|(_, name)| *name),
        )
    }

    /// The contract a file declaring `address` under `factory` holds: named
    /// by whichever of its names predicts that address.
    pub fn declared_at(self, factory: Address, address: Address) -> Option<Self> {
        self.names()
            .find(|name| predict_address(factory, name) == address)
            .map(|name| Self { name, ..self })
    }
}

/// The Notary Service proxy — deploys first; every notarized session is
/// authenticated through it.
pub const NOTARY_SERVICE: &str = "libid.NotaryService";
/// The Proof Verifier proxy: the Supported Version Set the identity
/// registry dispatches bindings through.
pub const CEREMONY_PROOF_VERIFIER: &str = "libid.CeremonyProofVerifier.2";
/// The IdentityRegistry proxy — the contract consumers resolve against.
/// It keys identities by the SHA-256 nodes the circuits prove and holds one
/// primary handle per wallet.
pub const IDENTITY_REGISTRY: &str = "libid.IdentityRegistry.2";
/// The HandleEscrow proxy: value sent to a handle node before anyone holds
/// it, claimed through the IdentityRegistry it was initialized with. No
/// setter moves it off that registry. A sender refunds its own deposits,
/// from `REFUND_GRACE` after its last one.
pub const HANDLE_ESCROW: &str = "libid.HandleEscrow.4";
/// The Google JWT root list proxy, read by the Google Platform Verifier.
pub const GOOGLE_JWT_ROOTS: &str = "libid.GoogleJwtRoots";
/// The Telegram JWT root list proxy, read by the Telegram Platform Verifier.
pub const TELEGRAM_JWT_ROOTS: &str = "libid.TelegramJwtRoots";
/// The `x/v1` Platform Verifier proxy.
pub const X_PLATFORM_VERIFIER: &str = "libid.XPlatformVerifier.2";
/// The `github/v1` Platform Verifier proxy.
pub const GITHUB_PLATFORM_VERIFIER: &str = "libid.GitHubPlatformVerifier.2";
/// The `google/v1` Platform Verifier proxy.
pub const GOOGLE_PLATFORM_VERIFIER: &str = "libid.GooglePlatformVerifier.2";
/// The `telegram/v1` Platform Verifier proxy.
pub const TELEGRAM_PLATFORM_VERIFIER: &str = "libid.TelegramPlatformVerifier";
/// The first referral splitter, `ReferralSplitter`: the fee receiver of a
/// bind, which pays a referrer's handle its share through the handle
/// escrow. Not a proxy: its registry and escrow are constructor arguments.
pub const REFERRAL_SPLITTER: &str = "libid.ReferralSplitter";
/// The upgradeable referral splitter, `ReferralSplitterV2` behind an
/// `ERC1967Proxy`: it also takes a waived fee of one wei. Its registry and
/// escrow are implementation immutables, so only an upgrade moves them.
pub const REFERRAL_SPLITTER_2: &str = "libid.ReferralSplitter.2";

/// Every canonical contract, in deploy order.
pub const CANONICAL_CONTRACTS: &[CanonicalContract] = &[
    CanonicalContract {
        key: "notary_service",
        name: NOTARY_SERVICE,
        required: true,
    },
    CanonicalContract {
        key: "ceremony_proof_verifier",
        name: CEREMONY_PROOF_VERIFIER,
        required: true,
    },
    CanonicalContract {
        key: "identity_registry",
        name: IDENTITY_REGISTRY,
        required: true,
    },
    CanonicalContract {
        key: "handle_escrow",
        name: HANDLE_ESCROW,
        required: true,
    },
    CanonicalContract {
        key: "google_jwt_roots",
        name: GOOGLE_JWT_ROOTS,
        required: true,
    },
    CanonicalContract {
        key: "telegram_jwt_roots",
        name: TELEGRAM_JWT_ROOTS,
        required: false,
    },
    CanonicalContract {
        key: "x_platform_verifier",
        name: X_PLATFORM_VERIFIER,
        required: true,
    },
    CanonicalContract {
        key: "github_platform_verifier",
        name: GITHUB_PLATFORM_VERIFIER,
        required: true,
    },
    CanonicalContract {
        key: "google_platform_verifier",
        name: GOOGLE_PLATFORM_VERIFIER,
        required: true,
    },
    CanonicalContract {
        key: "telegram_platform_verifier",
        name: TELEGRAM_PLATFORM_VERIFIER,
        required: false,
    },
    CanonicalContract {
        key: "referral_splitter",
        name: REFERRAL_SPLITTER_2,
        required: false,
    },
];

/// Names a `[contracts]` key held before its current one, newest first. A
/// network file that still declares one keeps that contract, which apply
/// deploys and converges as before; a network that newly declares the key
/// takes the current name.
pub const EARLIER_NAMES: &[(&str, &str)] = &[("referral_splitter", REFERRAL_SPLITTER)];

/// The canonical name for a `[contracts]` key, if the component is
/// factory-deployed.
pub fn canonical_name(key: &str) -> Option<&'static str> {
    CANONICAL_CONTRACTS
        .iter()
        .find(|c| c.key == key)
        .map(|c| c.name)
}

/// The addresses one deployer's factory gives the canonical contracts. The
/// same on every EVM chain that deployer deploys to. Pure computation — no RPC.
pub trait CanonicalAddresses {
    /// Render the full address table: the CREATE2 deployer, the factory, and
    /// every canonical contract.
    fn render_address_table(self) -> Result<String>;

    /// The address the component under `[contracts]` key `key` would land at —
    /// the prediction the declarative table is built from.
    fn predicted(self, key: &str) -> Result<Address>;
}

impl CanonicalAddresses for FactoryGenesis {
    fn render_address_table(self) -> Result<String> {
        let artifacts = Artifacts::embedded();
        let factory = self.address(&artifacts)?;
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Canonical addresses of deployer {:#x} (the same on every EVM chain it deploys to):",
            self.admin
        );
        let _ = writeln!(
            out,
            "  {:<38} {:<38} {CREATE2_DEPLOYER:#x}",
            "create2_deployer", "(keyless, Arachnid)"
        );
        let _ = writeln!(
            out,
            "  {:<38} {:<38} {factory:#x}",
            "contracts.factory", "(CREATE2, frozen init code)"
        );
        for c in CANONICAL_CONTRACTS {
            let addr = predict_address(factory, c.name);
            let _ = writeln!(
                out,
                "  {:<38} {:<38} {addr:#x}",
                format!("contracts.{}", c.key),
                c.name
            );
        }
        // Not declared in any network file, but just as deterministic: where
        // apply deploys a circuit verifier when no Platform Verifier uses one
        // with its code, through the same factory under a name carrying the
        // circuits release.
        for circuit in platforms::circuits() {
            let name = circuit.factory_name()?;
            let addr = predict_address(factory, &name);
            let _ = writeln!(
                out,
                "  {:<38} {:<38} {addr:#x}",
                format!("circuits.{}", circuit.name()),
                name
            );
        }
        Ok(out)
    }

    fn predicted(self, key: &str) -> Result<Address> {
        let artifacts = Artifacts::embedded();
        let factory = self.address(&artifacts)?;
        let name = canonical_name(key)
            .ok_or_else(|| anyhow!("{key} is not a canonical contract"))?;
        Ok(predict_address(factory, name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Names are the sole input to an address, so a duplicate key or a
    /// duplicate name would silently point two components at one contract.
    #[test]
    fn the_table_has_no_duplicate_keys_or_names() {
        for (i, a) in CANONICAL_CONTRACTS.iter().enumerate() {
            for b in &CANONICAL_CONTRACTS[i + 1..] {
                assert_ne!(a.key, b.key, "duplicate key {}", a.key);
                assert_ne!(a.name, b.name, "duplicate name {}", a.name);
            }
        }
    }

    /// Every canonical name carries the `libid.` prefix every deployed
    /// reader keys on.
    #[test]
    fn every_canonical_name_is_namespaced() {
        for c in CANONICAL_CONTRACTS {
            assert!(c.name.starts_with("libid."), "{} is not namespaced", c.name);
        }
    }
}
