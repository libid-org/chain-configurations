//! The launch platform table: what each platform's Platform Verifier is
//! initialized with and registered under.
//!
//! Nothing here is retyped. The platform keys come from `libid-identity`'s
//! generated table — the same one Solidity and TypeScript read — the
//! profile shape from `libid-profiles`, generated from `CeremonyProfile.sol`'s
//! source, and which contract serves a platform and which circuit it proves
//! under from `libid-contracts`. A key restated here would name a platform
//! no deployed verifier serves.

use std::collections::BTreeSet;

use alloy::primitives::{
    keccak256,
    Address,
    FixedBytes,
};
use libid_contracts::{
    circuits::Circuit,
    platform_verifier::{
        Initializer,
        OidcRoots,
        PlatformVerifier,
        TlsNotaryRoots,
    },
};
use libid_identity::platforms;
use libid_profiles as profiles;

use crate::{
    apply::Upgrade,
    names,
};

/// The verifier version the launch profile is registered under.
///
/// This is the Proof Verifier's routing slot for a platform — this chain's
/// slot number, NOT the ceremony version baked into the verifier's code.
/// The launch profiles are `x/v1`, `github/v1`, `google/v1` and
/// `telegram/v1`, so the
/// launch deployment takes slot one; a later profile is registered into a
/// new slot by governance, which is a `setVerifier` call and not a deploy.
pub const LAUNCH_VERIFIER_VERSION: u16 = 1;

/// A JWT root list: the signing keys an OIDC profile's Platform Verifier
/// trusts, from the notarized readings a keeper lands. It deploys EMPTY, and
/// every binding of its platform reverts `UntrustedModulus` until the first
/// rotation lands.
#[derive(Debug, Clone, Copy)]
pub struct JwtRootsList {
    /// The `[contracts]` key holding its proxy address.
    pub contracts_key: &'static str,
    /// The canonical CREATE3 name of that proxy.
    pub canonical_name: &'static str,
    /// The compiled contract the proxy points at, which also labels its
    /// calls in logs and errors.
    pub contract: &'static str,
    /// The `--upgrade` that replaces its implementation.
    pub upgrade: Upgrade,
}

impl JwtRootsList {
    /// The plan and summary name of its proxy.
    pub fn component(&self) -> String {
        format!("contracts.{}", self.contracts_key)
    }
}

/// Google's JWT root list.
pub const GOOGLE_JWT_ROOTS: JwtRootsList = JwtRootsList {
    contracts_key: "google_jwt_roots",
    canonical_name: names::GOOGLE_JWT_ROOTS,
    contract: "GoogleJwtRoots",
    upgrade: Upgrade::GoogleJwtRoots,
};

/// Telegram's JWT root list.
pub const TELEGRAM_JWT_ROOTS: JwtRootsList = JwtRootsList {
    contracts_key: "telegram_jwt_roots",
    canonical_name: names::TELEGRAM_JWT_ROOTS,
    contract: "TelegramJwtRoots",
    upgrade: Upgrade::TelegramJwtRoots,
};

/// One launch platform.
#[derive(Debug, Clone)]
pub struct Platform {
    /// Human label for logs and plan lines.
    pub label: &'static str,
    /// The platform key, a bare name: libID namespaces only its own
    /// strings, and keccak256 of the key is the on-chain platform id.
    pub key: &'static str,
    /// The `[contracts]` key holding its Platform Verifier proxy address.
    pub contracts_key: &'static str,
    /// The canonical CREATE3 name of that proxy.
    pub canonical_name: &'static str,
    /// Which launch Platform Verifier serves it: the contract the proxy
    /// points at, the ceremony circuit its proofs are checked under and
    /// whether it holds a Notary Service all follow from this.
    pub verifier: PlatformVerifier,
    /// The `--upgrade` that replaces its Platform Verifier's implementation.
    pub upgrade: Upgrade,
    /// The JWT root list its Platform Verifier reads trusted keys through,
    /// for an OIDC profile.
    pub jwt_roots: Option<&'static JwtRootsList>,
    /// Whether it launches only on a network whose file declares its
    /// contracts. Every other platform's contracts are required on every
    /// network.
    pub per_network: bool,
}

impl Platform {
    /// The compiled contract the Platform Verifier proxy points at.
    pub const fn contract(&self) -> &'static str {
        self.verifier.contract()
    }

    /// The ceremony circuit whose Honk verifier this platform's proofs are
    /// checked under. X and GitHub share one: their statements are
    /// byte-identical, so one circuit proves both.
    pub const fn circuit(&self) -> Circuit {
        self.verifier.circuit()
    }

    /// The on-chain platform id.
    pub fn id(&self) -> FixedBytes<32> {
        platform_id(self.key)
    }

    /// The plan and summary name of its Platform Verifier proxy.
    pub fn component(&self) -> String {
        format!("contracts.{}", self.contracts_key)
    }

    /// What the Platform Verifier initializes with, shaped by what the
    /// profile notarizes: a TLSNotary profile pins the Notary Service, and
    /// an OIDC profile reads its JWT root list instead. `Initializer::check`
    /// refuses what the contract would refuse — a zero owner, Honk verifier,
    /// Notary Service or root list — before anything is sent.
    pub fn initializer(
        &self,
        owner: Address,
        notary_service: Address,
        honk_verifier: Address,
        jwt_roots: Address,
    ) -> Initializer {
        let tls_notary = TlsNotaryRoots {
            owner,
            notary_service,
            honk_verifier,
        };
        let oidc = OidcRoots {
            owner,
            honk_verifier,
            jwt_roots,
        };
        match self.verifier {
            PlatformVerifier::X => Initializer::X(tls_notary),
            PlatformVerifier::GitHub => Initializer::GitHub(tls_notary),
            PlatformVerifier::Google => Initializer::Google(oidc),
            PlatformVerifier::Telegram => Initializer::Telegram(oidc),
        }
    }
}

/// X.
pub const X: Platform = Platform {
    label: "X",
    key: platforms::PLATFORM_X_KEY,
    contracts_key: "x_platform_verifier",
    canonical_name: names::X_PLATFORM_VERIFIER,
    verifier: PlatformVerifier::X,
    upgrade: Upgrade::XPlatformVerifier,
    jwt_roots: None,
    per_network: false,
};

/// GitHub.
pub const GITHUB: Platform = Platform {
    label: "GitHub",
    key: platforms::PLATFORM_GITHUB_KEY,
    contracts_key: "github_platform_verifier",
    canonical_name: names::GITHUB_PLATFORM_VERIFIER,
    verifier: PlatformVerifier::GitHub,
    upgrade: Upgrade::GitHubPlatformVerifier,
    jwt_roots: None,
    per_network: false,
};

/// Google.
pub const GOOGLE: Platform = Platform {
    label: "Google",
    key: platforms::PLATFORM_GOOGLE_KEY,
    contracts_key: "google_platform_verifier",
    canonical_name: names::GOOGLE_PLATFORM_VERIFIER,
    verifier: PlatformVerifier::Google,
    upgrade: Upgrade::GooglePlatformVerifier,
    jwt_roots: Some(&GOOGLE_JWT_ROOTS),
    per_network: false,
};

/// Telegram.
pub const TELEGRAM: Platform = Platform {
    label: "Telegram",
    key: platforms::PLATFORM_TELEGRAM_KEY,
    contracts_key: "telegram_platform_verifier",
    canonical_name: names::TELEGRAM_PLATFORM_VERIFIER,
    verifier: PlatformVerifier::Telegram,
    upgrade: Upgrade::TelegramPlatformVerifier,
    jwt_roots: Some(&TELEGRAM_JWT_ROOTS),
    per_network: true,
};

/// The closed launch list, in deploy order. A platform outside it has no
/// profile, and the ceremony contracts revert on one.
pub const LAUNCH: &[Platform] = &[X, GITHUB, GOOGLE, TELEGRAM];

/// The platforms `libid-contracts` ships a Platform Verifier for that this
/// tool does not launch: no network file declares their contracts and
/// apply deploys none of them. The registry knows their profiles, and
/// accepts no binding for one until its verifier is registered.
pub const NOT_LAUNCHED: &[PlatformVerifier] = &[];

/// The ceremony circuits the launch platforms prove under, in the crate's
/// order: one verifier each, shared by the platforms of one circuit.
pub fn circuits() -> BTreeSet<Circuit> {
    LAUNCH.iter().map(Platform::circuit).collect()
}

/// The launch platform with this key, or nothing.
pub fn by_key(key: &str) -> Option<&'static Platform> {
    LAUNCH.iter().find(|p| p.key == key)
}

/// The on-chain platform id for a platform key.
pub fn platform_id(key: &str) -> FixedBytes<32> {
    keccak256(key.as_bytes())
}

// The verifier shape is a property of the profile, not a choice made here:
// `PlatformVerifierBase._setTrustRoots` rejects a Notary Service on a
// profile that notarizes nothing, and rejects its absence on one that does.
// The contract table (`PlatformVerifier::notarizes`) must agree with the
// profile table. Checked where a mistake cannot run.
const _: () = {
    assert!(profiles::LAUNCH.len() == LAUNCH.len() + NOT_LAUNCHED.len());
    assert!(PlatformVerifier::ALL.len() == LAUNCH.len() + NOT_LAUNCHED.len());
    assert!(X.verifier.notarizes());
    assert!(profiles::X.attestation_count() == 2);
    assert!(GITHUB.verifier.notarizes());
    assert!(profiles::GITHUB.attestation_count() == 2);
    assert!(!GOOGLE.verifier.notarizes());
    assert!(profiles::GOOGLE.attestation_count() == 0);
    assert!(!TELEGRAM.verifier.notarizes());
    assert!(profiles::TELEGRAM.attestation_count() == 0);
    // A profile that notarizes nothing reads its keys through a root list,
    // and only such a profile does.
    assert!(X.jwt_roots.is_none() && GITHUB.jwt_roots.is_none());
    assert!(GOOGLE.jwt_roots.is_some() && TELEGRAM.jwt_roots.is_some());
    // Each platform pairs with the contract written for it, which answers
    // `platformId()` for that platform alone.
    assert!(matches!(X.verifier, PlatformVerifier::X));
    assert!(matches!(GITHUB.verifier, PlatformVerifier::GitHub));
    assert!(matches!(GOOGLE.verifier, PlatformVerifier::Google));
    assert!(matches!(TELEGRAM.verifier, PlatformVerifier::Telegram));
    // The launch slot is the launch profile's own version. They are
    // different numbers for different jobs and happen to agree at launch;
    // a profile bump that left this behind would register a `v2` verifier
    // in the `v1` slot.
    assert!(profiles::X.ceremony_version == LAUNCH_VERIFIER_VERSION);
    assert!(profiles::GITHUB.ceremony_version == LAUNCH_VERIFIER_VERSION);
    assert!(profiles::GOOGLE.ceremony_version == LAUNCH_VERIFIER_VERSION);
    assert!(profiles::TELEGRAM.ceremony_version == LAUNCH_VERIFIER_VERSION);
    assert!(platforms::PLATFORMS.len() == LAUNCH.len() + NOT_LAUNCHED.len());
};

#[cfg(test)]
mod tests {
    use libid_contracts::Artifacts;

    use super::*;

    /// The platform ids come from the generated keys — a mistyped key would
    /// hash every handle to nodes no deployed reader looks up — and the
    /// contract table spells each platform the same way.
    #[test]
    fn platform_ids_come_from_the_generated_keys() {
        assert_eq!(platform_id(X.key), keccak256(b"x"));
        assert_eq!(platform_id(GITHUB.key), keccak256(b"github"));
        assert_eq!(platform_id(GOOGLE.key), keccak256(b"google"));
        assert_eq!(platform_id(TELEGRAM.key), keccak256(b"telegram"));
        assert_ne!(platform_id(X.key), platform_id(GITHUB.key));
        for platform in LAUNCH {
            assert_eq!(platform.key, platform.verifier.platform());
            assert_eq!(platform_id(platform.key), platform.verifier.platform_id());
        }
    }

    /// Every platform the profile and identity tables know is a launch
    /// platform here or named as not launched, never both.
    #[test]
    fn the_launch_list_matches_the_generated_tables() {
        let not_launched = |key: &str| NOT_LAUNCHED.iter().any(|v| v.platform() == key);
        for profile in profiles::LAUNCH {
            assert!(
                by_key(profile.platform).is_some() != not_launched(profile.platform),
                "{} must be launched or named as not launched",
                profile.platform
            );
        }
        for platform in &platforms::PLATFORMS {
            assert!(
                by_key(platform.key).is_some() != not_launched(platform.key),
                "{} must be launched or named as not launched",
                platform.key
            );
        }
        assert!(by_key("discord").is_none());
    }

    /// One circuit for both TLSNotary platforms, a separate one each for
    /// Google and Telegram: the statement, not the platform, decides. A
    /// circuit only an unlaunched platform proves under gets no verifier.
    #[test]
    fn the_circuits_follow_the_statements() {
        assert_eq!(X.circuit(), GITHUB.circuit());
        assert_ne!(X.circuit(), GOOGLE.circuit());
        assert_ne!(GOOGLE.circuit(), TELEGRAM.circuit());
        assert_eq!(
            circuits().into_iter().collect::<Vec<_>>(),
            [
                Circuit::BearerLink,
                Circuit::OidcGoogle,
                Circuit::OidcTelegram
            ]
        );
        for verifier in NOT_LAUNCHED {
            assert!(!circuits().contains(&verifier.circuit()));
        }
    }

    /// Every platform's Platform Verifier is a canonical contract with its
    /// own name and its own `[contracts]` key, and its implementation is
    /// one the contracts crate embeds.
    #[test]
    fn every_platform_verifier_is_canonical_and_embedded() {
        let artifacts = Artifacts::embedded();
        for platform in LAUNCH {
            assert_eq!(
                names::canonical_name(platform.contracts_key),
                Some(platform.canonical_name),
                "{} is not in the canonical table",
                platform.label
            );
            assert!(artifacts.bytecode(platform.contract()).is_ok());
        }
    }

    /// Apply and plan reach every OIDC verifier's root list through the
    /// `GooglePlatformVerifier` binding: Telegram's `jwtRoots` and
    /// `setJwtRoots` carry the same selectors.
    #[test]
    fn every_oidc_verifier_shares_the_root_list_calls() {
        use alloy::sol_types::SolCall;
        use libid_contracts::bindings::ceremony::{
            GooglePlatformVerifier as Google,
            TelegramPlatformVerifier as Telegram,
        };
        assert_eq!(
            Google::jwtRootsCall::SELECTOR,
            Telegram::jwtRootsCall::SELECTOR
        );
        assert_eq!(
            Google::setJwtRootsCall::SELECTOR,
            Telegram::setJwtRootsCall::SELECTOR
        );
    }

    /// A per-network platform's contracts are optional canonical keys and
    /// every other platform's are required, so a file missing Google's root
    /// list is refused rather than launching without Google.
    #[test]
    fn only_a_per_network_platforms_contracts_are_optional() {
        for platform in LAUNCH {
            let keys = std::iter::once(platform.contracts_key)
                .chain(platform.jwt_roots.map(|list| list.contracts_key));
            for key in keys {
                let contract = names::CANONICAL_CONTRACTS
                    .iter()
                    .find(|c| c.key == key)
                    .unwrap_or_else(|| panic!("{key} is no canonical contract"));
                assert_eq!(contract.required, !platform.per_network, "{key}");
            }
        }
        const { assert!(TELEGRAM.per_network) };
    }

    /// Every JWT root list is a canonical contract with its own name and
    /// `[contracts]` key, one per OIDC platform, and its implementation is
    /// one the contracts crate embeds.
    #[test]
    fn every_jwt_root_list_is_canonical_and_embedded() {
        let artifacts = Artifacts::embedded();
        let lists: Vec<_> = LAUNCH
            .iter()
            .filter_map(|platform| platform.jwt_roots)
            .map(|list| list.contracts_key)
            .collect();
        assert_eq!(lists, ["google_jwt_roots", "telegram_jwt_roots"]);
        for list in LAUNCH.iter().filter_map(|platform| platform.jwt_roots) {
            assert_eq!(
                names::canonical_name(list.contracts_key),
                Some(list.canonical_name)
            );
            assert!(
                artifacts.bytecode(list.contract).is_ok(),
                "{}",
                list.contract
            );
        }
    }

    /// The initializer each platform builds passes the contract's own
    /// rules and initializes that platform's contract.
    #[test]
    fn every_initializer_passes_the_contracts_checks() {
        let some = Address::repeat_byte(0x11);
        for platform in LAUNCH {
            let init = platform.initializer(some, some, some, some);
            init.check()
                .unwrap_or_else(|e| panic!("{}: {e}", platform.label));
            assert_eq!(init.verifier(), platform.verifier);
        }
    }
}
