//! Anvil integration tests. The critical one is the DECLARATIVE cycle: a
//! config pre-filled with the canonical address table → `apply
//! --confirm-fresh-deploy` on a VIRGIN anvil → everything lands AT the
//! declared addresses → a second apply (no flag needed: the factory now has
//! code) is a no-op — and the config file is byte-identical through the
//! whole cycle, because apply never rewrites it. Requires the `anvil`
//! binary on PATH (foundry).
//!
//! The declarative cycle and the network-invariance test start anvil with
//! `--disable-default-create2-deployer`, so they prove the full bootstrap:
//! keyless deployer install under `--fund` → factory at its predicted
//! address, owned by the signer from genesis → every entry contract
//! CREATE3-deployed at `predict_address(factory, name)` — exactly the
//! addresses the file declared before the chain even existed. The rest run
//! on anvil's predeployed deployer, as on every chain the stack runs on.

mod skewed_rpc;

use std::{
    collections::BTreeMap,
    fmt::Debug,
    future::Future,
    net::TcpListener,
    path::{
        Path,
        PathBuf,
    },
    pin::pin,
    process::Command,
    sync::mpsc,
    time::Duration,
};

use alloy::{
    consensus::Transaction,
    eips::BlockId,
    network::EthereumWallet,
    node_bindings::{
        Anvil,
        AnvilInstance,
    },
    primitives::{
        bytes,
        keccak256,
        utils::Unit,
        Address,
        Bytes,
        B256,
        U256,
    },
    providers::{
        ext::AnvilApi,
        Provider,
        ProviderBuilder,
    },
    rpc::types::{
        TransactionReceipt,
        TransactionRequest,
    },
    signers::local::PrivateKeySigner,
    sol_types::{
        SolCall,
        SolError,
        SolValue,
    },
};
use hyper::StatusCode;
use libid_contracts::{
    bindings::{
        ceremony::{
            CeremonyProofVerifier,
            GoogleJwtRoots,
            GooglePlatformVerifier,
            IPlatformVerifier,
            NotaryService,
            PlatformVerifierBase,
        },
        circuits::{
            HonkVerifier,
            IHonkVerifierErrors,
        },
        escrow::HandleEscrow,
        factory::LibidFactory,
        identity::IdentityRegistry,
        proxy::IUUPSUpgradeable,
        referral::{
            ReferralSplitter,
            ReferralSplitterV2,
        },
    },
    circuits::deploy_honk_verifier,
    deploy::{
        deploy_contract_from,
        ProxyReads,
        IMPLEMENTATION_SLOT,
    },
    factory::{
        predict_address,
        FactoryGenesis,
        CREATE2_DEPLOYER,
        CREATE2_DEPLOYER_SIGNER,
    },
    Artifacts,
};
use libid_deploy::{
    apply::{
        self,
        Applier,
    },
    circuits::{
        Circuit,
        FactoryNamed,
    },
    config::{
        NetworkConfig,
        Stack,
    },
    entry_point::{
        self,
        EntryPointRelease,
    },
    funding::TopUp,
    names,
    plan::{
        Plan,
        Status,
    },
    platforms::{
        self,
        LAUNCH_VERIFIER_VERSION,
    },
    rpc::RpcEndpoint,
    safes,
    signer::SignerSource,
    splitter::WAIVED,
};
use skewed_rpc::{
    Skew,
    SkewedRpc,
};
use tokio::{
    task::spawn_blocking,
    time::{
        advance,
        pause,
        resume,
        sleep,
        timeout,
    },
};

// The canonical anvil account #0 key. Public test material, not a secret.
const ANVIL_KEY: &str =
    "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
// The address of anvil account #0 — the deployer and the declared
// operational owner in the local dev config, exactly as
// networks/local-dev.toml describes it.
const ANVIL_OWNER: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

/// The factory anvil account #0 owns from genesis.
fn genesis() -> FactoryGenesis {
    FactoryGenesis {
        admin: ANVIL_OWNER.parse().unwrap(),
    }
}

/// Where that factory lives.
fn factory_address() -> Address {
    genesis().address(&Artifacts::embedded()).unwrap()
}
// Anvil account #1, the notary signer in the local dev config.
const ANVIL_NOTARY: &str = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
// A Notary Fee that is not zero, so the fee path is exercised rather than
// passing by default.
const NOTARY_FEE_WEI: u64 = 1_000_000_000_000_000;
// The fee cap of the anvil network files. Anvil starts its base fee at 1 gwei
// and lowers it, but after the keyless CREATE2 install the median priority fee
// alloy fills is half that install's 100 gwei: every fill stays under 100 gwei.
const ANVIL_MAX_FEE_PER_GAS: u128 = 100_000_000_000;
// Anvil account #2, where the Notary Service sweeps its fees.
const NOTARY_FEE_RECIPIENT: &str = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC";

/// Anvil with its predeployed CREATE2 deployer, as on every chain the stack
/// runs on, so a fresh apply needs no `--fund`. Default code-size limit on
/// purpose: everything apply deploys, the ceremony circuits' ~18 KiB Honk
/// verifiers included, fits under EIP-170, and a test that raised the limit
/// would stop proving it.
fn spawn_anvil() -> AnvilInstance {
    anvil_builder()
        .try_spawn()
        .expect("anvil spawns (is foundry on PATH?)")
}

fn anvil_builder() -> Anvil {
    Anvil::new()
}

/// Anvil WITHOUT its predeployed CREATE2 deployer, so apply's install
/// path, under `--fund`, is what puts it there.
fn spawn_bare_anvil() -> AnvilInstance {
    anvil_builder()
        .arg("--disable-default-create2-deployer")
        .try_spawn()
        .expect("anvil spawns (is foundry on PATH?)")
}

/// An `http://127.0.0.1:<port>` nothing listens on: the port is taken from
/// the kernel and released again, so a connection is refused at once.
fn closed_endpoint() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    drop(listener);
    format!("http://127.0.0.1:{port}")
}

/// The committed `networks/local-dev.toml`, read from the repository.
fn committed_local_dev() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../networks/local-dev.toml")
}

/// A network file PRE-FILLED with the full canonical address table —
/// written before the chain has anything on it, because every address is a
/// pure function of its name. Owner: the anvil #0 wallet, explicitly.
fn prefilled_network_file(dir: &Path, rpc: &str) -> PathBuf {
    write_network_file(dir, rpc)
}

fn write_network_file(dir: &Path, rpc: &str) -> PathBuf {
    let factory = factory_address();
    let addr = |name: &str| format!("{:#x}", predict_address(factory, name));
    let path = dir.join("anvil-local.toml");
    let body = format!(
        r#"[network]
name = "anvil-local"
chain_id = 31337
rpc_url = "{rpc}"
max_fee_per_gas = "{ANVIL_MAX_FEE_PER_GAS}"

[aws]
region = "eu-central-1"
kms_deployer = "alias/unused-in-tests"

[accounts]
deployer = "{ANVIL_OWNER}"
notary = "{ANVIL_NOTARY}"
owner = "{ANVIL_OWNER}"

[notary_service]
fee_wei = "{NOTARY_FEE_WEI}"
fee_recipient = "{NOTARY_FEE_RECIPIENT}"

[contracts]
factory = "{factory:#x}"
notary_service = "{notary_service}"
ceremony_proof_verifier = "{pv}"
identity_registry = "{identity_registry}"
handle_escrow = "{escrow}"
google_jwt_roots = "{roots}"
x_platform_verifier = "{x}"
github_platform_verifier = "{github}"
google_platform_verifier = "{google}"
telegram_jwt_roots = "{telegram_roots}"
telegram_platform_verifier = "{telegram}"
"#,
        notary_service = addr(names::NOTARY_SERVICE),
        pv = addr(names::CEREMONY_PROOF_VERIFIER),
        identity_registry = addr(names::IDENTITY_REGISTRY),
        escrow = addr(names::HANDLE_ESCROW),
        roots = addr(names::GOOGLE_JWT_ROOTS),
        x = addr(names::X_PLATFORM_VERIFIER),
        github = addr(names::GITHUB_PLATFORM_VERIFIER),
        google = addr(names::GOOGLE_PLATFORM_VERIFIER),
        telegram_roots = addr(names::TELEGRAM_JWT_ROOTS),
        telegram = addr(names::TELEGRAM_PLATFORM_VERIFIER),
    );
    std::fs::write(&path, body).expect("write network file");
    path
}

/// A second copy of `circuit`'s verifier at a plain CREATE address, to drift
/// a trust root onto. `setTrustRoots` accepts any address holding the code
/// the implementation pins, so a copy off the canonical CREATE3 address is
/// the drift apply must pull back.
async fn deploy_verifier_copy(rpc: &str, key: &str, circuit: Circuit) -> Address {
    let signer: PrivateKeySigner = key.parse().unwrap();
    let provider = ProviderBuilder::new()
        .wallet(EthereumWallet::from(signer))
        .connect_http(rpc.parse().unwrap());
    deploy_honk_verifier(&provider, &Artifacts::embedded(), circuit, None)
        .await
        .expect("the verifier copy deploys")
}

/// The endpoint a command reads the network through.
trait Endpoints {
    /// The endpoint the file itself names — no `--rpc-url`.
    fn file_rpc(&self) -> RpcEndpoint;

    /// `--rpc-url <endpoint>` over the file.
    fn override_rpc(&self, endpoint: &str) -> RpcEndpoint;
}

impl Endpoints for NetworkConfig {
    fn file_rpc(&self) -> RpcEndpoint {
        RpcEndpoint::resolve(self, None).expect("the file's endpoint resolves")
    }

    fn override_rpc(&self, endpoint: &str) -> RpcEndpoint {
        RpcEndpoint::resolve(self, Some(endpoint)).expect("the override resolves")
    }
}

/// Apply `path` against the chain it names with the anvil #0 key.
async fn apply_with(path: &Path, opts: apply::Options) -> apply::Summary {
    let cfg = NetworkConfig::load(path).expect("config loads");
    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    Applier::connect(&cfg, &cfg.file_rpc(), &signer, opts)
        .await
        .expect("apply connects")
        .run(path)
        .await
        .expect("apply converges")
}

/// Who owns the contracts on an anvil: its first key, which signs each apply.
trait Owner {
    /// A provider that signs as the owner.
    fn owner(&self) -> impl Provider;
}

impl Owner for AnvilInstance {
    fn owner(&self) -> impl Provider {
        let key: PrivateKeySigner = ANVIL_KEY.parse().unwrap();
        ProviderBuilder::new()
            .wallet(EthereumWallet::from(key))
            .connect_http(self.endpoint_url())
    }
}

/// An anvil that holds the whole stack, from one apply of the file at `path`.
struct Applied {
    anvil: AnvilInstance,
    path: PathBuf,
    /// Holds the file for as long as the test runs.
    dir: tempfile::TempDir,
}

impl Applied {
    async fn fresh() -> Applied {
        Applied::declaring(|_| ()).await
    }

    /// The same, from a file to which `declare` adds more first.
    async fn declaring(declare: impl FnOnce(&Path)) -> Applied {
        let anvil = spawn_anvil();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = prefilled_network_file(dir.path(), &anvil.endpoint());
        declare(&path);
        apply_with(
            &path,
            apply::Options {
                confirm_fresh_deploy: true,
                ..Default::default()
            },
        )
        .await;
        Applied { anvil, path, dir }
    }

    /// Upgrades `proxy` to the implementation of `contract`, which has no
    /// function `missing`. Returns the provider of the proxy's owner.
    async fn stand_in(
        &self,
        proxy: Address,
        contract: &str,
        missing: &str,
    ) -> impl Provider + '_ {
        let owned = self.anvil.owner();
        let stale_impl = deploy_contract_from(
            &owned,
            Artifacts::embedded().bytecode(contract).unwrap(),
            &format!("an implementation without {missing}"),
            None,
        )
        .await
        .expect("stand-in implementation deploys");
        IUUPSUpgradeable::new(proxy, &owned)
            .upgradeToAndCall(stale_impl, Bytes::new())
            .send()
            .await
            .unwrap()
            .get_receipt()
            .await
            .unwrap();
        owned
    }
}

/// What the tests ask of a plan.
trait Findings {
    /// Whether apply would deploy anything.
    fn has_deploys(&self) -> bool;

    /// The status of one component, if the plan covers it.
    fn status_of(&self, component: &str) -> Option<Status>;
}

impl Findings for Plan {
    fn has_deploys(&self) -> bool {
        self.items.iter().any(|i| i.status == Status::Deploy)
    }

    fn status_of(&self, component: &str) -> Option<Status> {
        self.items
            .iter()
            .find(|i| i.component == component)
            .map(|i| i.status)
    }
}

/// Assert every declared canonical address equals
/// `predict_address(factory, name)` — the CREATE3 name-determinism proof —
/// and that the chain has CODE at every one of them.
async fn assert_declared_and_present<P: Provider>(provider: &P, cfg: &NetworkConfig) {
    let factory = factory_address();
    for (c, declared) in cfg.contracts.canonical() {
        assert_eq!(
            declared,
            predict_address(factory, c.name),
            "{} is not at its CREATE3 address",
            c.key
        );
        assert!(
            !provider.get_code_at(declared).await.unwrap().is_empty(),
            "{} has no code at {declared:#x}",
            c.key
        );
    }
}

/// The `logN` a deployed bb verifier reports for its own circuit, read by
/// handing it a proof of the wrong length. The error is
/// `ProofLengthWrongWithLogN`, which only a Honk verifier raises.
async fn honk_log_n<P: Provider>(provider: &P, verifier: Address) -> u64 {
    let err = HonkVerifier::new(verifier, provider)
        .verify(Bytes::new(), Vec::new())
        .call()
        .await
        .expect_err("an empty proof is the wrong length");
    let data = err
        .as_revert_data()
        .expect("the verifier reverted with data");
    let decoded = IHonkVerifierErrors::ProofLengthWrongWithLogN::abi_decode(&data)
        .expect("only a Honk verifier raises ProofLengthWrongWithLogN");
    // bb's `ProofLengthWrongWithLogN(logN, actualLength, expectedLength)`.
    decoded._0.to::<u64>()
}

/// Where apply deploys a circuit's Honk verifier.
trait Deployed {
    /// The verifier's address: CREATE3 under a name carrying the pinned
    /// circuits release, so it is known before the chain has anything on it.
    fn verifier_address(self) -> Address;
}

impl Deployed for Circuit {
    fn verifier_address(self) -> Address {
        predict_address(factory_address(), &self.factory_name().unwrap())
    }
}

/// Every `--upgrade` but the referral splitter's, which a file without one
/// refuses and which has its own test.
fn upgrades_of_a_file_without_a_splitter() -> Vec<apply::Upgrade> {
    apply::Upgrade::VALUES
        .iter()
        .filter(|v| **v != "referral-splitter")
        .map(|v| v.parse().expect("value parses"))
        .collect()
}

/// The critical test: pre-filled declarative config → fresh apply on a
/// virgin anvil lands everything AT the declared addresses → second apply
/// is a no-op without any flag → the config file is BYTE-IDENTICAL through
/// the whole cycle → factory ownership ends at `[accounts].owner` →
/// explicit upgrades stay green.
#[tokio::test]
async fn declarative_apply_cycle_never_touches_the_config() {
    let anvil = spawn_bare_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = prefilled_network_file(dir.path(), &anvil.endpoint());
    let before = std::fs::read(&path).expect("read config");
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    let cfg = NetworkConfig::load(&path).expect("config loads");

    // Virgin chain: the plan wants everything, including the onboarding gate.
    let virgin = Plan::build(&cfg, &cfg.file_rpc())
        .await
        .expect("plan on a virgin chain");
    assert_eq!(virgin.status_of("create2_deployer"), Some(Status::Deploy));
    assert_eq!(virgin.status_of("contracts.factory"), Some(Status::Deploy));
    assert_eq!(
        virgin.status_of("contracts.notary_service"),
        Some(Status::Deploy)
    );
    assert!(virgin.has_deploys());

    // A fresh deploy without the flag is refused: the guard reads chain
    // state, and a virgin chain means this apply publishes the whole stack.
    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    let refused =
        Applier::connect(&cfg, &cfg.file_rpc(), &signer, apply::Options::default())
            .await
            .expect("apply connects")
            .run(&path)
            .await;
    assert!(
        refused
            .expect_err("a virgin chain needs the flag")
            .to_string()
            .contains("--confirm-fresh-deploy"),
        "the refusal must name the flag that lifts it"
    );

    // The fresh deploy itself; `--fund` pays the keyless deployer's install.
    let summary = apply_with(
        &path,
        apply::Options {
            confirm_fresh_deploy: true,
            fund: true,
            ..Default::default()
        },
    )
    .await;
    assert!(
        summary
            .deployed
            .iter()
            .any(|(c, _)| c == "contracts.notary_service"),
        "the Notary Service is deployed first: {:?}",
        summary.deployed
    );
    assert_declared_and_present(&provider, &cfg).await;

    // The wiring the stack is useless without.
    let notary_service: Address = cfg.contracts.notary_service.get().unwrap();
    let proof_verifier: Address = cfg.contracts.ceremony_proof_verifier.get().unwrap();
    let identity_registry: Address = cfg.contracts.identity_registry.get().unwrap();

    let service = NotaryService::new(notary_service, &provider);
    assert!(service
        .isTrustedNotary(ANVIL_NOTARY.parse().unwrap())
        .call()
        .await
        .unwrap());
    assert_eq!(
        service.fee().call().await.unwrap(),
        U256::from(NOTARY_FEE_WEI)
    );
    assert_eq!(
        service.feeRecipient().call().await.unwrap(),
        NOTARY_FEE_RECIPIENT.parse::<Address>().unwrap()
    );

    let registry = IdentityRegistry::new(identity_registry, &provider);
    assert_eq!(
        registry.proofVerifier().call().await.unwrap(),
        proof_verifier
    );

    for list in cfg.contracts.jwt_roots_lists().unwrap() {
        let address = cfg.contracts.address(list.contracts_key).unwrap();
        let roots = GoogleJwtRoots::new(address, &provider);
        assert_eq!(roots.notaryService().call().await.unwrap(), notary_service);
        assert_eq!(
            roots.quoteRotation().call().await.unwrap(),
            U256::from(NOTARY_FEE_WEI)
        );
        // Each trust list starts empty, so it wants a rotation before any
        // name of its platform can bind. That is a keeper's job, not apply's.
        assert!(
            roots.needsRotation().call().await.unwrap(),
            "{}",
            list.contract
        );
    }

    // Every launch platform can verify: one apply builds the circuit
    // verifiers, deploys a Platform Verifier on each and registers it, so the
    // identity registry accepts its bindings.
    let verifier = CeremonyProofVerifier::new(proof_verifier, &provider);
    for platform in platforms::LAUNCH {
        let platform_id = platforms::platform_id(platform.key);
        assert!(
            verifier.verifiesPlatform(platform_id).call().await.unwrap(),
            "{} has no verifier registered",
            platform.label
        );
        assert!(
            registry
                .acceptsBindings(platform_id)
                .call()
                .await
                .expect("a launch platform is known"),
            "{} accepts no binding",
            platform.label
        );
        assert_eq!(
            registry
                .resolveId(B256::repeat_byte(0x12))
                .call()
                .await
                .expect("an unbound id node resolves"),
            Address::ZERO
        );
    }

    // Factory ownership ended at the declared operational owner.
    let factory: Address = cfg.contracts.factory.get().unwrap();
    assert_eq!(
        LibidFactory::new(factory, &provider)
            .owner()
            .call()
            .await
            .unwrap(),
        ANVIL_OWNER.parse::<Address>().unwrap()
    );

    // A second apply needs no flag and deploys nothing.
    let again = apply_with(&path, apply::Options::default()).await;
    assert!(
        again.deployed.is_empty(),
        "the second apply deployed {:?}",
        again.deployed
    );
    let settled = Plan::build(&cfg, &cfg.file_rpc())
        .await
        .expect("plan after apply");
    assert!(
        !settled.has_deploys(),
        "the settled plan still wants deploys:\n{}",
        settled.render()
    );

    // Every explicit upgrade runs, and the state behind each proxy survives.
    let upgrades = upgrades_of_a_file_without_a_splitter();
    let requested = upgrades.len();
    let upgraded = apply_with(
        &path,
        apply::Options {
            upgrades,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(upgraded.upgraded.len(), requested);
    assert_eq!(
        service.fee().call().await.unwrap(),
        U256::from(NOTARY_FEE_WEI)
    );
    assert_eq!(
        registry.proofVerifier().call().await.unwrap(),
        proof_verifier
    );
    for list in cfg.contracts.jwt_roots_lists().unwrap() {
        let address = cfg.contracts.address(list.contracts_key).unwrap();
        assert_eq!(
            GoogleJwtRoots::new(address, &provider)
                .notaryService()
                .call()
                .await
                .unwrap(),
            notary_service,
            "{} keeps its notary service through the upgrade",
            list.contract
        );
    }
    assert_eq!(
        HandleEscrow::new(cfg.contracts.handle_escrow.get().unwrap(), &provider)
            .registry()
            .call()
            .await
            .unwrap(),
        identity_registry
    );
    assert_declared_and_present(&provider, &cfg).await;

    // The whole point: the file is byte-identical through all of it.
    assert_eq!(
        before,
        std::fs::read(&path).expect("re-read config"),
        "apply rewrote the network file"
    );
}

/// Declarative convergence: a stack that lost its wiring is repaired by the
/// next apply, without redeploying anything. The rotation path is the same
/// one an operator uses by editing `accounts.notary`.
#[tokio::test]
async fn apply_converges_drifted_wiring_without_redeploying() {
    let applied = Applied::fresh().await;

    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let notary_service: Address = cfg.contracts.notary_service.get().unwrap();
    let proof_verifier: Address = cfg.contracts.ceremony_proof_verifier.get().unwrap();
    let identity_registry: Address = cfg.contracts.identity_registry.get().unwrap();
    let jwt_roots: Address = cfg.contracts.google_jwt_roots.get().unwrap();
    let google_proxy: Address = cfg.contracts.google_platform_verifier.get().unwrap();

    // Drift: the owner (the anvil #0 key, which is also the apply signer)
    // points the identity registry somewhere else, changes the fee and the
    // fee recipient, and points the Google verifier at the root list's
    // implementation, which answers the same AUTHORITY.
    let owned = applied.anvil.owner();
    IdentityRegistry::new(identity_registry, &owned)
        .setProofVerifier(Address::repeat_byte(0x99))
        .send()
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    NotaryService::new(notary_service, &owned)
        .setFee(U256::from(7))
        .send()
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    NotaryService::new(notary_service, &owned)
        .setFeeRecipient(Address::repeat_byte(0x99))
        .send()
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    let roots_implementation = owned
        .implementation_of(jwt_roots, BlockId::latest())
        .await
        .unwrap();
    GooglePlatformVerifier::new(google_proxy, &owned)
        .setJwtRoots(roots_implementation)
        .send()
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();

    let drifted = Plan::build(&cfg, &cfg.file_rpc())
        .await
        .expect("plan sees the drift");
    assert_eq!(
        drifted.status_of("identity_registry.proof_verifier"),
        Some(Status::Configure)
    );
    assert_eq!(
        drifted.status_of("notary_service.fee"),
        Some(Status::Configure)
    );
    assert_eq!(
        drifted.status_of("notary_service.fee_recipient"),
        Some(Status::Configure)
    );
    assert_eq!(
        drifted.status_of("contracts.google_platform_verifier.jwt_roots"),
        Some(Status::Configure)
    );
    assert!(!drifted.has_deploys(), "drift is not a redeploy");

    let repaired = apply_with(&applied.path, apply::Options::default()).await;
    assert!(repaired.deployed.is_empty());
    let provider = ProviderBuilder::new().connect_http(applied.anvil.endpoint_url());
    assert_eq!(
        IdentityRegistry::new(identity_registry, &provider)
            .proofVerifier()
            .call()
            .await
            .unwrap(),
        proof_verifier
    );
    let service = NotaryService::new(notary_service, &provider);
    assert_eq!(
        service.fee().call().await.unwrap(),
        U256::from(NOTARY_FEE_WEI)
    );
    assert_eq!(
        service.feeRecipient().call().await.unwrap(),
        NOTARY_FEE_RECIPIENT.parse::<Address>().unwrap()
    );
    assert_eq!(
        GooglePlatformVerifier::new(google_proxy, &provider)
            .jwtRoots()
            .call()
            .await
            .unwrap(),
        jwt_roots
    );
}

/// Rewrite the file at `path` to trust `notary` and to retire each of `retired`.
fn rotate_notary(path: &Path, notary: Address, retired: &[Address]) {
    let retired = retired
        .iter()
        .map(|key| format!("\"{key:#x}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let text = std::fs::read_to_string(path).expect("read the network file");
    let rotated = text.replace(
        &format!("notary = \"{ANVIL_NOTARY}\""),
        &format!("notary = \"{notary:#x}\"\nretired_notaries = [{retired}]"),
    );
    assert_ne!(rotated, text, "the file declares the notary");
    std::fs::write(path, rotated).expect("write the network file");
}

/// A key the file retires leaves the Notary Service's trusted set in the run
/// that adds its successor, which the plan shows before and after; the next
/// run has nothing to set.
#[tokio::test]
async fn apply_takes_a_retired_notary_out_of_the_trusted_set() {
    let applied = Applied::fresh().await;

    let old: Address = ANVIL_NOTARY.parse().unwrap();
    let new = Address::repeat_byte(0x42);
    rotate_notary(&applied.path, new, &[old]);
    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let planned = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    for component in ["notary_service.signer", "notary_service.retired_notary"] {
        assert_eq!(planned.status_of(component), Some(Status::Configure));
    }

    let rotated = apply_with(&applied.path, apply::Options::default()).await;
    assert_eq!(
        rotated.configured,
        [
            format!("notary key {old:#x} no longer trusted"),
            format!("notary key {new:#x} trusted"),
        ]
    );
    let provider = ProviderBuilder::new().connect_http(applied.anvil.endpoint_url());
    let service =
        NotaryService::new(cfg.contracts.notary_service.get().unwrap(), &provider);
    assert!(service.isTrustedNotary(new).call().await.unwrap());
    assert!(!service.isTrustedNotary(old).call().await.unwrap());

    let settled = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    for component in ["notary_service.signer", "notary_service.retired_notary"] {
        assert_eq!(settled.status_of(component), Some(Status::Ok));
    }
    let again = apply_with(&applied.path, apply::Options::default()).await;
    assert!(again.configured.is_empty(), "{:?}", again.configured);
}

/// Retiring the declared signer leaves the service without a trusted key,
/// which the plan warns of and a second run leaves so; the signer the file
/// names next is trusted.
#[tokio::test]
async fn apply_retires_the_declared_notary_until_the_file_names_another() {
    let applied = Applied::fresh().await;

    let old: Address = ANVIL_NOTARY.parse().unwrap();
    rotate_notary(&applied.path, old, &[old]);
    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let retired = apply_with(&applied.path, apply::Options::default()).await;
    assert_eq!(
        retired.configured,
        [format!("notary key {old:#x} no longer trusted")]
    );
    let provider = ProviderBuilder::new().connect_http(applied.anvil.endpoint_url());
    let service =
        NotaryService::new(cfg.contracts.notary_service.get().unwrap(), &provider);
    assert!(!service.isTrustedNotary(old).call().await.unwrap());

    let settled = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    assert_eq!(
        settled.status_of("notary_service.signer"),
        Some(Status::Warn)
    );
    assert_eq!(
        settled.status_of("notary_service.retired_notary"),
        Some(Status::Ok)
    );
    assert!(settled
        .render()
        .contains("NO DECLARED NOTARY KEY IS TRUSTED"));
    let again = apply_with(&applied.path, apply::Options::default()).await;
    assert!(again.configured.is_empty(), "{:?}", again.configured);

    let new = Address::repeat_byte(0x42);
    write_network_file(applied.dir.path(), &applied.anvil.endpoint());
    rotate_notary(&applied.path, new, &[old]);
    let named = apply_with(&applied.path, apply::Options::default()).await;
    assert_eq!(named.configured, [format!("notary key {new:#x} trusted")]);
    assert!(service.isTrustedNotary(new).call().await.unwrap());
    assert!(!service.isTrustedNotary(old).call().await.unwrap());
}

/// The notary keys of a deployed service change before every other step: a
/// run that stops at the missing CREATE2 deployer has already set them.
#[tokio::test]
async fn apply_sets_the_notary_keys_before_a_step_that_fails() {
    let applied = Applied::fresh().await;
    let provider = ProviderBuilder::new().connect_http(applied.anvil.endpoint_url());
    provider
        .anvil_set_code(CREATE2_DEPLOYER, Bytes::new())
        .await
        .expect("anvil_setCode");

    let old: Address = ANVIL_NOTARY.parse().unwrap();
    rotate_notary(&applied.path, Address::repeat_byte(0x42), &[old]);
    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    let err = Applier::connect(&cfg, &cfg.file_rpc(), &signer, apply::Options::default())
        .await
        .expect("apply connects")
        .run(&applied.path)
        .await
        .expect_err("apply stops without the CREATE2 deployer")
        .to_string();
    assert!(err.contains("CREATE2 deployer"), "got: {err}");
    let service =
        NotaryService::new(cfg.contracts.notary_service.get().unwrap(), &provider);
    assert!(!service.isTrustedNotary(old).call().await.unwrap());
}

/// A Notary Service whose running implementation answers no trust read is
/// upgraded first, and the same run then sets its keys.
#[tokio::test]
async fn apply_upgrades_the_notary_service_before_setting_its_keys() {
    let applied = Applied::fresh().await;

    let old: Address = ANVIL_NOTARY.parse().unwrap();
    rotate_notary(&applied.path, Address::repeat_byte(0x42), &[old]);
    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let notary_service: Address = cfg.contracts.notary_service.get().unwrap();
    let owned = applied
        .stand_in(notary_service, "IdentityRegistry", "isTrustedNotary()")
        .await;
    let service = NotaryService::new(notary_service, &owned);
    assert!(
        service.isTrustedNotary(old).call().await.is_err(),
        "the stand-in must not answer isTrustedNotary()"
    );

    let upgraded = apply_with(
        &applied.path,
        apply::Options {
            upgrades: vec![apply::Upgrade::NotaryService],
            ..Default::default()
        },
    )
    .await;
    assert_eq!(upgraded.upgraded.len(), 1);
    assert!(!service.isTrustedNotary(old).call().await.unwrap());
}

/// A run that cannot read the trust in one retired key has taken out the
/// one before it.
#[tokio::test]
async fn a_failed_read_of_one_retired_notary_leaves_the_one_before_it_out() {
    let applied = Applied::fresh().await;
    let first: Address = ANVIL_NOTARY.parse().unwrap();
    let second = Address::repeat_byte(0x41);
    rotate_notary(&applied.path, Address::repeat_byte(0x42), &[first, second]);
    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let unavailable = SkewedRpc::start(
        applied.anvil.endpoint_url(),
        Skew::CallAboutUnavailable(
            NotaryService::isTrustedNotaryCall::SELECTOR.into(),
            second,
        ),
    )
    .await;
    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    let error = Applier::connect(
        &cfg,
        &cfg.override_rpc(unavailable.endpoint()),
        &signer,
        apply::Options::default(),
    )
    .await
    .expect("apply connects")
    .run(&applied.path)
    .await
    .expect_err("the trust in the second key cannot be read");
    let text = format!("{error:#}");
    assert!(text.contains("isTrustedNotary read failed"), "{text}");

    let provider = ProviderBuilder::new().connect_http(applied.anvil.endpoint_url());
    let service =
        NotaryService::new(cfg.contracts.notary_service.get().unwrap(), &provider);
    assert!(!service.isTrustedNotary(first).call().await.unwrap());
}

/// Every call of a run that has something to set in each step goes out in the
/// order of the steps, and within a step in the order of the file: a retired
/// key before the next one, one root list settled before the other is
/// upgraded, one Safe handed over before the next is created.
#[tokio::test]
async fn apply_sends_each_steps_calls_in_the_order_of_the_file() {
    let applied = Applied::fresh().await;
    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let notary_service = cfg.contracts.notary_service.get().unwrap();
    let google_roots = cfg.contracts.google_jwt_roots.get().unwrap();
    let telegram_roots = cfg.contracts.telegram_jwt_roots.get().unwrap();

    let owned = applied.anvil.owner();
    let first: Address = ANVIL_NOTARY.parse().unwrap();
    let second = Address::repeat_byte(0x41);
    let next = Address::repeat_byte(0x42);
    NotaryService::new(notary_service, &owned)
        .setNotary(second, true)
        .send()
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    for roots in [google_roots, telegram_roots] {
        GoogleJwtRoots::new(roots, &owned)
            .setNotaryService(Address::repeat_byte(0x99))
            .send()
            .await
            .unwrap()
            .get_receipt()
            .await
            .unwrap();
    }
    rotate_notary(&applied.path, next, &[first, second]);
    declare_safes(&applied.path, &SAFE_OWNERS, 2);

    let before = owned.get_block_number().await.unwrap();
    let summary = apply_with(
        &applied.path,
        apply::Options {
            upgrades: vec![apply::Upgrade::TelegramJwtRoots],
            ..Default::default()
        },
    )
    .await;
    assert_eq!(
        summary.configured[..3],
        [
            format!("notary key {first:#x} no longer trusted"),
            format!("notary key {second:#x} no longer trusted"),
            format!("notary key {next:#x} trusted"),
        ]
    );

    let mut sent = Vec::new();
    for number in before + 1..=owned.get_block_number().await.unwrap() {
        let block = owned
            .get_block_by_number(number.into())
            .full()
            .await
            .unwrap()
            .expect("a mined block");
        // A deploy names no contract and calls no function.
        sent.extend(block.transactions.txns().map(|tx| {
            tx.to()
                .map(|to| (to, *tx.input().first_chunk().expect("a selector")))
        }));
    }
    let set_notary = Some((notary_service, NotaryService::setNotaryCall::SELECTOR));
    let set_service = GoogleJwtRoots::setNotaryServiceCall::SELECTOR;
    let create_safe = Some((
        safes::PROXY_FACTORY,
        safes::ISafeProxyFactory::createProxyWithNonceCall::SELECTOR,
    ));
    assert_eq!(
        sent,
        [
            set_notary,
            set_notary,
            set_notary,
            Some((google_roots, set_service)),
            None,
            Some((
                telegram_roots,
                IUUPSUpgradeable::upgradeToAndCallCall::SELECTOR
            )),
            Some((telegram_roots, set_service)),
            create_safe,
            Some((
                safe_address("notary_fees"),
                safes::ISafeCalls::execTransactionCall::SELECTOR
            )),
            create_safe,
        ]
    );
}

/// A component named twice is refused before anything is sent.
#[tokio::test]
async fn apply_refuses_an_upgrade_named_twice() {
    let applied = Applied::fresh().await;
    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let provider = ProviderBuilder::new().connect_http(applied.anvil.endpoint_url());
    let deployer: Address = ANVIL_OWNER.parse().unwrap();
    let nonce = provider.get_transaction_count(deployer).await.unwrap();
    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    let message = Applier::connect(
        &cfg,
        &cfg.file_rpc(),
        &signer,
        apply::Options {
            upgrades: vec![
                apply::Upgrade::HandleEscrow,
                apply::Upgrade::NotaryService,
                apply::Upgrade::HandleEscrow,
            ],
            ..Default::default()
        },
    )
    .await
    .expect("apply connects")
    .run(&applied.path)
    .await
    .expect_err("the escrow is named twice")
    .to_string();
    assert!(
        message.contains("--upgrade names handle-escrow twice"),
        "got: {message}"
    );
    assert_eq!(
        provider.get_transaction_count(deployer).await.unwrap(),
        nonce
    );
}

/// A proxy whose running implementation predates a getter the wiring reads
/// — eden's IdentityNames, deployed before `proofVerifier()` existed — is
/// converged by the SAME run that upgrades it: the upgrade lands inside the
/// component's step, ahead of the read, so `apply --upgrade identity-registry`
/// finishes instead of aborting at `proofVerifier read failed`. Without the
/// upgrade apply still stops there, and plan says which flag lifts it.
///
/// The stale implementation is stood in for by the Notary Service's: the
/// same UUPS + Ownable2Step storage, so the owner survives the swap and can
/// upgrade back, and no `proofVerifier()` selector, so the read reverts.
#[tokio::test]
async fn apply_upgrades_a_proxy_before_reading_through_it() {
    let applied = Applied::fresh().await;

    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let proof_verifier: Address = cfg.contracts.ceremony_proof_verifier.get().unwrap();
    let identity_registry: Address = cfg.contracts.identity_registry.get().unwrap();

    let owned = applied
        .stand_in(identity_registry, "NotaryService", "proofVerifier()")
        .await;
    assert!(
        IdentityRegistry::new(identity_registry, &owned)
            .proofVerifier()
            .call()
            .await
            .is_err(),
        "the stand-in must not answer proofVerifier()"
    );

    // Plan warns and names the flag that lets apply through.
    let stale = Plan::build(&cfg, &cfg.file_rpc())
        .await
        .expect("plan on the stale implementation");
    let item = stale
        .items
        .iter()
        .find(|i| i.component == "identity_registry.proof_verifier")
        .expect("the wiring item is planned");
    assert_eq!(item.status, Status::Warn);
    assert!(
        item.detail.contains("--upgrade identity-registry"),
        "got: {}",
        item.detail
    );

    // Without the upgrade, apply stops at that read.
    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    let err = Applier::connect(&cfg, &cfg.file_rpc(), &signer, apply::Options::default())
        .await
        .expect("apply connects")
        .run(&applied.path)
        .await
        .expect_err("the stale getter aborts a plain apply")
        .to_string();
    assert!(err.contains("proofVerifier read failed"), "got: {err}");

    // With it, the same run upgrades first and converges the rest.
    let upgraded = apply_with(
        &applied.path,
        apply::Options {
            upgrades: vec!["identity-registry".parse().unwrap()],
            ..Default::default()
        },
    )
    .await;
    assert_eq!(upgraded.upgraded.len(), 1);
    assert!(upgraded.deployed.is_empty());
    assert_eq!(
        IdentityRegistry::new(identity_registry, &owned)
            .proofVerifier()
            .call()
            .await
            .unwrap(),
        proof_verifier,
        "the binding to the proof verifier survives the round trip"
    );
    let settled = Plan::build(&cfg, &cfg.file_rpc())
        .await
        .expect("plan after the upgrade");
    assert_eq!(
        settled.status_of("identity_registry.proof_verifier"),
        Some(Status::Ok)
    );
}

/// The registry's `quoteBindFor` calls the Proof Verifier's `quoteFor`, so
/// one `apply --upgrade identity-registry,proof-verifier` must upgrade the
/// Proof Verifier first, whatever order the flag lists them in: apply runs
/// each upgrade inside its component's step, and the Proof Verifier's step
/// precedes the registry's. The running Proof Verifier is stood in for by
/// the Notary Service's implementation, which has no `quoteFor`.
#[tokio::test]
async fn apply_upgrades_the_proof_verifier_before_the_registry_that_quotes_through_it() {
    let applied = Applied::fresh().await;

    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let proof_verifier: Address = cfg.contracts.ceremony_proof_verifier.get().unwrap();
    let identity_registry: Address = cfg.contracts.identity_registry.get().unwrap();

    let owned = applied
        .stand_in(proof_verifier, "NotaryService", "quoteFor()")
        .await;
    let registry = IdentityRegistry::new(identity_registry, &owned);
    let platform_id = platforms::platform_id(platforms::GITHUB.key);
    assert!(
        registry
            .quoteBindFor(platform_id, LAUNCH_VERIFIER_VERSION, Bytes::new())
            .call()
            .await
            .is_err(),
        "the stand-in must not answer quoteFor()"
    );

    let upgraded = apply_with(
        &applied.path,
        apply::Options {
            upgrades: vec![
                "identity-registry".parse().unwrap(),
                "proof-verifier".parse().unwrap(),
            ],
            ..Default::default()
        },
    )
    .await;
    let contracts: Vec<&str> = upgraded
        .upgraded
        .iter()
        .map(|line| line.split(" -> ").next().unwrap())
        .collect();
    assert_eq!(contracts, ["CeremonyProofVerifier", "IdentityRegistry"]);
    assert_eq!(
        registry
            .quoteBindFor(platform_id, LAUNCH_VERIFIER_VERSION, Bytes::new())
            .call()
            .await
            .unwrap(),
        registry
            .quoteBind(platform_id, LAUNCH_VERIFIER_VERSION)
            .call()
            .await
            .unwrap(),
        "a payload the transaction never verified is quoted at the full price"
    );
}

/// The network-invariance proof: run the SAME pre-filled declarative apply
/// against two completely separate bare anvils (both without even the
/// CREATE2 deployer) and assert both chains end up with code at the SAME
/// declared canonical addresses. Integration tests can therefore use
/// identical config data regardless of which chain they run on.
#[tokio::test]
async fn fresh_apply_addresses_are_network_invariant() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut instances = Vec::new();
    for index in 0..2u8 {
        let anvil = spawn_bare_anvil();
        let sub = dir.path().join(format!("chain{index}"));
        std::fs::create_dir_all(&sub).expect("subdir");
        let path = prefilled_network_file(&sub, &anvil.endpoint());
        declare_splitter(&path, TREASURY, 3_000, SPLITTER_FEE_WEI);
        apply_with(
            &path,
            apply::Options {
                confirm_fresh_deploy: true,
                fund: true,
                ..Default::default()
            },
        )
        .await;
        instances.push((anvil, path));
    }

    for (anvil, path) in &instances {
        let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
        let cfg = NetworkConfig::load(path).expect("config loads");
        assert_declared_and_present(&provider, &cfg).await;
    }

    // Same declarations, so the same addresses — the whole cross-network
    // guarantee, checked rather than asserted in a comment.
    let first = NetworkConfig::load(&instances[0].1).unwrap();
    let second = NetworkConfig::load(&instances[1].1).unwrap();
    for c in names::CANONICAL_CONTRACTS {
        assert_eq!(
            first.contracts.declared(c.key),
            second.contracts.declared(c.key),
            "{} diverged between chains",
            c.key
        );
    }
}

/// The Platform Verifiers, end to end on a virgin chain: one apply deploys
/// the two ceremony circuits' Honk verifiers from the embedded artifacts,
/// deploys a Platform Verifier per platform pinned to the right one — by
/// address AND by the code hash the chain reports — registers each into
/// the Supported Version Set, and leaves the identity registry resolving
/// and quoting for all three.
#[tokio::test]
async fn platform_verifiers_deploy_wire_and_register() {
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = prefilled_network_file(dir.path(), &anvil.endpoint());
    let before = std::fs::read(&path).expect("read config");
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());

    let fresh = apply_with(
        &path,
        apply::Options {
            confirm_fresh_deploy: true,
            ..Default::default()
        },
    )
    .await;

    let cfg = NetworkConfig::load(&path).expect("config loads");
    assert_declared_and_present(&provider, &cfg).await;

    // The circuit verifiers are the only circuit components apply deploys:
    // bb's optimized verifier links nothing.
    let circuit_components: Vec<&str> = fresh
        .deployed
        .iter()
        .filter_map(|(component, _)| component.strip_prefix("circuits."))
        .collect();
    assert_eq!(
        circuit_components.len(),
        platforms::circuits().len(),
        "{:?}",
        fresh.deployed
    );

    // Both circuit verifiers are real Honk verifiers at their CREATE3
    // addresses, over DIFFERENT circuits. A bb verifier has no getter for
    // its verification key; the one thing it says about itself is the logN
    // a wrong-length proof comes back with, so that is what separates a
    // real verifier from a contract that merely has code.
    let mut log_n = Vec::new();
    for circuit in platforms::circuits() {
        let address = circuit.verifier_address();
        let code = provider.get_code_at(address).await.unwrap();
        assert!(
            !code.is_empty(),
            "the {} circuit verifier has no code at {address:#x}",
            circuit.name()
        );
        // EIP-170: anvil runs the default limit, so a verifier over it
        // could not have been deployed — this passing IS the size proof.
        assert!(
            code.len() <= 24_576,
            "the {} circuit verifier is {} bytes, over EIP-170",
            circuit.name(),
            code.len()
        );
        let reported = honk_log_n(&provider, address).await;
        assert!(reported > 0, "{} reports no circuit size", circuit.name());
        log_n.push(reported);
    }
    assert_ne!(
        log_n[0], log_n[1],
        "both platforms would verify under one circuit"
    );

    let notary_service: Address = cfg.contracts.notary_service.get().unwrap();
    let proof_verifier: Address = cfg.contracts.ceremony_proof_verifier.get().unwrap();
    let identity_registry: Address = cfg.contracts.identity_registry.get().unwrap();

    let version_set = CeremonyProofVerifier::new(proof_verifier, &provider);
    let registry = IdentityRegistry::new(identity_registry, &provider);

    for platform in platforms::LAUNCH {
        let platform_id = platforms::platform_id(platform.key);
        let proxy: Address = cfg.contracts.address(platform.contracts_key).unwrap();
        let verifier = PlatformVerifierBase::new(proxy, &provider);

        // It answers for its own platform, and pins the verifier of the
        // circuit its proofs are made under — nonzero, at the address the
        // circuits pin derives, with the code hash the CHAIN reports.
        assert_eq!(
            IPlatformVerifier::new(proxy, &provider)
                .platformId()
                .call()
                .await
                .unwrap(),
            platform_id,
            "{} serves the wrong platform",
            platform.label
        );
        let circuit = platform.circuit().verifier_address();
        let wired = verifier.honkVerifier().call().await.unwrap();
        assert_ne!(wired, Address::ZERO, "{} pins nothing", platform.label);
        assert_eq!(wired, circuit, "{} pins the wrong circuit", platform.label);
        assert_eq!(
            verifier.circuitCodehash().call().await.unwrap(),
            keccak256(provider.get_code_at(wired).await.unwrap()),
            "{} pins a hash the chain does not hold",
            platform.label
        );

        if platform.verifier.notarizes() {
            assert_eq!(
                verifier.notaryService().call().await.unwrap(),
                notary_service
            );
        } else {
            // A profile that notarizes nothing holds no Notary Service.
            assert_eq!(
                verifier.notaryService().call().await.unwrap(),
                Address::ZERO
            );
        }
        if platform.jwt_roots.is_some() {
            // Each OIDC verifier reads its own platform's root list.
            assert_eq!(
                GooglePlatformVerifier::new(proxy, &provider)
                    .jwtRoots()
                    .call()
                    .await
                    .unwrap(),
                cfg.contracts.jwt_roots_of(platform).unwrap()
            );
        }

        // Registered, so the platform can verify and the resolvers answer.
        assert_eq!(
            version_set
                .verifierOf(platform_id, LAUNCH_VERIFIER_VERSION)
                .call()
                .await
                .unwrap(),
            proxy
        );
        assert!(version_set
            .verifiesPlatform(platform_id)
            .call()
            .await
            .unwrap());
        assert!(registry
            .acceptsBindings(platform_id)
            .call()
            .await
            .expect("a launch platform is known"));

        // One Notary Fee per attestation the profile requires, quoted end
        // to end through the identity registry.
        let expected_quote = if platform.verifier.notarizes() {
            U256::from(NOTARY_FEE_WEI) * U256::from(2)
        } else {
            U256::ZERO
        };
        assert_eq!(
            registry
                .quoteBind(platform_id, LAUNCH_VERIFIER_VERSION)
                .call()
                .await
                .unwrap(),
            expected_quote,
            "{} quotes the wrong price",
            platform.label
        );
    }

    // X and GitHub prove the same statement, so they share one deployed
    // verifier rather than paying for two copies of it.
    let x_proxy: Address = cfg.contracts.x_platform_verifier.get().unwrap();
    let github_proxy: Address = cfg.contracts.github_platform_verifier.get().unwrap();
    let google_proxy: Address = cfg.contracts.google_platform_verifier.get().unwrap();
    let mut pinned = Vec::new();
    for proxy in [x_proxy, github_proxy, google_proxy] {
        pinned.push(
            PlatformVerifierBase::new(proxy, &provider)
                .honkVerifier()
                .call()
                .await
                .unwrap(),
        );
    }
    assert_eq!(pinned[0], pinned[1], "X and GitHub pin different copies");
    assert_ne!(pinned[0], pinned[2], "Google shares X's circuit");

    // A second apply deploys and configures nothing more: the Platform
    // Verifiers already use verifiers with the vendored code.
    let again = apply_with(&path, apply::Options::default()).await;
    assert!(again.deployed.is_empty(), "{:?}", again.deployed);
    assert!(again.configured.is_empty(), "{:?}", again.configured);
    let settled = Plan::build(&cfg, &cfg.file_rpc())
        .await
        .expect("plan after apply");
    assert!(
        !settled.has_deploys(),
        "the settled plan still wants deploys:\n{}",
        settled.render()
    );
    for circuit in platforms::circuits() {
        assert_eq!(
            settled.status_of(&format!("circuits.{}", circuit.name())),
            Some(Status::Ok)
        );
    }
    for platform in platforms::LAUNCH {
        assert_eq!(
            settled.status_of(&format!("ceremony.{}.registration", platform.key)),
            Some(Status::Ok)
        );
        assert_eq!(
            settled
                .status_of(&format!("contracts.{}.trust_roots", platform.contracts_key)),
            Some(Status::Ok)
        );
        let jwt_roots_line =
            settled.status_of(&format!("contracts.{}.jwt_roots", platform.contracts_key));
        if platform.jwt_roots.is_some() {
            assert_eq!(jwt_roots_line, Some(Status::Ok));
        } else {
            assert_eq!(
                jwt_roots_line, None,
                "{} reads no root list",
                platform.label
            );
        }
    }

    // Every verifier upgrades, and its trust roots survive.
    let upgrades = upgrades_of_a_file_without_a_splitter();
    let requested = upgrades.len();
    let upgraded = apply_with(
        &path,
        apply::Options {
            upgrades,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(upgraded.upgraded.len(), requested);
    for platform in platforms::LAUNCH {
        let proxy: Address = cfg.contracts.address(platform.contracts_key).unwrap();
        let circuit = platform.circuit().verifier_address();
        assert_eq!(
            PlatformVerifierBase::new(proxy, &provider)
                .honkVerifier()
                .call()
                .await
                .unwrap(),
            circuit
        );
    }

    assert_eq!(
        before,
        std::fs::read(&path).expect("re-read config"),
        "apply rewrote the network file"
    );
}

/// Moves a fresh deploy's Platform Verifiers off the verifiers it deployed.
trait Rewire {
    /// Each Platform Verifier on its own copy of the vendored verifiers, every
    /// one of them at a plain CREATE address. The verifiers at the release's
    /// names stay where the fresh apply put them.
    async fn wire_onto_copies(
        &self,
        cfg: &NetworkConfig,
    ) -> BTreeMap<&'static str, Address>;
}

impl Rewire for AnvilInstance {
    async fn wire_onto_copies(
        &self,
        cfg: &NetworkConfig,
    ) -> BTreeMap<&'static str, Address> {
        let mut copies = BTreeMap::new();
        for platform in platforms::LAUNCH {
            let copy =
                deploy_verifier_copy(&self.endpoint(), ANVIL_KEY, platform.circuit())
                    .await;
            copies.insert(platform.label, copy);
        }
        // One signer after the copies are in: the deploys above sign with their
        // own nonces.
        let owned = self.owner();
        for platform in platforms::LAUNCH {
            let proxy = cfg.contracts.address(platform.contracts_key).unwrap();
            let verifier = PlatformVerifierBase::new(proxy, &owned);
            let notary = verifier.notaryService().call().await.unwrap();
            verifier
                .setTrustRoots(notary, copies[platform.label])
                .send()
                .await
                .unwrap()
                .get_receipt()
                .await
                .unwrap();
        }
        copies
    }
}

/// What each Platform Verifier's `honkVerifier()` answers, by label.
async fn wired_verifiers<P: Provider>(
    provider: &P,
    cfg: &NetworkConfig,
) -> BTreeMap<&'static str, Address> {
    let mut wired = BTreeMap::new();
    for platform in platforms::LAUNCH {
        let proxy = cfg.contracts.address(platform.contracts_key).unwrap();
        let address = PlatformVerifierBase::new(proxy, provider)
            .honkVerifier()
            .call()
            .await
            .unwrap();
        wired.insert(platform.label, address);
    }
    wired
}

/// A Platform Verifier on a verifier with the vendored code keeps it, under
/// whatever name it was deployed, X and GitHub each on a copy of their own:
/// a circuits release that rebuilds the same verifiers finds nothing at its
/// new names and still deploys and rotates nothing. The release is stood in
/// for by clearing the code at the release's names.
#[tokio::test]
async fn platform_verifiers_keep_a_verifier_with_the_vendored_code_under_any_name() {
    let applied = Applied::fresh().await;

    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let provider = ProviderBuilder::new().connect_http(applied.anvil.endpoint_url());
    let copies = applied.anvil.wire_onto_copies(&cfg).await;
    assert_ne!(copies[platforms::X.label], copies[platforms::GITHUB.label]);
    for circuit in platforms::circuits() {
        provider
            .anvil_set_code(circuit.verifier_address(), Bytes::new())
            .await
            .expect("anvil_setCode");
    }

    let plan = Plan::build(&cfg, &cfg.file_rpc())
        .await
        .expect("plan reads the copies");
    assert!(!plan.has_deploys(), "{}", plan.render());
    for circuit in platforms::circuits() {
        assert_eq!(
            plan.status_of(&format!("circuits.{}", circuit.name())),
            Some(Status::Ok),
            "{}",
            plan.render()
        );
    }
    for platform in platforms::LAUNCH {
        assert_eq!(
            plan.status_of(&format!("{}.trust_roots", platform.component())),
            Some(Status::Ok),
            "{}",
            plan.render()
        );
    }

    // While the endpoint cannot say which verifier is in use, neither run
    // takes it for none.
    let unavailable = SkewedRpc::start(
        applied.anvil.endpoint_url(),
        Skew::CallUnavailable(PlatformVerifierBase::honkVerifierCall::SELECTOR.into()),
    )
    .await;
    let rpc = cfg.override_rpc(unavailable.endpoint());
    let deployer: Address = ANVIL_OWNER.parse().unwrap();
    let nonce = provider.get_transaction_count(deployer).await.unwrap();
    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    let apply = Applier::connect(&cfg, &rpc, &signer, apply::Options::default())
        .await
        .expect("apply connects")
        .run(&applied.path)
        .await
        .expect_err("apply cannot read the verifier in use");
    let plan = Plan::build(&cfg, &rpc)
        .await
        .expect_err("plan cannot read the verifier in use");
    for error in [apply, plan] {
        let text = format!("{error:#}");
        assert!(text.contains("honkVerifier read failed"), "{text}");
        assert!(text.contains("backend unavailable"), "{text}");
    }
    assert_eq!(
        provider.get_transaction_count(deployer).await.unwrap(),
        nonce
    );

    let kept = apply_with(&applied.path, apply::Options::default()).await;
    assert!(kept.deployed.is_empty(), "{:?}", kept.deployed);
    assert!(kept.configured.is_empty(), "{:?}", kept.configured);
    assert_eq!(wired_verifiers(&provider, &cfg).await, copies);
    for circuit in platforms::circuits() {
        assert!(
            provider
                .get_code_at(circuit.verifier_address())
                .await
                .unwrap()
                .is_empty(),
            "{} was deployed under its release name",
            circuit.name()
        );
    }
}

/// A Platform Verifier whose verifier no longer holds the vendored code is
/// rotated onto the verifier at the release's name with `setTrustRoots`,
/// and the proxy and its registration stay. Swapping the code under the
/// copies stands in for verifiers of another circuits release.
#[tokio::test]
async fn platform_verifiers_off_the_vendored_code_rotate_onto_the_release_verifier() {
    let applied = Applied::fresh().await;

    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let provider = ProviderBuilder::new().connect_http(applied.anvil.endpoint_url());
    for copy in applied.anvil.wire_onto_copies(&cfg).await.into_values() {
        provider
            .anvil_set_code(copy, Bytes::from(vec![0x00]))
            .await
            .expect("anvil_setCode");
    }

    let drifted = Plan::build(&cfg, &cfg.file_rpc())
        .await
        .expect("plan sees the foreign code");
    assert!(!drifted.has_deploys(), "{}", drifted.render());
    for platform in platforms::LAUNCH {
        assert_eq!(
            drifted.status_of(&format!("{}.trust_roots", platform.component())),
            Some(Status::Configure),
            "{}",
            drifted.render()
        );
    }

    let repaired = apply_with(&applied.path, apply::Options::default()).await;
    assert!(repaired.deployed.is_empty(), "{:?}", repaired.deployed);
    let release: BTreeMap<_, _> = platforms::LAUNCH
        .iter()
        .map(|platform| (platform.label, platform.circuit().verifier_address()))
        .collect();
    assert_eq!(wired_verifiers(&provider, &cfg).await, release);
    let x_proxy: Address = cfg.contracts.x_platform_verifier.get().unwrap();
    assert_eq!(
        CeremonyProofVerifier::new(
            cfg.contracts.ceremony_proof_verifier.get().unwrap(),
            &provider
        )
        .verifierOf(
            platforms::platform_id(platforms::X.key),
            LAUNCH_VERIFIER_VERSION
        )
        .call()
        .await
        .unwrap(),
        x_proxy
    );
}

/// A canonical circuit verifier whose code is not the one the Platform
/// Verifier implementation pins cannot be rotated onto: plan warns, and
/// apply stops before `setTrustRoots`, naming the `--upgrade` that ships
/// an implementation pinning it. The test swaps the code under the
/// canonical address, as a circuits release would move it, and under the
/// copy the Platform Verifiers use, so none holds the vendored code.
#[tokio::test]
async fn apply_refuses_a_rotation_onto_code_the_implementation_does_not_pin() {
    let applied = Applied::fresh().await;

    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let provider = ProviderBuilder::new().connect_http(applied.anvil.endpoint_url());
    let notary_service: Address = cfg.contracts.notary_service.get().unwrap();
    let x_proxy: Address = cfg.contracts.x_platform_verifier.get().unwrap();
    let pinned = platforms::X.circuit().verifier_address();

    let copy = deploy_verifier_copy(
        &applied.anvil.endpoint(),
        ANVIL_KEY,
        platforms::X.circuit(),
    )
    .await;
    let owned = applied.anvil.owner();
    for proxy in [
        x_proxy,
        cfg.contracts.github_platform_verifier.get().unwrap(),
    ] {
        PlatformVerifierBase::new(proxy, &owned)
            .setTrustRoots(notary_service, copy)
            .send()
            .await
            .unwrap()
            .get_receipt()
            .await
            .unwrap();
    }
    for address in [pinned, copy] {
        provider
            .anvil_set_code(address, Bytes::from(vec![0x00]))
            .await
            .expect("anvil_setCode");
    }

    let drifted = Plan::build(&cfg, &cfg.file_rpc())
        .await
        .expect("plan sees the foreign code");
    assert_eq!(
        drifted.status_of("circuits.bearer-link"),
        Some(Status::Warn)
    );

    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    let err = Applier::connect(&cfg, &cfg.file_rpc(), &signer, apply::Options::default())
        .await
        .expect("apply connects")
        .run(&applied.path)
        .await
        .expect_err("apply cannot rotate onto code the implementation refuses");
    let message = format!("{err:#}");
    assert!(
        message.contains("--upgrade x-platform-verifier"),
        "got: {message}"
    );
    assert_eq!(
        PlatformVerifierBase::new(x_proxy, &provider)
            .honkVerifier()
            .call()
            .await
            .unwrap(),
        copy,
        "the trust roots moved anyway"
    );
}

/// The storage slot `HandleEscrow` keeps its identity registry in: one past
/// the root of its ERC-7201 namespace, where `held` sits.
fn escrow_registry_slot() -> U256 {
    let namespace = U256::from_be_bytes(keccak256(b"libid.storage.HandleEscrow").0);
    let root =
        U256::from_be_bytes(keccak256((namespace - U256::from(1)).to_be_bytes::<32>()).0)
            & !U256::from(0xff);
    root + U256::from(1)
}

/// The handle escrow on a virgin chain: one apply deploys IdentityRegistry
/// and then the escrow initialized with it, the escrow holds a deposit for a
/// handle nobody has bound, and a second apply sends nothing.
#[tokio::test]
async fn the_handle_escrow_resolves_through_the_identity_registry_beside_it() {
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = prefilled_network_file(dir.path(), &anvil.endpoint());
    let fresh = apply_with(
        &path,
        apply::Options {
            confirm_fresh_deploy: true,
            ..Default::default()
        },
    )
    .await;

    let cfg = NetworkConfig::load(&path).expect("config loads");
    let identity_registry: Address = cfg.contracts.identity_registry.get().unwrap();
    let handle_escrow: Address = cfg.contracts.handle_escrow.get().unwrap();

    // The escrow's initializer reads the registry, so the registry lands
    // first.
    let position = |component: &str| {
        fresh
            .deployed
            .iter()
            .position(|(c, _)| c == component)
            .unwrap_or_else(|| panic!("{component} not deployed: {:?}", fresh.deployed))
    };
    assert!(
        position("contracts.identity_registry") < position("contracts.handle_escrow")
    );

    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    let escrow = HandleEscrow::new(handle_escrow, &provider);
    assert_eq!(escrow.registry().call().await.unwrap(), identity_registry);
    // The deployer owns it, as it owns every proxy in the stack.
    assert_eq!(
        escrow.owner().call().await.unwrap(),
        ANVIL_OWNER.parse::<Address>().unwrap()
    );

    // A deposit for a handle nobody holds, on a platform that can bind one,
    // is held: both answers come from the IdentityRegistry beside it.
    let registry = IdentityRegistry::new(identity_registry, &provider);
    let x = platforms::platform_id(platforms::X.key);
    assert!(registry.acceptsBindings(x).call().await.unwrap());
    // A platform no ceremony profile names is refused, not reported idle.
    assert!(registry
        .acceptsBindings(platforms::platform_id("discord"))
        .call()
        .await
        .is_err());
    let node = registry
        .handleNodeOf(x, "alice".into())
        .call()
        .await
        .unwrap();
    let native = escrow.NATIVE().call().await.unwrap();
    let key: PrivateKeySigner = ANVIL_KEY.parse().unwrap();
    let sender = key.address();
    let owned = ProviderBuilder::new()
        .wallet(EthereumWallet::from(key))
        .connect_http(anvil.endpoint_url());
    HandleEscrow::new(handle_escrow, &owned)
        .depositToHandle(x, "alice".into(), native, U256::from(1))
        .value(U256::from(1))
        .send()
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    assert_eq!(
        escrow.escrowed(node, native).call().await.unwrap(),
        U256::from(1)
    );
    assert_eq!(
        escrow
            .contribution(node, native, sender)
            .call()
            .await
            .unwrap()
            .amount,
        U256::from(1)
    );

    // A second apply deploys and configures nothing, and the deposit stays.
    let again = apply_with(&path, apply::Options::default()).await;
    assert!(again.deployed.is_empty(), "{:?}", again.deployed);
    assert!(again.configured.is_empty(), "{:?}", again.configured);
    let settled = Plan::build(&cfg, &cfg.file_rpc())
        .await
        .expect("plan after apply");
    assert!(!settled.has_deploys(), "{}", settled.render());
    assert_eq!(
        settled.status_of("contracts.handle_escrow"),
        Some(Status::Ok)
    );
    assert_eq!(
        settled.status_of("handle_escrow.registry"),
        Some(Status::Ok)
    );
    assert_eq!(
        escrow.escrowed(node, native).call().await.unwrap(),
        U256::from(1)
    );
}

/// An escrow that resolves through anything but the declared IdentityRegistry
/// is a finding apply cannot repair, because the escrow has no setter: plan
/// warns, and apply stops at the escrow. No call the escrow exposes makes
/// the mismatch, so the test writes it into the escrow's storage.
#[tokio::test]
async fn apply_stops_at_an_escrow_bound_to_another_identity_registry() {
    let applied = Applied::fresh().await;

    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let identity_registry: Address = cfg.contracts.identity_registry.get().unwrap();
    let handle_escrow: Address = cfg.contracts.handle_escrow.get().unwrap();
    let provider = ProviderBuilder::new().connect_http(applied.anvil.endpoint_url());

    // The slot really is the one `registry()` reads, or this proves nothing.
    let slot = escrow_registry_slot();
    assert_eq!(
        provider.get_storage_at(handle_escrow, slot).await.unwrap(),
        U256::from_be_slice(identity_registry.as_slice())
    );
    let elsewhere = Address::repeat_byte(0x99);
    provider
        .anvil_set_storage_at(
            handle_escrow,
            slot,
            B256::left_padding_from(elsewhere.as_slice()),
        )
        .await
        .expect("anvil_setStorageAt");
    assert_eq!(
        HandleEscrow::new(handle_escrow, &provider)
            .registry()
            .call()
            .await
            .unwrap(),
        elsewhere
    );

    let drifted = Plan::build(&cfg, &cfg.file_rpc())
        .await
        .expect("plan sees the escrow's registry");
    assert_eq!(
        drifted.status_of("handle_escrow.registry"),
        Some(Status::Warn)
    );

    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    let err = Applier::connect(&cfg, &cfg.file_rpc(), &signer, apply::Options::default())
        .await
        .expect("apply connects")
        .run(&applied.path)
        .await
        .expect_err("apply cannot rebind the escrow")
        .to_string();
    assert!(err.contains("resolves through"), "got: {err}");
    assert!(err.contains(&format!("{elsewhere:#x}")), "got: {err}");
}

/// The committed local-dev file is not just parseable: UNMODIFIED, it
/// converges a real anvil the file does not name, signing with the
/// deployer spec it carries. Its `rpc_url` is the compose service name,
/// which does not resolve here; `--rpc-url` is the way in from outside that
/// network, and the file stays byte-identical through the apply.
#[tokio::test]
async fn the_committed_local_dev_file_converges_an_anvil_through_rpc_url() {
    let anvil = spawn_anvil();
    let path = committed_local_dev();
    let before = std::fs::read(&path).expect("networks/local-dev.toml readable");

    let cfg = NetworkConfig::load(&path).expect("local-dev loads");
    assert_eq!(
        cfg.network.rpc_url(),
        Some("http://anvil:8545"),
        "the committed file names the compose service, not this anvil"
    );
    let rpc = cfg.override_rpc(&anvil.endpoint());
    assert_eq!(
        rpc.describe(),
        format!(
            "{} (--rpc-url; network.rpc_url names http://anvil:8545)",
            anvil.endpoint()
        )
    );

    // The signer spec in the file is what apply uses by default — no
    // --signer, no AWS.
    let signer = SignerSource::from_spec(&cfg.aws.kms_deployer).expect("signer spec");
    assert_eq!(signer.describe(), "local private key");
    Applier::connect(
        &cfg,
        &rpc,
        &signer,
        apply::Options {
            confirm_fresh_deploy: true,
            ..Default::default()
        },
    )
    .await
    .expect("apply connects")
    .run(&path)
    .await
    .expect("local-dev converges");

    assert_eq!(
        std::fs::read(&path).expect("readable after apply"),
        before,
        "apply rewrote the committed file"
    );

    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    assert_declared_and_present(&provider, &cfg).await;

    // The roles the file separates stay separate on chain: the notary
    // signer is anvil #1, the owner is anvil #0.
    let notary_service: Address = cfg.contracts.notary_service.get().unwrap();
    let service = NotaryService::new(notary_service, &provider);
    assert!(service
        .isTrustedNotary(ANVIL_NOTARY.parse().unwrap())
        .call()
        .await
        .unwrap());
    assert!(!service
        .isTrustedNotary(ANVIL_OWNER.parse().unwrap())
        .call()
        .await
        .unwrap());
    assert_eq!(
        service.fee().call().await.unwrap(),
        U256::from(NOTARY_FEE_WEI),
        "the local fee must stay non-zero so a wrong-value client fails here"
    );
    assert_eq!(
        LibidFactory::new(cfg.contracts.factory.get().unwrap(), &provider)
            .owner()
            .call()
            .await
            .unwrap(),
        ANVIL_OWNER.parse::<Address>().unwrap()
    );

    // The splitter holds the file's settings and pays the registry_fees
    // Safe, which apply created on the Safe contracts it installed.
    let splitter = cfg.splitter().unwrap().expect("local-dev declares one");
    let on_chain = splitter
        .on_chain(&provider, BlockId::latest())
        .await
        .unwrap();
    assert_eq!(on_chain.settings, splitter.settings);
    assert_eq!(on_chain.owner, ANVIL_OWNER.parse::<Address>().unwrap());
    let registry_fees = cfg
        .safes
        .get("registry_fees")
        .unwrap()
        .address
        .get()
        .unwrap();
    assert_eq!(splitter.settings.treasury, registry_fees);
    assert_eq!(
        safe_owners(&provider, registry_fees).await,
        (vec![ANVIL_OWNER.parse().unwrap()], U256::from(1))
    );
}

/// `--rpc-url` moves the transport and nothing else. The file names an
/// endpoint nothing listens on; through the override everything lands at
/// the addresses the file declares — `predict_address(factory, name)`, the
/// same CREATE3 salts as any other network — the file still names its dead
/// endpoint afterwards, and a second apply through the override is a
/// no-op.
#[tokio::test]
async fn rpc_override_moves_only_the_transport() {
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let dead = closed_endpoint();
    let path = prefilled_network_file(dir.path(), &dead);
    let before = std::fs::read(&path).unwrap();
    let cfg = NetworkConfig::load(&path).expect("config loads");

    // The file's own endpoint really is unusable, or this proves nothing.
    Plan::build(&cfg, &cfg.file_rpc())
        .await
        .expect_err("nothing listens where the file points");

    let rpc = cfg.override_rpc(&anvil.endpoint());
    let signer = SignerSource::from_spec(ANVIL_KEY).unwrap();
    let opts = apply::Options {
        confirm_fresh_deploy: true,
        ..Default::default()
    };
    let summary = Applier::connect(&cfg, &rpc, &signer, opts)
        .await
        .expect("apply connects")
        .run(&path)
        .await
        .expect("apply converges through the override");

    // Every canonical component deployed, at exactly the file's address.
    let factory = factory_address();
    for (c, declared) in cfg.contracts.canonical() {
        let landed = summary
            .deployed
            .iter()
            .find(|(component, _)| component == &format!("contracts.{}", c.key))
            .unwrap_or_else(|| panic!("{} was not deployed", c.key))
            .1;
        assert_eq!(landed, declared, "{} moved off its declared address", c.key);
        assert_eq!(landed, predict_address(factory, c.name));
    }
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    assert_declared_and_present(&provider, &cfg).await;
    for circuit in platforms::circuits() {
        let addr = circuit.verifier_address();
        assert!(
            !provider.get_code_at(addr).await.unwrap().is_empty(),
            "{} has no code at its CREATE3 address {addr:#x}",
            circuit.name()
        );
    }

    // The file is untouched and still names the dead endpoint; the
    // override lived only in the invocation.
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(
        NetworkConfig::load(&path).unwrap().network.rpc_url(),
        Some(dead.as_str())
    );

    let settled = Plan::build(&cfg, &rpc)
        .await
        .expect("plan through the override");
    assert_eq!(settled.rpc_origin, rpc.origin());
    assert!(!settled.has_deploys(), "{}", settled.render());
    let again = Applier::connect(&cfg, &rpc, &signer, apply::Options::default())
        .await
        .expect("apply connects")
        .run(&path)
        .await
        .expect("second apply through the override");
    assert!(again.deployed.is_empty(), "{:?}", again.deployed);
}

/// A set-but-unusable override is an error, never a fallback: the file
/// names a LIVE anvil, the flag names a dead port, and both plan and apply
/// must fail without touching the live chain.
#[tokio::test]
async fn rpc_override_never_falls_back_to_the_file() {
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = prefilled_network_file(dir.path(), &anvil.endpoint());
    let cfg = NetworkConfig::load(&path).expect("config loads");
    let dead = closed_endpoint();
    let rpc = cfg.override_rpc(&dead);

    let err = Plan::build(&cfg, &rpc)
        .await
        .expect_err("plan must not fall back to the file's endpoint")
        .to_string();
    assert!(err.contains(&dead), "{err}");
    assert!(err.contains("--rpc-url"), "{err}");

    let signer = SignerSource::from_spec(ANVIL_KEY).unwrap();
    let opts = apply::Options {
        confirm_fresh_deploy: true,
        ..Default::default()
    };
    let err = Applier::connect(&cfg, &rpc, &signer, opts)
        .await
        .err()
        .expect("apply must not fall back to the file's endpoint")
        .to_string();
    assert!(err.contains(&dead), "{err}");

    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    assert_eq!(
        provider.get_block_number().await.unwrap(),
        0,
        "something reached the chain the file names"
    );
}

/// A transport error names the endpoint by its origin alone: plan's and
/// apply's errors hold neither the path nor the query of the URL, where a
/// private endpoint carries its key.
#[tokio::test]
async fn a_transport_error_names_the_endpoint_by_its_origin() {
    let origin = closed_endpoint();
    let keyed = format!("{origin}/v2/PATH-MARKER?key=QUERY-MARKER");
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), &origin);
    let cfg = NetworkConfig::load(&path).expect("config loads");
    let rpc = cfg.override_rpc(&keyed);

    let plan = Plan::build(&cfg, &rpc)
        .await
        .expect_err("nothing listens at the endpoint");
    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    let apply = Applier::connect(&cfg, &rpc, &signer, apply::Options::default())
        .await
        .err()
        .expect("nothing listens at the endpoint");
    for error in [plan, apply] {
        let text = format!("{error:#} {error:?}");
        assert!(text.contains(&origin), "{text}");
        assert!(!text.contains("MARKER"), "{text}");
    }
}

/// An endpoint that takes the connection and never answers ends plan and
/// apply with an error. The clock is paused, so the deadline passes at once.
#[tokio::test(start_paused = true)]
async fn an_endpoint_that_never_answers_ends_the_run() {
    let silent = TcpListener::bind("127.0.0.1:0").expect("bind");
    let origin = format!("http://{}", silent.local_addr().expect("addr"));
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), &origin);
    let cfg = NetworkConfig::load(&path).expect("config loads");
    let rpc = cfg.file_rpc();

    let limit = Duration::from_secs(600);
    let plan = timeout(limit, Plan::build(&cfg, &rpc))
        .await
        .expect("plan ends")
        .expect_err("nothing answers at the endpoint");
    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    let options = apply::Options::default();
    let apply = timeout(limit, Applier::connect(&cfg, &rpc, &signer, options))
        .await
        .expect("apply ends")
        .err()
        .expect("nothing answers at the endpoint");
    for error in [plan, apply] {
        let text = format!("{error:#}");
        assert!(text.contains("no answer within 60s"), "{text}");
        assert!(text.contains(&origin), "{text}");
    }
}

/// A JSON-RPC error the endpoint answers, on a success status and an error
/// one, reaches plan's and apply's errors with the endpoint named by its
/// origin, in its message and its data.
#[tokio::test]
async fn a_json_rpc_error_names_the_endpoint_by_its_origin() {
    for status in [StatusCode::OK, StatusCode::FORBIDDEN] {
        let upstream = closed_endpoint().parse().expect("a URL");
        let endpoint = SkewedRpc::start(upstream, Skew::Refuse(status)).await;
        let origin = endpoint.endpoint();
        let keyed = format!("{origin}/v2/PATH-MARKER?key=QUERY-MARKER");
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_network_file(dir.path(), origin);
        let cfg = NetworkConfig::load(&path).expect("config loads");
        let rpc = cfg.override_rpc(&keyed);

        let plan = Plan::build(&cfg, &rpc)
            .await
            .expect_err("the endpoint refuses every call");
        let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
        let apply = Applier::connect(&cfg, &rpc, &signer, apply::Options::default())
            .await
            .err()
            .expect("the endpoint refuses every call");
        for error in [plan, apply] {
            let text = format!("{error:#} {error:?}");
            assert!(text.contains("no route for <path>"), "{status}: {text}");
            assert!(text.contains(origin), "{status}: {text}");
            assert!(!text.contains("MARKER"), "{status}: {text}");
        }
    }
}

/// A chain whose rules lack an instruction or a precompile the contracts use
/// is told so by name, before anything is deployed there.
#[tokio::test]
async fn the_plan_names_what_the_chains_evm_lacks() {
    let new = ["MCOPY", "TSTORE and TLOAD"];
    let old = ["PUSH0", "MODEXP", "BN254 pairing"];
    let always = ["ecrecover", "SHA-256"];
    for (hardfork, lacks, has) in [
        ("cancun", vec![], [&new[..], &old, &always].concat()),
        ("shanghai", new.to_vec(), [&old[..], &always].concat()),
        ("homestead", [&new[..], &old].concat(), always.to_vec()),
    ] {
        let anvil = anvil_builder()
            .args(["--hardfork", hardfork])
            .try_spawn()
            .expect("anvil spawns");
        let dir = tempfile::tempdir().expect("tempdir");
        let path = prefilled_network_file(dir.path(), &anvil.endpoint());
        let cfg = NetworkConfig::load(&path).expect("config loads");
        let plan = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
        let line = plan
            .items
            .iter()
            .find(|item| item.component == "network.evm")
            .expect("the plan has the line");
        let expected = if lacks.is_empty() {
            Status::Ok
        } else {
            Status::Warn
        };
        assert_eq!(line.status, expected, "{hardfork}: {}", line.detail);
        for feature in lacks {
            assert!(line.detail.contains(feature), "{hardfork}: {}", line.detail);
        }
        for feature in has {
            assert!(
                !line.detail.contains(feature),
                "{hardfork}: {}",
                line.detail
            );
        }
    }
}

/// A chain that answers a small call to a precompile and refuses one of the
/// size or the gas that a proof needs is told apart from one that has it.
#[tokio::test]
async fn the_plan_names_a_precompile_too_small_for_a_proof() {
    // Answers as the precompile does up to a length, and fails past it.
    let one_pair = bytes!("3660c010601157600160005260206000f35bfe");
    let small_numbers = bytes!("36606310601157600460005360016000f35bfe");
    let at = Address::with_last_byte;
    let few_gas = ["--hardfork", "cancun", "--gas-limit", "100000"];
    // Its rules lack both precompiles, so what stands at their addresses runs.
    let before_both = ["--hardfork", "homestead"];
    for (args, codes, named) in [
        (&few_gas[..], vec![], vec!["BN254 pairing"]),
        (
            &before_both[..],
            vec![(at(8), one_pair), (at(5), small_numbers)],
            vec!["BN254 pairing", "MODEXP"],
        ),
    ] {
        let anvil = anvil_builder()
            .args(args)
            .try_spawn()
            .expect("anvil spawns");
        let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
        for (address, code) in codes {
            provider
                .anvil_set_code(address, code)
                .await
                .expect("anvil_setCode");
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let path = prefilled_network_file(dir.path(), &anvil.endpoint());
        let cfg = NetworkConfig::load(&path).expect("config loads");
        let plan = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
        let line = plan
            .items
            .iter()
            .find(|item| item.component == "network.evm")
            .expect("the plan has the line");
        assert_eq!(line.status, Status::Warn, "{args:?}: {}", line.detail);
        for feature in named {
            assert!(line.detail.contains(feature), "{args:?}: {}", line.detail);
        }
    }
}

/// The override changes where the calls go, not which chain the file
/// describes: an anvil on another chain id is refused with the file's
/// number, and nothing is sent.
#[tokio::test]
async fn rpc_override_still_enforces_the_declared_chain_id() {
    let other = anvil_builder()
        .args(["--chain-id", "31338"])
        .try_spawn()
        .expect("anvil spawns");
    let dir = tempfile::tempdir().expect("tempdir");
    let path = prefilled_network_file(dir.path(), &closed_endpoint());
    let cfg = NetworkConfig::load(&path).expect("config loads");
    assert_eq!(cfg.network.chain_id, 31337);
    let rpc = cfg.override_rpc(&other.endpoint());

    let plan = Plan::build(&cfg, &rpc).await.expect("plan is read-only");
    assert_eq!(plan.chain_id_actual, 31338);
    assert_eq!(plan.status_of("network.chain_id"), Some(Status::Warn));

    let signer = SignerSource::from_spec(ANVIL_KEY).unwrap();
    let opts = apply::Options {
        confirm_fresh_deploy: true,
        ..Default::default()
    };
    let err = Applier::connect(&cfg, &rpc, &signer, opts)
        .await
        .err()
        .expect("apply refuses the wrong chain")
        .to_string();
    assert!(err.contains("chain id mismatch"), "{err}");
    assert!(err.contains("31337") && err.contains("31338"), "{err}");

    let provider = ProviderBuilder::new().connect_http(other.endpoint_url());
    assert_eq!(provider.get_block_number().await.unwrap(), 0);
}

/// The command line a consumer with a bare anvil runs — keeper's CI, a
/// developer on the host — against the committed file, unmodified. Pins the
/// flag name downstream depends on.
#[test]
fn the_cli_applies_the_committed_file_through_rpc_url() {
    let anvil = spawn_anvil();
    let path = committed_local_dev();
    let before = std::fs::read(&path).unwrap();
    let bin = env!("CARGO_BIN_EXE_libid-deploy");

    let apply = Command::new(bin)
        .arg("apply")
        .arg("--network")
        .arg(&path)
        .arg("--rpc-url")
        .arg(anvil.endpoint())
        .args(["--yes", "--confirm-fresh-deploy"])
        .output()
        .expect("libid-deploy runs");
    let stdout = String::from_utf8_lossy(&apply.stdout);
    let stderr = String::from_utf8_lossy(&apply.stderr);
    assert!(apply.status.success(), "apply failed\n{stdout}\n{stderr}");
    assert!(
        stdout.contains("Deployed (all at their declared canonical addresses):"),
        "{stdout}"
    );
    for c in names::CANONICAL_CONTRACTS {
        let addr = predict_address(factory_address(), c.name);
        assert!(
            stdout.contains(&format!("contracts.{} = {addr:#x}", c.key)),
            "{} missing from the summary:\n{stdout}",
            c.key
        );
    }
    assert_eq!(std::fs::read(&path).unwrap(), before);

    let plan = Command::new(bin)
        .arg("plan")
        .arg("--network")
        .arg(&path)
        .arg("--rpc-url")
        .arg(anvil.endpoint())
        .output()
        .expect("libid-deploy runs");
    let stdout = String::from_utf8_lossy(&plan.stdout);
    assert!(plan.status.success(), "{stdout}");
    assert!(
        stdout.starts_with(&format!("Plan for local-dev via {} (", anvil.endpoint())),
        "{stdout}"
    );
    assert!(!stdout.contains("DEPLOY"), "{stdout}");
}

// Anvil accounts #2-#4: the owners a Safe is handed to.
const SAFE_OWNERS: [&str; 3] = [
    "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
    "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
    "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65",
];

/// Where `name`'s Safe of the anvil #0 deployer lands.
fn safe_address(name: &str) -> Address {
    safes::Safe {
        name,
        deployer: ANVIL_OWNER.parse().unwrap(),
    }
    .address()
}

/// Add to the network file at `path` `notary_fees` handed to `owners` under
/// `threshold`, and `registry_fees` left with the deployer alone.
fn declare_safes(path: &Path, owners: &[&str], threshold: u64) {
    let mut body = std::fs::read_to_string(path).expect("read network file");
    let owners = owners
        .iter()
        .map(|o| format!("\"{o}\""))
        .collect::<Vec<_>>()
        .join(", ");
    body.push_str(&format!(
        r#"
[safes.notary_fees]
address = "{notary:#x}"
owners = [{owners}]
threshold = {threshold}

[safes.registry_fees]
address = "{registry:#x}"
owners = ["{ANVIL_OWNER}"]
threshold = 1
"#,
        notary = safe_address("notary_fees"),
        registry = safe_address("registry_fees"),
    ));
    std::fs::write(path, body).expect("write network file");
}

/// The owners and threshold a Safe holds, the owners as a sorted list.
async fn safe_owners<P: Provider>(provider: &P, safe: Address) -> (Vec<Address>, U256) {
    let safe = safes::ISafe::new(safe, provider);
    let mut owners = safe.getOwners().call().await.expect("getOwners");
    owners.sort();
    (
        owners,
        safe.getThreshold().call().await.expect("getThreshold"),
    )
}

/// A Safe's life under apply: on a dev chain, which has no Safe
/// deployment, the Safe v1.4.1 contracts installed first; then created at
/// its predicted address as the deployer's 1-of-1, handed to the declared
/// owners in the same run, left alone by the next run, and — once the
/// owners hold it — reported with the calls they sign, never sent to.
#[tokio::test]
async fn safes_are_created_handed_over_and_then_left_to_their_owners() {
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), &anvil.endpoint());
    declare_safes(&path, &SAFE_OWNERS, 2);
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    let cfg = NetworkConfig::load(&path).expect("config loads");
    let notary_fees = safe_address("notary_fees");
    let registry_fees = safe_address("registry_fees");

    let fresh = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    for contract in safes::SAFE_CONTRACTS {
        assert_eq!(
            fresh.status_of(&format!("safe_contracts.{}", contract.key)),
            Some(Status::Deploy)
        );
    }
    assert_eq!(fresh.status_of("safes.notary_fees"), Some(Status::Deploy));
    assert_eq!(
        fresh.status_of("safes.notary_fees.owners"),
        Some(Status::Deploy)
    );

    // Installed, created at the predicted address and handed over in the
    // same run.
    let summary = apply_with(
        &path,
        apply::Options {
            confirm_fresh_deploy: true,
            ..Default::default()
        },
    )
    .await;
    for contract in safes::SAFE_CONTRACTS {
        assert_eq!(
            contract.codehash_at(&provider).await.unwrap(),
            Some(contract.codehash),
            "{}",
            contract.name
        );
        let component = format!("safe_contracts.{}", contract.key);
        assert!(
            summary
                .deployed
                .contains(&(component.clone(), contract.address)),
            "{component}: {:?}",
            summary.deployed
        );
    }
    for (component, address) in [
        ("safes.notary_fees", notary_fees),
        ("safes.registry_fees", registry_fees),
    ] {
        assert!(
            summary.deployed.contains(&(component.to_string(), address)),
            "{component}: {:?}",
            summary.deployed
        );
    }
    let mut declared: Vec<Address> =
        SAFE_OWNERS.iter().map(|o| o.parse().unwrap()).collect();
    declared.sort();
    assert_eq!(
        safe_owners(&provider, notary_fees).await,
        (declared.clone(), U256::from(2))
    );
    assert_eq!(
        safe_owners(&provider, registry_fees).await,
        (vec![ANVIL_OWNER.parse().unwrap()], U256::from(1))
    );

    // The next run sends nothing to either Safe.
    let deployer: Address = ANVIL_OWNER.parse().unwrap();
    let nonce = provider.get_transaction_count(deployer).await.unwrap();
    let again = apply_with(&path, apply::Options::default()).await;
    assert!(again.deployed.is_empty(), "{:?}", again.deployed);
    assert!(
        !again.configured.iter().any(|c| c.starts_with("safes.")),
        "{:?}",
        again.configured
    );
    assert_eq!(
        provider.get_transaction_count(deployer).await.unwrap(),
        nonce
    );
    let settled = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    assert_eq!(
        settled.status_of("safes.notary_fees.owners"),
        Some(Status::Ok)
    );

    // The owners hold it now: a changed owner list is reported with the
    // calls they sign, and apply sends nothing.
    write_network_file(dir.path(), &anvil.endpoint());
    declare_safes(&path, &SAFE_OWNERS[..2], 1);
    let cfg = NetworkConfig::load(&path).expect("config loads");
    let plan = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    let owners = plan
        .items
        .iter()
        .find(|i| i.component == "safes.notary_fees.owners")
        .expect("the owners line");
    assert_eq!(owners.status, Status::Warn);
    assert!(
        owners
            .detail
            .contains(&format!("1. to {notary_fees:#x} value 0 data 0x")),
        "{}",
        owners.detail
    );
    assert!(owners.detail.contains("2. to "), "{}", owners.detail);
    let nonce = provider.get_transaction_count(deployer).await.unwrap();
    let report = apply_with(&path, apply::Options::default()).await;
    assert!(
        report
            .configured
            .iter()
            .any(|c| c.starts_with("safes.notary_fees NOT converged")),
        "{:?}",
        report.configured
    );
    assert_eq!(
        provider.get_transaction_count(deployer).await.unwrap(),
        nonce
    );
    assert_eq!(
        safe_owners(&provider, notary_fees).await,
        (declared, U256::from(2))
    );
}

// Anvil accounts #3 and #5, two treasuries a splitter is moved between.
const TREASURY: &str = "0x90F79bf6EB2c4f870365E785982E1f101E93b906";
const OTHER_TREASURY: &str = "0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc";
// Anvil account #6, a key the splitter is handed to.
const OTHER_OWNER: &str = "0x976EA74026E726554dB657fA54763abd0C3a0aa9";
// Anvil account #7, the wallet a referred bind binds.
const BINDER: &str = "0x14dC79964da2C08b23698B3D3cc7Ca32193d9955";
/// The fee a bind through the splitter pays in the test files.
const SPLITTER_FEE_WEI: u64 = 3_700_000_000_000_000;
/// The fee a later edit of the test files moves the splitter to.
const OTHER_SPLITTER_FEE_WEI: u64 = 4_000_000_000_000_000;

/// Where the anvil #0 deployer's referral splitter lands.
fn splitter_address() -> Address {
    predict_address(factory_address(), names::REFERRAL_SPLITTER_2)
}

/// Where the anvil #0 deployer's first referral splitter lands.
fn first_splitter_address() -> Address {
    predict_address(factory_address(), names::REFERRAL_SPLITTER)
}

/// Declare in the network file at `path` the referral splitter charging
/// `fee_wei` and paying `treasury` and the referrer `share_bps`.
fn declare_splitter(path: &Path, treasury: &str, share_bps: u16, fee_wei: u64) {
    DeclaredSplitter {
        address: splitter_address(),
        treasury,
        share_bps,
        fee_wei,
    }
    .write(path);
}

/// A referral splitter a test declares in a network file.
struct DeclaredSplitter<'a> {
    /// Its canonical address.
    address: Address,
    /// Where its fees go.
    treasury: &'a str,
    /// The referrer's part of a referred fee, in basis points.
    share_bps: u16,
    /// What a bind through it pays.
    fee_wei: u64,
}

impl DeclaredSplitter<'_> {
    /// Declare it in the network file at `path`.
    fn write(&self, path: &Path) {
        let Self {
            address,
            treasury,
            share_bps,
            fee_wei,
        } = self;
        let body = std::fs::read_to_string(path).expect("read network file");
        let body = body.replacen(
            "[contracts]\n",
            &format!("[contracts]\nreferral_splitter = \"{address:#x}\"\n"),
            1,
        ) + &format!(
            r#"
[referral_splitter]
share_bps = {share_bps}
fee_wei = "{fee_wei}"
treasury = "{treasury}"
"#
        );
        std::fs::write(path, body).expect("write network file");
    }
}

/// Calls sent as any account, on anvil's word that it signed them: how a
/// contract caller, or a key the tests hold no wallet for, acts.
trait Impersonate {
    /// Send `call` to `to` from `from` with `value`, and its receipt once it
    /// succeeded.
    async fn send_as<C: SolCall>(
        &self,
        from: Address,
        to: Address,
        call: C,
        value: U256,
    ) -> TransactionReceipt;

    /// Pay `splitter` `paid` as `stack`'s identity registry pays a bind's
    /// fee, for a bind on X that `referrer` referred. Both splitter versions
    /// take the same `onBindFee`.
    async fn pay_bind_fee(
        &self,
        stack: &Stack,
        splitter: Address,
        referrer: B256,
        paid: U256,
    ) -> TransactionReceipt {
        let x = platforms::platform_id(platforms::X.key);
        self.send_as(
            stack.identity_registry,
            splitter,
            ReferralSplitter::onBindFeeCall {
                binder: BINDER.parse().unwrap(),
                platformId: x,
                handleNode: B256::repeat_byte(0x0b),
                sessionId: B256::repeat_byte(0x5e),
                feeData: (x, referrer).abi_encode_params().into(),
            },
            paid,
        )
        .await
    }
}

impl<P: Provider> Impersonate for P {
    async fn send_as<C: SolCall>(
        &self,
        from: Address,
        to: Address,
        call: C,
        value: U256,
    ) -> TransactionReceipt {
        self.anvil_set_balance(from, Unit::ETHER.wei() + value)
            .await
            .expect("anvil_setBalance");
        self.anvil_impersonate_account(from)
            .await
            .expect("anvil_impersonateAccount");
        let tx = TransactionRequest::default()
            .from(from)
            .to(to)
            .value(value)
            .input(call.abi_encode().into());
        let receipt = self
            .send_transaction(tx)
            .await
            .expect("impersonated send")
            .get_receipt()
            .await
            .expect("receipt");
        self.anvil_stop_impersonating_account(from)
            .await
            .expect("anvil_stopImpersonatingAccount");
        assert!(receipt.status(), "{receipt:?}");
        receipt
    }
}

/// The referral splitter on a virgin chain: one apply deploys it after the
/// escrow it pays through, owned by the identity registry's owner and
/// paying the `registry_fees` Safe, initialized in its proxy's creation so
/// neither the proxy nor its implementation takes `initialize` again. A
/// referred fee, paid as the registry pays it, leaves the share in the
/// escrow for the referrer's handle and the rest in the Safe; a waived fee
/// goes to the Safe whole; the splitter keeps nothing. A second apply sends
/// nothing and the file stays byte-identical.
#[tokio::test]
async fn the_referral_splitter_splits_a_referred_fee_between_the_treasury_and_the_escrow()
{
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), &anvil.endpoint());
    declare_safes(&path, &SAFE_OWNERS, 2);
    let treasury = safe_address("registry_fees");
    declare_splitter(&path, &format!("{treasury:#x}"), 3_000, SPLITTER_FEE_WEI);
    let before = std::fs::read(&path).expect("read config");
    let cfg = NetworkConfig::load(&path).expect("config loads");
    let stack = cfg.contracts.stack().unwrap();
    let splitter = splitter_address();

    let virgin = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    assert_eq!(
        virgin.status_of("contracts.referral_splitter"),
        Some(Status::Deploy)
    );

    let fresh = apply_with(
        &path,
        apply::Options {
            confirm_fresh_deploy: true,
            ..Default::default()
        },
    )
    .await;
    let position = |component: &str| {
        fresh
            .deployed
            .iter()
            .position(|(c, _)| c == component)
            .unwrap_or_else(|| panic!("{component} not deployed: {:?}", fresh.deployed))
    };
    assert!(
        position("contracts.handle_escrow") < position("contracts.referral_splitter")
    );
    assert_eq!(
        fresh.deployed[position("contracts.referral_splitter")].1,
        splitter
    );

    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    let contract = ReferralSplitterV2::new(splitter, &provider);
    let registry = IdentityRegistry::new(stack.identity_registry, &provider);
    assert_eq!(
        contract.REGISTRY().call().await.unwrap(),
        stack.identity_registry
    );
    assert_eq!(contract.ESCROW().call().await.unwrap(), stack.handle_escrow);
    assert_eq!(
        contract.owner().call().await.unwrap(),
        registry.owner().call().await.unwrap()
    );
    assert_eq!(contract.treasury().call().await.unwrap(), treasury);
    assert_eq!(contract.shareBps().call().await.unwrap(), 3_000);
    assert_eq!(
        contract.fee().call().await.unwrap(),
        U256::from(SPLITTER_FEE_WEI)
    );

    // A fee naming a referrer whose handle nobody holds yet.
    let x = platforms::platform_id(platforms::X.key);
    let referrer = registry
        .handleNodeOf(x, "alice".into())
        .call()
        .await
        .unwrap();
    let fee = U256::from(SPLITTER_FEE_WEI);
    let treasury_before = provider.get_balance(treasury).await.unwrap();
    let full = provider
        .pay_bind_fee(&stack, splitter, referrer, fee)
        .await
        .decoded_log::<ReferralSplitterV2::BindFee>()
        .expect("a BindFee log");
    let share = fee * U256::from(3_000) / U256::from(10_000);
    assert_eq!((full.paid, full.share), (fee, share));
    // Outcome 0 is `Paid`: the escrow took the share.
    assert_eq!(full.outcome, 0);
    let waived = provider
        .pay_bind_fee(&stack, splitter, referrer, WAIVED)
        .await
        .decoded_log::<ReferralSplitterV2::BindFee>()
        .expect("a BindFee log");
    assert_eq!((waived.paid, waived.share), (WAIVED, U256::ZERO));
    // Outcome 3 is `Waived`: the treasury took the wei.
    assert_eq!(waived.outcome, 3);

    let escrow = HandleEscrow::new(stack.handle_escrow, &provider);
    let native = escrow.NATIVE().call().await.unwrap();
    assert_eq!(
        escrow.escrowed(referrer, native).call().await.unwrap(),
        share
    );
    assert_eq!(
        escrow
            .contribution(referrer, native, splitter)
            .call()
            .await
            .unwrap()
            .amount,
        share
    );
    assert_eq!(
        provider.get_balance(treasury).await.unwrap() - treasury_before,
        fee - share + WAIVED
    );
    assert_eq!(provider.get_balance(splitter).await.unwrap(), U256::ZERO);

    // Initialized at its deploy: neither the proxy nor its implementation
    // takes `initialize` from anyone.
    let implementation = provider
        .implementation_of(splitter, BlockId::latest())
        .await
        .unwrap();
    assert_eq!(
        ReferralSplitterV2::new(implementation, &provider)
            .REGISTRY()
            .call()
            .await
            .unwrap(),
        stack.identity_registry
    );
    for target in [splitter, implementation] {
        let Err(err) = ReferralSplitterV2::new(target, &provider)
            .initialize(BINDER.parse().unwrap(), BINDER.parse().unwrap(), 0, fee)
            .from(BINDER.parse().unwrap())
            .call()
            .await
        else {
            panic!("initialize at {target:#x} went through");
        };
        assert!(
            err.as_decoded_error::<ReferralSplitterV2::InvalidInitialization>()
                .is_some(),
            "{target:#x}: {err}"
        );
    }

    // The next run sends nothing.
    let deployer: Address = ANVIL_OWNER.parse().unwrap();
    let nonce = provider.get_transaction_count(deployer).await.unwrap();
    let again = apply_with(&path, apply::Options::default()).await;
    assert!(again.deployed.is_empty(), "{:?}", again.deployed);
    assert!(again.configured.is_empty(), "{:?}", again.configured);
    assert_eq!(
        provider.get_transaction_count(deployer).await.unwrap(),
        nonce
    );
    let settled = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    assert!(!settled.has_deploys(), "{}", settled.render());
    for component in [
        "identity_registry.fee_call",
        "contracts.referral_splitter",
        "referral_splitter.wiring",
        "referral_splitter.settings",
    ] {
        assert_eq!(
            settled.status_of(component),
            Some(Status::Ok),
            "{}",
            settled.render()
        );
    }
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

/// The splitter's settings follow the file while the deployer owns it: a
/// new treasury, share and fee are sent and the next apply sends nothing;
/// once another key owns the splitter, apply names the calls that key signs
/// and sends nothing.
#[tokio::test]
async fn the_splitter_settings_follow_the_file_while_the_deployer_owns_it() {
    let applied = Applied::declaring(|path| {
        declare_splitter(path, TREASURY, 3_000, SPLITTER_FEE_WEI);
    })
    .await;
    let provider = ProviderBuilder::new().connect_http(applied.anvil.endpoint_url());
    let splitter = splitter_address();
    let contract = ReferralSplitterV2::new(splitter, &provider);
    let deployer: Address = ANVIL_OWNER.parse().unwrap();

    write_network_file(applied.dir.path(), &applied.anvil.endpoint());
    declare_splitter(&applied.path, OTHER_TREASURY, 2_500, OTHER_SPLITTER_FEE_WEI);
    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let drifted = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    assert_eq!(
        drifted.status_of("referral_splitter.settings"),
        Some(Status::Configure)
    );
    let other_treasury: Address = OTHER_TREASURY.parse().unwrap();
    let converged = apply_with(&applied.path, apply::Options::default()).await;
    assert_eq!(
        converged.configured,
        [format!(
            "referral splitter setTreasury({other_treasury:#x}), setShare(2500), \
             setFee({OTHER_SPLITTER_FEE_WEI})"
        )]
    );
    assert_eq!(contract.treasury().call().await.unwrap(), other_treasury);
    assert_eq!(contract.shareBps().call().await.unwrap(), 2_500);
    assert_eq!(
        contract.fee().call().await.unwrap(),
        U256::from(OTHER_SPLITTER_FEE_WEI)
    );
    let again = apply_with(&applied.path, apply::Options::default()).await;
    assert!(again.configured.is_empty(), "{:?}", again.configured);

    // Handed to another key, which accepts.
    let other_owner: Address = OTHER_OWNER.parse().unwrap();
    provider
        .send_as(
            deployer,
            splitter,
            ReferralSplitterV2::transferOwnershipCall {
                newOwner: other_owner,
            },
            U256::ZERO,
        )
        .await;
    provider
        .send_as(
            other_owner,
            splitter,
            ReferralSplitterV2::acceptOwnershipCall {},
            U256::ZERO,
        )
        .await;
    write_network_file(applied.dir.path(), &applied.anvil.endpoint());
    declare_splitter(&applied.path, OTHER_TREASURY, 2_000, OTHER_SPLITTER_FEE_WEI);
    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let plan = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    let settings = plan
        .items
        .iter()
        .find(|i| i.component == "referral_splitter.settings")
        .expect("the settings line");
    assert_eq!(settings.status, Status::Warn);
    assert!(
        settings
            .detail
            .ends_with(&format!("its owner {other_owner:#x} signs setShare(2000)")),
        "{}",
        settings.detail
    );
    let nonce = provider.get_transaction_count(deployer).await.unwrap();
    let report = apply_with(&applied.path, apply::Options::default()).await;
    assert_eq!(
        report.configured,
        [format!(
            "referral_splitter NOT converged: its owner {other_owner:#x} signs \
             setShare(2000)"
        )]
    );
    assert_eq!(
        provider.get_transaction_count(deployer).await.unwrap(),
        nonce
    );
    assert_eq!(contract.shareBps().call().await.unwrap(), 2_500);
}

/// A network on the first splitter moves to the upgradeable one by
/// declaring its address: apply deploys it beside the first, which keeps
/// its settings, the shares it delivered and its fee intake, so a bind a
/// client still pays through it lands as before. Both splitters take full
/// fees and only the upgradeable one a waived fee.
#[tokio::test]
async fn a_network_moves_from_the_first_splitter_to_the_upgradeable_one() {
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), &anvil.endpoint());
    let first = first_splitter_address();
    DeclaredSplitter {
        address: first,
        treasury: TREASURY,
        share_bps: 3_000,
        fee_wei: SPLITTER_FEE_WEI,
    }
    .write(&path);
    let fresh = apply_with(
        &path,
        apply::Options {
            confirm_fresh_deploy: true,
            ..Default::default()
        },
    )
    .await;
    assert!(
        fresh
            .deployed
            .contains(&("contracts.referral_splitter".to_string(), first)),
        "{:?}",
        fresh.deployed
    );

    let cfg = NetworkConfig::load(&path).expect("config loads");
    let stack = cfg.contracts.stack().unwrap();
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    let x = platforms::platform_id(platforms::X.key);
    let referrer = IdentityRegistry::new(stack.identity_registry, &provider)
        .handleNodeOf(x, "alice".into())
        .call()
        .await
        .unwrap();
    let fee = U256::from(SPLITTER_FEE_WEI);
    let share = fee * U256::from(3_000) / U256::from(10_000);
    let pay = |splitter: Address, paid: U256| {
        provider.pay_bind_fee(&stack, splitter, referrer, paid)
    };
    let referred = pay(first, fee)
        .await
        .decoded_log::<ReferralSplitter::Referred>()
        .expect("a Referred log");
    assert_eq!((referred.share, referred.outcome), (share, 0));

    write_network_file(dir.path(), &anvil.endpoint());
    declare_splitter(&path, TREASURY, 3_000, SPLITTER_FEE_WEI);
    let cfg = NetworkConfig::load(&path).expect("config loads");
    let moving = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    assert_eq!(
        moving.status_of("contracts.referral_splitter"),
        Some(Status::Deploy),
        "{}",
        moving.render()
    );
    let moved = apply_with(&path, apply::Options::default()).await;
    let upgradeable = splitter_address();
    assert_eq!(
        moved.deployed,
        [("contracts.referral_splitter".to_string(), upgradeable)]
    );
    assert!(moved.configured.is_empty(), "{:?}", moved.configured);

    let full = pay(upgradeable, fee)
        .await
        .decoded_log::<ReferralSplitterV2::BindFee>()
        .expect("a BindFee log");
    assert_eq!((full.share, full.outcome), (share, 0));
    let waived = pay(upgradeable, WAIVED)
        .await
        .decoded_log::<ReferralSplitterV2::BindFee>()
        .expect("a BindFee log");
    // Outcome 3 is `Waived`.
    assert_eq!((waived.share, waived.outcome), (U256::ZERO, 3));

    // The first splitter still holds its settings, and the escrow the share
    // it delivered beside the upgradeable one's.
    let old = ReferralSplitter::new(first, &provider);
    assert_eq!(old.fee().call().await.unwrap(), fee);
    assert_eq!(old.shareBps().call().await.unwrap(), 3_000);
    assert_eq!(
        old.treasury().call().await.unwrap(),
        TREASURY.parse::<Address>().unwrap()
    );
    let escrow = HandleEscrow::new(stack.handle_escrow, &provider);
    let native = escrow.NATIVE().call().await.unwrap();
    for sender in [first, upgradeable] {
        assert_eq!(
            escrow
                .contribution(referrer, native, sender)
                .call()
                .await
                .unwrap()
                .amount,
            share
        );
    }
    // A bind still paying the first splitter lands as before.
    let late = pay(first, fee)
        .await
        .decoded_log::<ReferralSplitter::Referred>()
        .expect("a Referred log");
    assert_eq!((late.share, late.outcome), (share, 0));
    assert_eq!(
        escrow.escrowed(referrer, native).call().await.unwrap(),
        share * U256::from(3)
    );

    let deployer: Address = ANVIL_OWNER.parse().unwrap();
    let nonce = provider.get_transaction_count(deployer).await.unwrap();
    let again = apply_with(&path, apply::Options::default()).await;
    assert!(again.deployed.is_empty(), "{:?}", again.deployed);
    assert!(again.configured.is_empty(), "{:?}", again.configured);
    assert_eq!(
        provider.get_transaction_count(deployer).await.unwrap(),
        nonce
    );
}

/// A network gaining the splitter over an identity registry whose
/// implementation predates `bindWithFeeCall`, as every live one does: the
/// plan names the upgrade, apply refuses before sending anything, and one
/// apply with `--upgrade identity-registry` upgrades the registry and
/// deploys the splitter. A NotaryService implementation stands in for the
/// old registry: it answers no `bindWithFeeCall` and keeps the owner.
#[tokio::test]
async fn the_splitter_lands_with_the_registry_upgrade_that_pays_it() {
    let applied = Applied::fresh().await;
    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let identity_registry: Address = cfg.contracts.identity_registry.get().unwrap();

    let owned = applied
        .stand_in(identity_registry, "NotaryService", "bindWithFeeCall")
        .await;

    declare_splitter(&applied.path, TREASURY, 3_000, SPLITTER_FEE_WEI);
    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let stale = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    let fee_call = stale
        .items
        .iter()
        .find(|i| i.component == "identity_registry.fee_call")
        .expect("the fee call line");
    assert_eq!(fee_call.status, Status::Warn);
    assert!(
        fee_call.detail.contains("--upgrade identity-registry"),
        "{}",
        fee_call.detail
    );
    assert_eq!(
        stale.status_of("contracts.referral_splitter"),
        Some(Status::Deploy)
    );

    let deployer: Address = ANVIL_OWNER.parse().unwrap();
    let nonce = owned.get_transaction_count(deployer).await.unwrap();
    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    let err = Applier::connect(&cfg, &cfg.file_rpc(), &signer, apply::Options::default())
        .await
        .expect("apply connects")
        .run(&applied.path)
        .await
        .expect_err("no splitter over a registry that never pays it")
        .to_string();
    assert!(err.contains("predates bindWithFeeCall"), "got: {err}");
    assert_eq!(owned.get_transaction_count(deployer).await.unwrap(), nonce);

    let upgraded = apply_with(
        &applied.path,
        apply::Options {
            upgrades: vec!["identity-registry".parse().unwrap()],
            ..Default::default()
        },
    )
    .await;
    assert_eq!(upgraded.upgraded.len(), 1);
    assert_eq!(
        upgraded.deployed,
        [(
            "contracts.referral_splitter".to_string(),
            splitter_address()
        )]
    );
    let settled = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    assert!(!settled.has_deploys(), "{}", settled.render());
    assert_eq!(
        settled.status_of("identity_registry.fee_call"),
        Some(Status::Ok)
    );
}

/// `--upgrade referral-splitter` replaces the implementation behind the
/// upgradeable splitter with a freshly deployed one, built on the declared
/// identity registry and escrow. The proxy keeps its address, owner and
/// settings, allows no discount, and a referred bind pays it before and
/// after. Storage compatibility with the 0.27 layout is libID-contracts'
/// own check: its storage layout and upgrade test.
#[tokio::test]
async fn apply_upgrades_the_referral_splitter_behind_its_proxy() {
    let applied = Applied::declaring(|path| {
        declare_splitter(path, TREASURY, 3_000, SPLITTER_FEE_WEI);
    })
    .await;
    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let stack = cfg.contracts.stack().unwrap();
    let declared = cfg.splitter().unwrap().expect("the file declares one");
    let splitter = declared.address;
    let provider = ProviderBuilder::new().connect_http(applied.anvil.endpoint_url());
    let contract = ReferralSplitterV2::new(splitter, &provider);

    let x = platforms::platform_id(platforms::X.key);
    let referrer = IdentityRegistry::new(stack.identity_registry, &provider)
        .handleNodeOf(x, "alice".into())
        .call()
        .await
        .unwrap();
    let fee = U256::from(SPLITTER_FEE_WEI);
    let share = fee * U256::from(3_000) / U256::from(10_000);
    let before = provider
        .pay_bind_fee(&stack, splitter, referrer, fee)
        .await
        .decoded_log::<ReferralSplitterV2::BindFee>()
        .expect("a BindFee log");
    assert_eq!((before.share, before.outcome), (share, 0));
    let deployed_impl = provider
        .implementation_of(splitter, BlockId::latest())
        .await
        .unwrap();
    let on_chain = declared
        .on_chain(&provider, BlockId::latest())
        .await
        .unwrap();

    let upgraded = apply_with(
        &applied.path,
        apply::Options {
            upgrades: vec!["referral-splitter".parse().unwrap()],
            ..Default::default()
        },
    )
    .await;
    let implementation = provider
        .implementation_of(splitter, BlockId::latest())
        .await
        .unwrap();
    assert_ne!(implementation, deployed_impl);
    assert_eq!(
        upgraded.upgraded,
        [format!("ReferralSplitterV2 -> {implementation:#x}")]
    );
    assert!(upgraded.deployed.is_empty(), "{:?}", upgraded.deployed);
    assert!(upgraded.configured.is_empty(), "{:?}", upgraded.configured);
    let new = ReferralSplitterV2::new(implementation, &provider);
    assert_eq!(
        new.REGISTRY().call().await.unwrap(),
        stack.identity_registry
    );
    assert_eq!(new.ESCROW().call().await.unwrap(), stack.handle_escrow);

    // Everything the proxy held survives, and it allows no discount.
    let after = declared
        .on_chain(&provider, BlockId::latest())
        .await
        .unwrap();
    assert_eq!(after.owner, on_chain.owner);
    assert_eq!(
        (after.registry, after.escrow, after.settings),
        (on_chain.registry, on_chain.escrow, on_chain.settings)
    );
    assert_eq!(after.settings, declared.settings);
    assert!(after.wired_to(&stack));
    assert!(contract.discounts().call().await.unwrap().is_empty());

    let again = provider
        .pay_bind_fee(&stack, splitter, referrer, fee)
        .await
        .decoded_log::<ReferralSplitterV2::BindFee>()
        .expect("a BindFee log");
    assert_eq!((again.paid, again.share, again.outcome), (fee, share, 0));
    let escrow = HandleEscrow::new(stack.handle_escrow, &provider);
    let native = escrow.NATIVE().call().await.unwrap();
    assert_eq!(
        escrow.escrowed(referrer, native).call().await.unwrap(),
        share * U256::from(2)
    );
}

/// The first splitter is no proxy, so `--upgrade referral-splitter` on a
/// network that declares it is refused before anything is sent, the
/// upgrade of the Notary Service, whose step runs first, included.
#[tokio::test]
async fn apply_refuses_to_upgrade_the_first_referral_splitter() {
    let applied = Applied::declaring(|path| {
        DeclaredSplitter {
            address: first_splitter_address(),
            treasury: TREASURY,
            share_bps: 3_000,
            fee_wei: SPLITTER_FEE_WEI,
        }
        .write(path);
    })
    .await;

    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let provider = ProviderBuilder::new().connect_http(applied.anvil.endpoint_url());
    let deployer: Address = ANVIL_OWNER.parse().unwrap();
    let nonce = provider.get_transaction_count(deployer).await.unwrap();
    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    let err = Applier::connect(
        &cfg,
        &cfg.file_rpc(),
        &signer,
        apply::Options {
            upgrades: vec![
                "notary-service".parse().unwrap(),
                "referral-splitter".parse().unwrap(),
            ],
            ..Default::default()
        },
    )
    .await
    .expect("apply connects")
    .run(&applied.path)
    .await
    .expect_err("the first splitter has no implementation to replace");
    let message = format!("{err:#}");
    assert!(
        message.contains("ReferralSplitter, which is no proxy"),
        "got: {message}"
    );
    assert_eq!(
        provider.get_transaction_count(deployer).await.unwrap(),
        nonce
    );
}

/// A network with every component, its implementations replaced once: a proxy
/// can be pointed back to the ones it ran first.
struct Upgraded {
    /// Runs until the test drops it.
    anvil: AnvilInstance,
    _dir: tempfile::TempDir,
    cfg: NetworkConfig,
    /// Each component on the implementation it ran first.
    first: Vec<apply::Target>,
    /// Each component on the one it runs.
    second: Vec<apply::Target>,
}

impl Upgraded {
    async fn deploy() -> Self {
        let Applied { anvil, path, dir } = Applied::declaring(|path| {
            declare_splitter(path, TREASURY, 3_000, SPLITTER_FEE_WEI);
        })
        .await;
        let cfg = NetworkConfig::load(&path).expect("config loads");
        let mut network = Self {
            anvil,
            _dir: dir,
            cfg,
            first: Vec::new(),
            second: Vec::new(),
        };
        network.first = network.running().await;
        apply_with(
            &path,
            apply::Options {
                upgrades: every_upgrade().collect(),
                ..Default::default()
            },
        )
        .await;
        network.second = network.running().await;
        network
    }

    fn provider(&self) -> impl Provider {
        ProviderBuilder::new().connect_http(self.anvil.endpoint_url())
    }

    fn proxy(&self, component: apply::Upgrade) -> Address {
        self.cfg
            .contracts
            .address(component.contracts_key())
            .expect("the file declares it")
    }

    /// What each component runs.
    async fn running(&self) -> Vec<apply::Target> {
        let mut running = Vec::new();
        for component in every_upgrade() {
            running.push(apply::Target {
                component,
                implementation: self
                    .provider()
                    .implementation_of(self.proxy(component), BlockId::latest())
                    .await
                    .unwrap(),
            });
        }
        running
    }

    /// The plan as it reads now.
    async fn plan(&self) -> String {
        Plan::build(&self.cfg, &self.cfg.file_rpc())
            .await
            .expect("plan")
            .render()
    }

    /// How many transactions the deployer has sent.
    async fn sent(&self) -> u64 {
        self.provider()
            .get_transaction_count(ANVIL_OWNER.parse().unwrap())
            .await
            .unwrap()
    }

    /// `libid-deploy repoint --to <targets>`, signed with `key`.
    async fn repoint_as(
        &self,
        key: &str,
        targets: &[apply::Target],
    ) -> anyhow::Result<apply::Repointed> {
        self.checked(key, &self.cfg.file_rpc(), targets)
            .await?
            .send()
            .await
    }

    async fn repoint(
        &self,
        targets: &[apply::Target],
    ) -> anyhow::Result<apply::Repointed> {
        self.repoint_as(ANVIL_KEY, targets).await
    }

    /// The run up to the operator's yes, through `rpc`.
    async fn checked(
        &self,
        key: &str,
        rpc: &RpcEndpoint,
        targets: &[apply::Target],
    ) -> anyhow::Result<apply::Repoint<'_>> {
        let signer = SignerSource::from_spec(key).expect("local signer");
        Applier::connect(&self.cfg, rpc, &signer, apply::Options::default())
            .await?
            .repoint(targets)
            .await
    }

    /// The implementation that `component` ran first.
    fn before(&self, component: apply::Upgrade) -> apply::Target {
        let ran = self.first.iter().find(|t| t.component == component);
        *ran.expect("every component is there")
    }

    /// Repoints the Notary Service, which is fine, and then `target`: the
    /// refusal of the second, once it is sure that neither was sent.
    async fn refusal(&self, target: apply::Target) -> String {
        let sent = self.sent().await;
        let fine = self.before(apply::Upgrade::NotaryService);
        let error = self
            .repoint(&[fine, target])
            .await
            .expect_err("the second is refused");
        assert_eq!(self.sent().await, sent, "nothing was sent");
        format!("{error:#}")
    }
}

/// Every component `--upgrade` accepts.
fn every_upgrade() -> impl Iterator<Item = apply::Upgrade> {
    apply::Upgrade::VALUES
        .iter()
        .map(|value| value.parse().expect("value parses"))
}

/// Every component goes back to the implementation it ran, in one transaction
/// each, and forward again. The table of releases knows all of them, so it
/// holds the release this binary deploys.
#[tokio::test]
async fn repoint_moves_every_proxy_back_and_forth_and_deploys_nothing() {
    let network = Upgraded::deploy().await;
    let count = network.first.len() as u64;
    for (before, after) in network.first.iter().zip(&network.second) {
        assert_ne!(before.implementation, after.implementation);
    }

    let plan = network.plan().await;
    for targets in [&network.first, &network.second] {
        let sent = network.sent().await;
        network.repoint(targets).await.expect("repoints");
        assert_eq!(&network.running().await, targets);
        assert_eq!(network.sent().await, sent + count);
    }
    assert_eq!(network.plan().await, plan, "nothing else moved");
}

/// A run that broke off after its first step sends only what is left.
#[tokio::test]
async fn a_repoint_started_again_sends_only_what_is_left() {
    let network = Upgraded::deploy().await;
    let targets = &network.first[..3];
    network.repoint(&targets[..1]).await.expect("the first");
    let sent = network.sent().await;
    let done = network.repoint(targets).await.expect("the rest");
    assert_eq!(done, apply::Repointed::Moved(2));
    assert_eq!(network.sent().await, sent + 2);
    assert_eq!(network.running().await[..3], *targets);
}

/// A dry run holds no key: it names each step that the declared owner's own
/// run would send, whoever deployed, and sends none.
#[tokio::test]
async fn a_dry_run_of_repoint_names_each_step_and_sends_none() {
    let network = Upgraded::deploy().await;
    let sent = network.sent().await;
    let mut cfg = network.cfg.clone();
    cfg.accounts.deployer = ANVIL_NOTARY.parse().unwrap();
    let shown = Applier::read_only(&cfg, &cfg.file_rpc())
        .await
        .expect("no signer is asked for")
        .repoint(&network.first)
        .await
        .expect("the declared owner owns them")
        .render();
    for target in &network.first {
        let step = format!("point {} at", target.component);
        assert!(shown.contains(&step), "{step}: {shown}");
        assert!(shown.contains(&format!("-> {:#x}", target.implementation)));
    }
    assert_eq!(network.running().await, network.second);
    assert_eq!(network.sent().await, sent);
}

/// Only a published release's code of that very contract, built for that
/// network, goes behind a proxy.
#[tokio::test]
async fn repoint_refuses_any_other_code() {
    let network = Upgraded::deploy().await;
    let escrow = |implementation| apply::Target {
        component: apply::Upgrade::HandleEscrow,
        implementation,
    };

    let empty = network.refusal(escrow(Address::repeat_byte(0x77))).await;
    assert!(empty.contains("has no code"), "got: {empty}");

    let registry = network
        .first
        .iter()
        .find(|t| t.component == apply::Upgrade::IdentityRegistry)
        .unwrap();
    let other = network.refusal(escrow(registry.implementation)).await;
    assert!(
        other.contains("HandleEscrow of no published release"),
        "got: {other}"
    );

    // The escrow's own code, one byte off.
    let provider = network.provider();
    let own = network
        .first
        .iter()
        .find(|t| t.component == apply::Upgrade::HandleEscrow)
        .unwrap()
        .implementation;
    let mut code = provider.get_code_at(own).await.unwrap().to_vec();
    *code.last_mut().unwrap() ^= 1;
    provider.anvil_set_code(own, code.into()).await.unwrap();
    let changed = network.refusal(escrow(own)).await;
    assert!(changed.contains("no published release"), "got: {changed}");

    // The splitter's own code, built for another registry.
    let own = *network
        .first
        .iter()
        .find(|t| t.component == apply::Upgrade::ReferralSplitter)
        .unwrap();
    let registry = network.cfg.contracts.stack().unwrap().identity_registry;
    let mut code = provider
        .get_code_at(own.implementation)
        .await
        .unwrap()
        .to_vec();
    let at = code
        .windows(32)
        .position(|word| word == registry.into_word().as_slice())
        .expect("the constructor wrote the registry");
    code[at + 12..at + 32].fill(0x99);
    provider
        .anvil_set_code(own.implementation, code.into())
        .await
        .unwrap();
    let foreign = network.refusal(own).await;
    assert!(foreign.contains("no published release"), "got: {foreign}");
}

/// A component named twice, or a signer that owns no proxy, sends nothing.
#[tokio::test]
async fn repoint_refuses_a_double_name_and_another_signer() {
    let network = Upgraded::deploy().await;
    let twice = network.refusal(network.second[0]).await;
    assert!(twice.contains("named twice"), "got: {twice}");

    // The canonical anvil account #1 key. Public test material, not a secret.
    let other = "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
    let error = network
        .repoint_as(other, &network.first[..1])
        .await
        .expect_err("it owns no proxy");
    assert!(format!("{error:#}").contains("is owned by"), "{error:#}");
}

/// The signer offers the escrow to a next owner in the block that repoints
/// it: the run stops there, and names the setting.
#[tokio::test]
async fn repoint_stops_at_a_setting_that_moved() {
    let network = Upgraded::deploy().await;
    let provider = network.provider();
    let sent = network.sent().await;
    // It waits for the run's first transaction, whose nonce comes before its
    // own, and is mined with it.
    let offer = HandleEscrow::new(network.proxy(apply::Upgrade::HandleEscrow), &provider)
        .transferOwnership(ANVIL_NOTARY.parse().unwrap())
        .from(ANVIL_OWNER.parse().unwrap())
        .nonce(sent + 1)
        .send()
        .await
        .expect("the offer is queued");
    let error = network
        .repoint(&[
            network.before(apply::Upgrade::HandleEscrow),
            network.before(apply::Upgrade::NotaryService),
        ])
        .await
        .expect_err("the next owner moved");
    assert!(
        format!("{error:#}").contains("pendingOwner() moved"),
        "{error:#}"
    );
    assert_eq!(network.sent().await, sent + 2, "the run stopped there");
    assert!(offer.get_receipt().await.unwrap().status());
}

/// Right after an upgrade, an endpoint one block behind still shows the old
/// code. A run that would undo the upgrade says that it sent nothing, and one
/// with another proxy to move finds out from that proxy's block.
#[tokio::test]
async fn a_repoint_behind_the_head_never_passes_for_done() {
    let network = Upgraded::deploy().await;
    let escrow = apply::Upgrade::HandleEscrow;
    let (old, new) = (
        network.before(escrow),
        *network
            .second
            .iter()
            .find(|t| t.component == escrow)
            .unwrap(),
    );
    network.repoint(&[old]).await.expect("back");
    network.repoint(&[new]).await.expect("the newest block");
    let head = network.provider().get_block_number().await.unwrap();
    let run = async |targets: &[apply::Target]| {
        let behind =
            SkewedRpc::start(network.anvil.endpoint_url(), Skew::NumberBehind).await;
        let rpc = RpcEndpoint::resolve(&network.cfg, Some(behind.endpoint())).unwrap();
        network
            .checked(ANVIL_KEY, &rpc, targets)
            .await
            .expect("the checks pass")
            .send()
            .await
    };
    assert_eq!(
        run(&[old]).await.expect("nothing to send"),
        apply::Repointed::Nothing { block: head - 1 }
    );
    let error = run(&[old, network.before(apply::Upgrade::NotaryService)])
        .await
        .expect_err("the escrow runs the new code");
    assert!(format!("{error:#}").contains("handle-escrow"), "{error:#}");
}

/// While the operator is asked, another run moves the proxy: nothing is sent.
#[tokio::test]
async fn repoint_leaves_a_proxy_that_moved_since_the_checks() {
    let network = Upgraded::deploy().await;
    let target = network.before(apply::Upgrade::HandleEscrow);
    let rpc = network.cfg.file_rpc();
    let asked = network.checked(ANVIL_KEY, &rpc, &[target]).await.unwrap();
    network.repoint(&[target]).await.expect("the other run");
    let sent = network.sent().await;
    let error = asked.send().await.expect_err("it moved");
    assert!(format!("{error:#}").contains("at the checks"), "{error:#}");
    assert_eq!(network.sent().await, sent);
}

/// A proxy whose code refuses the move stops the run before the first one.
#[tokio::test]
async fn repoint_tries_every_move_before_it_sends_the_first() {
    let network = Upgraded::deploy().await;
    let escrow = apply::Upgrade::HandleEscrow;
    let runs = network.second.iter().find(|t| t.component == escrow);
    // Answers its owner to any call without arguments, and reverts on others.
    let mut code = vec![0x60, 4, 0x36, 0x11, 0x60, 0x22, 0x57, 0x73];
    code.extend(ANVIL_OWNER.parse::<Address>().unwrap());
    code.extend([0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3, 0x5b, 0x5f, 0x5f, 0xfd]);
    network
        .provider()
        .anvil_set_code(runs.unwrap().implementation, code.into())
        .await
        .unwrap();
    let refused = network.refusal(network.before(escrow)).await;
    assert!(refused.contains("would not take"), "got: {refused}");
}

/// The new code reverts on a getter that every release has: the run stops at
/// that proxy.
#[tokio::test]
async fn repoint_stops_at_a_setting_that_reverts() {
    let network = Upgraded::deploy().await;
    let targets = [
        network.before(apply::Upgrade::HandleEscrow),
        network.before(apply::Upgrade::NotaryService),
    ];
    let rpc = network.cfg.file_rpc();
    let asked = network.checked(ANVIL_KEY, &rpc, &targets).await.unwrap();
    // Answers `proxiableUUID()`, which the move asks for, and reverts on others.
    let mut code = vec![0x5f, 0x35, 0x60, 0xe0, 0x1c, 0x63, 0x52, 0xd1, 0x90, 0x2d];
    code.extend([0x14, 0x60, 0x11, 0x57, 0x5f, 0x5f, 0xfd, 0x5b, 0x7f]);
    code.extend(IMPLEMENTATION_SLOT);
    code.extend([0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3]);
    network
        .provider()
        .anvil_set_code(targets[0].implementation, code.into())
        .await
        .unwrap();
    let sent = network.sent().await;
    let error = asked.send().await.expect_err("owner() reverts");
    assert!(
        format!("{error:#}").contains("owner() reverts"),
        "{error:#}"
    );
    assert_eq!(network.sent().await, sent + 1, "the run stopped there");
}

/// A chain whose blocks stop coming.
trait Unmined {
    /// The error of `run`, whose first transaction no block takes, once it
    /// has waited 300 s of a clock that is moved on.
    async fn refusal_unmined<T: Debug>(
        &self,
        run: impl Future<Output = anyhow::Result<T>>,
    ) -> String;

    /// The same of an apply of `path`.
    async fn apply_unmined(&self, path: &Path, opts: apply::Options) -> String;
}

impl Unmined for AnvilInstance {
    async fn refusal_unmined<T: Debug>(
        &self,
        run: impl Future<Output = anyhow::Result<T>>,
    ) -> String {
        let provider = ProviderBuilder::new().connect_http(self.endpoint_url());
        let owner = ANVIL_OWNER.parse().unwrap();
        let sent = provider.get_transaction_count(owner).await.unwrap();
        provider.anvil_set_auto_mine(false).await.unwrap();
        let pending = async {
            // Nothing announces a transaction in the pool.
            while provider
                .get_transaction_count(owner)
                .pending()
                .await
                .unwrap()
                == sent
            {
                sleep(Duration::from_millis(20)).await;
            }
            // The clock stands while a blocking task runs, so the run starts no
            // new call; one that is out is answered before these.
            pause();
            let (ends, end) = mpsc::channel::<()>();
            let stands = spawn_blocking(move || end.recv());
            for _ in 0..3 {
                provider.get_transaction_count(owner).await.unwrap();
            }
            advance(Duration::from_secs(300)).await;
            resume();
            drop(ends);
            let _closed = stands.await.unwrap();
        };
        let ends = async {
            let mut run = pin!(run);
            // A run that sends nothing ends before anything is pending.
            tokio::select! {
                ended = &mut run => ended,
                () = pending => run.await,
            }
        };
        let ended = timeout(Duration::from_secs(330), ends)
            .await
            .expect("the run ends by itself");
        format!("{:#}", ended.expect_err("no block takes it"))
    }

    async fn apply_unmined(&self, path: &Path, opts: apply::Options) -> String {
        let cfg = NetworkConfig::load(path).expect("config loads");
        let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
        let applier = Applier::connect(&cfg, &cfg.file_rpc(), &signer, opts)
            .await
            .expect("apply connects");
        self.refusal_unmined(applier.run(path)).await
    }
}

/// A transaction that no block takes ends the run with what to look at.
#[tokio::test]
async fn repoint_waits_for_a_receipt_only_so_long() {
    let network = Upgraded::deploy().await;
    let targets = [network.before(apply::Upgrade::HandleEscrow)];
    let error = network
        .anvil
        .refusal_unmined(network.repoint(&targets))
        .await;
    assert!(error.contains("no receipt"), "{error}");
    let proxy = format!("{:#x}", network.proxy(apply::Upgrade::HandleEscrow));
    assert!(error.contains(&proxy), "{error}");
}

/// Apply names the setting whose transaction no block takes.
#[tokio::test]
async fn apply_waits_for_a_setting_only_so_long() {
    let applied = Applied::fresh().await;
    let retired = ANVIL_NOTARY.parse().unwrap();
    rotate_notary(&applied.path, Address::repeat_byte(0x42), &[retired]);
    let error = applied
        .anvil
        .apply_unmined(&applied.path, apply::Options::default())
        .await;
    assert!(
        error.contains("NotaryService.setNotary: no receipt"),
        "{error}"
    );
}

/// Apply names the implementation whose deploy no block takes.
#[tokio::test]
async fn apply_waits_for_an_implementation_only_so_long() {
    let applied = Applied::fresh().await;
    let opts = apply::Options {
        upgrades: vec![apply::Upgrade::HandleEscrow],
        ..Default::default()
    };
    let error = applied.anvil.apply_unmined(&applied.path, opts).await;
    assert!(
        error.contains("HandleEscrow (new impl): no receipt"),
        "{error}"
    );
}

/// Apply names the top-up that no block takes.
#[tokio::test]
async fn apply_waits_for_a_top_up_only_so_long() {
    let applied = Applied::declaring(|path| {
        declare_funding(path, "e2e", E2E_WALLET, TOP_UP_TO_WEI);
    })
    .await;
    ProviderBuilder::new()
        .connect_http(applied.anvil.endpoint_url())
        .anvil_set_balance(E2E_WALLET.parse().unwrap(), U256::from(HELD_WEI))
        .await
        .expect("anvil_setBalance");
    let opts = apply::Options {
        fund: true,
        ..Default::default()
    };
    let error = applied.anvil.apply_unmined(&applied.path, opts).await;
    assert!(error.contains("funding.e2e top-up: no receipt"), "{error}");
}

/// Apply names the factory whose install no block takes.
#[tokio::test]
async fn apply_waits_for_the_factory_only_so_long() {
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = prefilled_network_file(dir.path(), &anvil.endpoint());
    let opts = apply::Options {
        confirm_fresh_deploy: true,
        ..Default::default()
    };
    let error = anvil.apply_unmined(&path, opts).await;
    assert!(
        error.contains("LibidFactory install: no receipt"),
        "{error}"
    );
}

/// Apply names the CREATE2 deployer whose install no block takes, and the
/// one-time signer, whose own transaction is the second of the install.
#[tokio::test]
async fn apply_waits_for_the_create2_deployer_only_so_long() {
    let anvil = spawn_bare_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), &anvil.endpoint());
    let opts = apply::Options {
        confirm_fresh_deploy: true,
        fund: true,
        ..Default::default()
    };
    let error = anvil.apply_unmined(&path, opts).await;
    assert!(error.contains("CREATE2 deployer install"), "{error}");
    assert!(error.contains("no receipt"), "{error}");
    let signer = format!("{CREATE2_DEPLOYER_SIGNER:#x}");
    assert!(error.contains(&signer), "{error}");
}

/// An existing stack upgraded and given its splitter through an endpoint
/// whose `latest` state is one block behind the head, as a load-balanced RPC
/// answers from a backend that has not seen the newest block: apply reads
/// what it just deployed at the block that mined it, so the run converges.
#[tokio::test]
async fn apply_reads_back_a_deploy_at_the_block_that_mined_it() {
    let applied = Applied::fresh().await;

    let behind = SkewedRpc::start(applied.anvil.endpoint_url(), Skew::LatestBehind).await;
    write_network_file(applied.dir.path(), behind.endpoint());
    declare_splitter(&applied.path, TREASURY, 3_000, SPLITTER_FEE_WEI);
    let converged = apply_with(
        &applied.path,
        apply::Options {
            upgrades: vec![
                "identity-registry".parse().unwrap(),
                "proof-verifier".parse().unwrap(),
            ],
            ..Default::default()
        },
    )
    .await;
    assert_eq!(converged.upgraded.len(), 2, "{:?}", converged.upgraded);
    assert_eq!(
        converged.deployed,
        [(
            "contracts.referral_splitter".to_string(),
            splitter_address()
        )]
    );

    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let direct = cfg.override_rpc(&applied.anvil.endpoint());
    let settled = Plan::build(&cfg, &direct).await.expect("plan");
    assert!(!settled.has_deploys(), "{}", settled.render());
    for component in [
        "contracts.referral_splitter",
        "referral_splitter.wiring",
        "referral_splitter.settings",
        "identity_registry.fee_call",
    ] {
        assert_eq!(
            settled.status_of(component),
            Some(Status::Ok),
            "{component}: {}",
            settled.render()
        );
    }
}

/// The splitter deploy through an endpoint whose backend has not seen the
/// block that mined it, so the first reads at that block answer `header not
/// found`: apply reads it again until the block is there.
#[tokio::test]
async fn apply_reads_a_deploy_back_again_while_the_rpc_lacks_its_block() {
    let applied = Applied::fresh().await;

    let unseen =
        SkewedRpc::start(applied.anvil.endpoint_url(), Skew::UnseenBlock(2)).await;
    write_network_file(applied.dir.path(), unseen.endpoint());
    declare_splitter(&applied.path, TREASURY, 3_000, SPLITTER_FEE_WEI);
    let converged = apply_with(&applied.path, apply::Options::default()).await;
    assert_eq!(
        converged.deployed,
        [(
            "contracts.referral_splitter".to_string(),
            splitter_address()
        )]
    );

    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let direct = cfg.override_rpc(&applied.anvil.endpoint());
    let settled = Plan::build(&cfg, &direct).await.expect("plan");
    for component in ["referral_splitter.wiring", "referral_splitter.settings"] {
        assert_eq!(
            settled.status_of(component),
            Some(Status::Ok),
            "{component}: {}",
            settled.render()
        );
    }
}

/// A fresh stack deployed and wired in one run through an endpoint whose
/// `latest` state and estimates are one block behind the head: every read
/// and estimate after a receipt goes to the newest receipt's block, so
/// apply sees what each transaction left, a proxy's implementation before
/// the factory deploy that points at it included, and converges. Its top-up
/// is signed at the newest receipt's block, not at the older head.
#[tokio::test]
async fn apply_deploys_and_wires_a_fresh_stack_through_an_rpc_one_block_behind() {
    let anvil = spawn_anvil();
    let behind = SkewedRpc::start(anvil.endpoint_url(), Skew::LatestBehind).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), behind.endpoint());
    declare_funding(&path, "e2e", E2E_WALLET, TOP_UP_TO_WEI);
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    provider
        .anvil_set_balance(E2E_WALLET.parse().unwrap(), U256::from(HELD_WEI))
        .await
        .expect("anvil_setBalance");
    let deployed = apply_with(
        &path,
        apply::Options {
            confirm_fresh_deploy: true,
            fund: true,
            ..Default::default()
        },
    )
    .await;
    assert!(!deployed.deployed.is_empty(), "nothing deployed");
    assert_eq!(deployed.funded.len(), 1, "{:?}", deployed.funded);

    // Straight to anvil, a second apply finds nothing to deploy or wire.
    write_network_file(dir.path(), &anvil.endpoint());
    let again = apply_with(&path, apply::Options::default()).await;
    assert!(again.deployed.is_empty(), "{:?}", again.deployed);
    assert!(again.configured.is_empty(), "{:?}", again.configured);
}

/// A factory deploy that is mined and reverts, here the first splitter's
/// out of gas under an estimate too low, stops apply with the revert and
/// its transaction.
#[tokio::test]
async fn apply_stops_at_a_factory_deploy_that_reverted() {
    let applied = Applied::fresh().await;

    let short =
        SkewedRpc::start(applied.anvil.endpoint_url(), Skew::HalfGasEstimate).await;
    write_network_file(applied.dir.path(), short.endpoint());
    let first = first_splitter_address();
    DeclaredSplitter {
        address: first,
        treasury: TREASURY,
        share_bps: 3_000,
        fee_wei: SPLITTER_FEE_WEI,
    }
    .write(&applied.path);
    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    let err = Applier::connect(&cfg, &cfg.file_rpc(), &signer, apply::Options::default())
        .await
        .expect("apply connects")
        .run(&applied.path)
        .await
        .expect_err("the splitter deploy reverted")
        .to_string();
    assert!(
        err.starts_with(&format!(
            "reverted: factory deploy of {} in transaction 0x",
            names::REFERRAL_SPLITTER
        )),
        "got: {err}"
    );
    let provider = ProviderBuilder::new().connect_http(applied.anvil.endpoint_url());
    assert!(provider.get_code_at(first).await.unwrap().is_empty());
}

/// Code at a Safe contract's address that is not the release's stops
/// apply before any Safe, on a dev chain too: apply installs the release
/// only where the chain holds no code.
#[tokio::test]
async fn apply_refuses_safes_over_other_code_at_a_safe_contract_address() {
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), &anvil.endpoint());
    declare_safes(&path, &SAFE_OWNERS, 2);
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    provider
        .anvil_set_code(safes::PROXY_FACTORY, Bytes::from(vec![0x00]))
        .await
        .expect("anvil_setCode");
    let cfg = NetworkConfig::load(&path).expect("config loads");

    let plan = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    assert_eq!(
        plan.status_of("safe_contracts.proxy_factory"),
        Some(Status::Warn)
    );
    assert_eq!(plan.status_of("safes.notary_fees"), None);

    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    let err = Applier::connect(
        &cfg,
        &cfg.file_rpc(),
        &signer,
        apply::Options {
            confirm_fresh_deploy: true,
            ..Default::default()
        },
    )
    .await
    .expect("apply connects")
    .run(&path)
    .await
    .expect_err("no Safe over another factory's code")
    .to_string();
    assert!(err.contains("no Safe v1.4.1 SafeProxyFactory"), "{err}");
    assert!(provider
        .get_code_at(safe_address("notary_fees"))
        .await
        .unwrap()
        .is_empty());
}

// Anvil accounts #8 and #9, two wallets the deployer tops up.
const E2E_WALLET: &str = "0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f";
const OTHER_WALLET: &str = "0xa0Ee7A142d267C1f36714E4a8F75612F20a79720";
/// The balance the test files top a wallet up to: 0.74 native.
const TOP_UP_TO_WEI: u64 = 740_000_000_000_000_000;
/// What a wallet below that target holds: 0.1 native.
const HELD_WEI: u64 = 100_000_000_000_000_000;

/// Declare in the network file at `path` the wallet `address` topped up to
/// `top_up_to_wei` under `[funding.<name>]`.
fn declare_funding(path: &Path, name: &str, address: &str, top_up_to_wei: u64) {
    let mut body = std::fs::read_to_string(path).expect("read network file");
    body.push_str(&format!(
        r#"
[funding.{name}]
address = "{address}"
top_up_to_wei = "{top_up_to_wei}"
"#
    ));
    std::fs::write(path, body).expect("write network file");
}

/// `apply --fund` tops a wallet below its target up to the target exactly,
/// and a second `apply --fund` sends nothing.
#[tokio::test]
async fn apply_fund_tops_a_wallet_up_to_its_target_once() {
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), &anvil.endpoint());
    declare_funding(&path, "e2e", E2E_WALLET, TOP_UP_TO_WEI);
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    let wallet: Address = E2E_WALLET.parse().unwrap();
    let (held, target) = (U256::from(HELD_WEI), U256::from(TOP_UP_TO_WEI));
    provider
        .anvil_set_balance(wallet, held)
        .await
        .expect("anvil_setBalance");
    let cfg = NetworkConfig::load(&path).expect("config loads");
    let funding = cfg.funding().unwrap().remove(0);

    let plan = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    let line = plan
        .items
        .iter()
        .find(|i| i.component == "funding.e2e")
        .expect("the funding line");
    assert_eq!(line.status, Status::Configure);
    assert_eq!(
        line.detail,
        format!(
            "{wallet:#x} holds {held} wei, tops up to {target} wei — apply --fund sends \
             {} wei",
            target - held
        )
    );

    let funded = apply_with(
        &path,
        apply::Options {
            confirm_fresh_deploy: true,
            fund: true,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(
        funded.funded,
        [TopUp {
            funding,
            balance: held,
        }]
    );
    assert!(funded.underfunded.is_empty(), "{:?}", funded.underfunded);
    assert_eq!(provider.get_balance(wallet).await.unwrap(), target);
    assert!(
        funded.render().contains(&format!(
            "Funded: funding.e2e {wallet:#x} {held} -> {target} wei (sent {} wei)",
            target - held
        )),
        "{}",
        funded.render()
    );

    let deployer: Address = ANVIL_OWNER.parse().unwrap();
    let nonce = provider.get_transaction_count(deployer).await.unwrap();
    let again = apply_with(
        &path,
        apply::Options {
            fund: true,
            ..Default::default()
        },
    )
    .await;
    assert!(again.funded.is_empty(), "{:?}", again.funded);
    assert!(again.underfunded.is_empty(), "{:?}", again.underfunded);
    assert_eq!(
        provider.get_transaction_count(deployer).await.unwrap(),
        nonce
    );
    assert_eq!(provider.get_balance(wallet).await.unwrap(), target);
    let settled = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    assert_eq!(settled.status_of("funding.e2e"), Some(Status::Ok));
}

/// A top-up whose send reaches the node but is answered `503` is sent once:
/// the run ends with an error, the wallet holds its target, and the next run
/// sends nothing.
#[tokio::test]
async fn a_top_up_whose_answer_is_lost_is_sent_once() {
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), &anvil.endpoint());
    declare_funding(&path, "e2e", E2E_WALLET, TOP_UP_TO_WEI);
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    let wallet: Address = E2E_WALLET.parse().unwrap();
    let target = U256::from(TOP_UP_TO_WEI);
    provider
        .anvil_set_balance(wallet, U256::from(HELD_WEI))
        .await
        .expect("anvil_setBalance");
    apply_with(
        &path,
        apply::Options {
            confirm_fresh_deploy: true,
            ..Default::default()
        },
    )
    .await;
    let deployer: Address = ANVIL_OWNER.parse().unwrap();
    let nonce = provider.get_transaction_count(deployer).await.unwrap();

    let unanswered = SkewedRpc::start(anvil.endpoint_url(), Skew::SendUnanswered).await;
    let cfg = NetworkConfig::load(&path).expect("config loads");
    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    let fund = || apply::Options {
        fund: true,
        ..Default::default()
    };
    let ended = Applier::connect(
        &cfg,
        &cfg.override_rpc(unanswered.endpoint()),
        &signer,
        fund(),
    )
    .await
    .expect("apply connects")
    .run(&path)
    .await;
    // The node mines a send only after it has answered it.
    provider.anvil_mine(Some(1), None).await.expect("mine");
    assert_eq!(provider.get_balance(wallet).await.unwrap(), target);
    assert_eq!(
        provider.get_transaction_count(deployer).await.unwrap(),
        nonce + 1
    );
    let err = ended.expect_err("the send was not answered").to_string();
    assert!(err.contains("funding.e2e top-up send failed"), "{err}");
    assert!(err.contains("503"), "{err}");

    let again = apply_with(&path, fund()).await;
    assert!(again.funded.is_empty(), "{:?}", again.funded);
    assert_eq!(
        provider.get_transaction_count(deployer).await.unwrap(),
        nonce + 1
    );
}

/// A second run whose endpoint has not seen the block that mined the first
/// run's top-up reads the balance and the nonce at one block: it signs the
/// same nonce, which the chain refuses, and the wallet is paid once.
#[tokio::test]
async fn a_top_up_reads_its_balance_and_its_nonce_at_one_block() {
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), &anvil.endpoint());
    declare_funding(&path, "e2e", E2E_WALLET, TOP_UP_TO_WEI);
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    provider
        .anvil_set_balance(E2E_WALLET.parse().unwrap(), U256::from(HELD_WEI))
        .await
        .expect("anvil_setBalance");
    let fund = || apply::Options {
        confirm_fresh_deploy: true,
        fund: true,
        ..Default::default()
    };
    let first = apply_with(&path, fund()).await;
    assert_eq!(first.funded.len(), 1, "{:?}", first.funded);
    let deployer: Address = ANVIL_OWNER.parse().unwrap();
    let nonce = provider.get_transaction_count(deployer).await.unwrap();

    let behind = SkewedRpc::start(anvil.endpoint_url(), Skew::LatestBehind).await;
    let cfg = NetworkConfig::load(&path).expect("config loads");
    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    let second =
        Applier::connect(&cfg, &cfg.override_rpc(behind.endpoint()), &signer, fund())
            .await
            .expect("apply connects")
            .run(&path)
            .await;
    assert_eq!(
        provider
            .get_balance(E2E_WALLET.parse().unwrap())
            .await
            .unwrap(),
        U256::from(TOP_UP_TO_WEI)
    );
    assert_eq!(
        provider.get_transaction_count(deployer).await.unwrap(),
        nonce
    );
    let err = second.expect_err("the nonce is used").to_string();
    assert!(err.contains("funding.e2e top-up send failed"), "{err}");
}

/// A wallet at or above its target gets nothing from `apply --fund`.
#[tokio::test]
async fn apply_fund_sends_nothing_to_a_wallet_at_or_above_its_target() {
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), &anvil.endpoint());
    declare_funding(&path, "at_target", E2E_WALLET, TOP_UP_TO_WEI);
    declare_funding(&path, "above_target", OTHER_WALLET, TOP_UP_TO_WEI);
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    let target = U256::from(TOP_UP_TO_WEI);
    let balances = [
        (E2E_WALLET.parse::<Address>().unwrap(), target),
        (
            OTHER_WALLET.parse::<Address>().unwrap(),
            target + U256::from(1),
        ),
    ];
    for (wallet, balance) in balances {
        provider
            .anvil_set_balance(wallet, balance)
            .await
            .expect("anvil_setBalance");
    }

    let summary = apply_with(
        &path,
        apply::Options {
            confirm_fresh_deploy: true,
            fund: true,
            ..Default::default()
        },
    )
    .await;
    assert!(summary.funded.is_empty(), "{:?}", summary.funded);
    assert!(summary.underfunded.is_empty(), "{:?}", summary.underfunded);
    for (wallet, balance) in balances {
        assert_eq!(provider.get_balance(wallet).await.unwrap(), balance);
    }
    let cfg = NetworkConfig::load(&path).expect("config loads");
    let plan = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    for component in ["funding.at_target", "funding.above_target"] {
        assert_eq!(
            plan.status_of(component),
            Some(Status::Ok),
            "{}",
            plan.render()
        );
    }
}

/// Without `--fund`, apply sends no top-up, and its summary names each
/// wallet below its target with what `--fund` would send.
#[tokio::test]
async fn apply_without_fund_reports_the_shortfall_and_sends_nothing() {
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), &anvil.endpoint());
    declare_funding(&path, "e2e", E2E_WALLET, TOP_UP_TO_WEI);
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    let wallet: Address = E2E_WALLET.parse().unwrap();
    let (held, target) = (U256::from(HELD_WEI), U256::from(TOP_UP_TO_WEI));
    provider
        .anvil_set_balance(wallet, held)
        .await
        .expect("anvil_setBalance");
    let cfg = NetworkConfig::load(&path).expect("config loads");

    let summary = apply_with(
        &path,
        apply::Options {
            confirm_fresh_deploy: true,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(provider.get_balance(wallet).await.unwrap(), held);
    assert!(summary.funded.is_empty(), "{:?}", summary.funded);
    assert_eq!(
        summary.underfunded,
        [TopUp {
            funding: cfg.funding().unwrap().remove(0),
            balance: held,
        }]
    );
    assert!(
        summary.render().contains(&format!(
            "Below its funding target: funding.e2e {wallet:#x} holds {held} wei, tops up \
             to {target} wei — apply --fund sends {} wei",
            target - held
        )),
        "{}",
        summary.render()
    );
}

/// A fresh apply on a chain that already holds the keyless CREATE2
/// deployer, as every chain the stack runs on does, needs no `--fund` and
/// sends its one-time signer nothing.
#[tokio::test]
async fn a_fresh_apply_over_an_installed_create2_deployer_needs_no_fund() {
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), &anvil.endpoint());
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    let signer_balance = provider.get_balance(CREATE2_DEPLOYER_SIGNER).await.unwrap();

    let summary = apply_with(
        &path,
        apply::Options {
            confirm_fresh_deploy: true,
            ..Default::default()
        },
    )
    .await;

    assert!(
        summary
            .deployed
            .iter()
            .any(|(c, _)| c == "contracts.factory"),
        "{:?}",
        summary.deployed
    );
    assert_eq!(
        provider.get_balance(CREATE2_DEPLOYER_SIGNER).await.unwrap(),
        signer_balance
    );
}

/// Installing the keyless CREATE2 deployer pays its one-time signer from
/// the deployer, so on a chain without it a fresh apply without `--fund` is
/// refused before anything is sent.
#[tokio::test]
async fn a_fresh_apply_without_the_create2_deployer_refuses_without_fund() {
    let anvil = spawn_bare_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), &anvil.endpoint());
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    let deployer: Address = ANVIL_OWNER.parse().unwrap();
    let deployer_balance = provider.get_balance(deployer).await.unwrap();
    let cfg = NetworkConfig::load(&path).expect("config loads");
    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");

    let err = Applier::connect(
        &cfg,
        &cfg.file_rpc(),
        &signer,
        apply::Options {
            confirm_fresh_deploy: true,
            ..Default::default()
        },
    )
    .await
    .expect("apply connects")
    .run(&path)
    .await
    .expect_err("the install's funding needs --fund")
    .to_string();

    assert!(err.contains("--fund"), "{err}");
    assert_eq!(provider.get_transaction_count(deployer).await.unwrap(), 0);
    assert_eq!(
        provider.get_balance(deployer).await.unwrap(),
        deployer_balance
    );
    assert_eq!(
        provider.get_balance(CREATE2_DEPLOYER_SIGNER).await.unwrap(),
        U256::ZERO
    );
    assert!(provider
        .get_code_at(CREATE2_DEPLOYER)
        .await
        .unwrap()
        .is_empty());
}

/// `--fund` pays the keyless CREATE2 deployer's install on a chain without
/// it, `[funding]` or not, and the fresh apply deploys the stack.
#[tokio::test]
async fn fund_installs_the_create2_deployer_on_a_file_without_funding() {
    let anvil = spawn_bare_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), &anvil.endpoint());
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());

    let summary = apply_with(
        &path,
        apply::Options {
            confirm_fresh_deploy: true,
            fund: true,
            ..Default::default()
        },
    )
    .await;

    assert!(!provider
        .get_code_at(CREATE2_DEPLOYER)
        .await
        .unwrap()
        .is_empty());
    assert!(
        summary
            .deployed
            .iter()
            .any(|(c, _)| c == "contracts.factory"),
        "{:?}",
        summary.deployed
    );
}

/// `apply --fund` over a file without `[funding]`, on a chain that already
/// holds the CREATE2 deployer, has nothing to fund and is refused before
/// anything is sent: on a virgin chain the factory stays uninstalled.
#[tokio::test]
async fn apply_fund_without_a_funding_table_refuses_before_sending() {
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), &anvil.endpoint());
    let cfg = NetworkConfig::load(&path).expect("config loads");
    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    let err = Applier::connect(
        &cfg,
        &cfg.file_rpc(),
        &signer,
        apply::Options {
            confirm_fresh_deploy: true,
            fund: true,
            ..Default::default()
        },
    )
    .await
    .expect("apply connects")
    .run(&path)
    .await
    .expect_err("--fund names nothing to fund")
    .to_string();
    assert!(
        err.contains(&format!(
            "--fund given but {} declares no [funding]",
            path.display()
        )),
        "{err}"
    );
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    let deployer: Address = ANVIL_OWNER.parse().unwrap();
    assert_eq!(provider.get_transaction_count(deployer).await.unwrap(), 0);
    assert!(provider
        .get_code_at(factory_address())
        .await
        .unwrap()
        .is_empty());
}

/// Top-ups run last: an apply that stops at the Safes, the step before
/// them, sends none.
#[tokio::test]
async fn an_apply_that_stops_before_its_last_step_sends_no_top_up() {
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), &anvil.endpoint());
    declare_safes(&path, &SAFE_OWNERS, 2);
    declare_funding(&path, "e2e", E2E_WALLET, TOP_UP_TO_WEI);
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    let wallet: Address = E2E_WALLET.parse().unwrap();
    let held = U256::from(HELD_WEI);
    provider
        .anvil_set_balance(wallet, held)
        .await
        .expect("anvil_setBalance");
    provider
        .anvil_set_code(safes::PROXY_FACTORY, Bytes::from(vec![0x00]))
        .await
        .expect("anvil_setCode");
    let cfg = NetworkConfig::load(&path).expect("config loads");

    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    let err = Applier::connect(
        &cfg,
        &cfg.file_rpc(),
        &signer,
        apply::Options {
            confirm_fresh_deploy: true,
            fund: true,
            ..Default::default()
        },
    )
    .await
    .expect("apply connects")
    .run(&path)
    .await
    .expect_err("no Safe over another factory's code")
    .to_string();
    assert!(err.contains("no Safe v1.4.1 SafeProxyFactory"), "{err}");
    assert_eq!(provider.get_balance(wallet).await.unwrap(), held);
}

/// The `--fund` flag reaches apply: over a file that declares no
/// `[funding]`, the CLI refuses it before sending anything.
#[tokio::test]
async fn the_cli_refuses_fund_over_a_file_without_funding() {
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), &anvil.endpoint());

    let apply = Command::new(env!("CARGO_BIN_EXE_libid-deploy"))
        .arg("apply")
        .arg("--network")
        .arg(&path)
        .args(["--signer", ANVIL_KEY])
        .args(["--yes", "--confirm-fresh-deploy", "--fund"])
        .output()
        .expect("libid-deploy runs");
    let stderr = String::from_utf8_lossy(&apply.stderr);
    assert!(!apply.status.success(), "{stderr}");
    assert!(stderr.contains("--fund given but"), "{stderr}");
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    assert_eq!(provider.get_block_number().await.unwrap(), 0);
}

/// Opt `path` into the ERC-4337 EntryPoint v0.9, as the Eden files do.
fn declare_entry_point(path: &Path) {
    let mut body = std::fs::read_to_string(path).expect("read network file");
    body.push_str("\n[erc4337]\nentry_point = \"0.9\"\n");
    std::fs::write(path, body).expect("write network file");
}

/// A network without `[erc4337]` plans no EntryPoint line. One that opts in
/// plans it missing; apply sends the keyless CREATE2 deploy, which leaves
/// code at the EntryPoint and at the SenderCreator its constructor creates;
/// the next plan finds it present and the next apply sends nothing.
#[tokio::test]
async fn the_declared_entry_point_deploys_once_at_its_ethereum_address() {
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), &anvil.endpoint());
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    let release = EntryPointRelease::V0_9;

    let cfg = NetworkConfig::load(&path).expect("config loads");
    let undeclared = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    assert_eq!(undeclared.status_of(entry_point::COMPONENT), None);

    declare_entry_point(&path);
    let cfg = NetworkConfig::load(&path).expect("config loads");
    let fresh = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    assert_eq!(
        fresh.status_of(entry_point::COMPONENT),
        Some(Status::Deploy)
    );

    let summary = apply_with(
        &path,
        apply::Options {
            confirm_fresh_deploy: true,
            ..Default::default()
        },
    )
    .await;
    for (component, address) in [
        (entry_point::COMPONENT, release.address()),
        (
            entry_point::SENDER_CREATOR_COMPONENT,
            release.sender_creator(),
        ),
    ] {
        assert!(
            !provider.get_code_at(address).await.unwrap().is_empty(),
            "{component} has no code at {address:#x}"
        );
        assert!(
            summary.deployed.contains(&(component.to_string(), address)),
            "{component}: {:?}",
            summary.deployed
        );
    }

    let present = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    assert_eq!(present.status_of(entry_point::COMPONENT), Some(Status::Ok));
    let deployer: Address = ANVIL_OWNER.parse().unwrap();
    let nonce = provider.get_transaction_count(deployer).await.unwrap();
    let again = apply_with(&path, apply::Options::default()).await;
    assert!(again.deployed.is_empty(), "{:?}", again.deployed);
    assert_eq!(
        provider.get_transaction_count(deployer).await.unwrap(),
        nonce
    );
}

/// Anyone may send the keyless deploy first: apply then finds the
/// EntryPoint present and sends nothing for it.
#[tokio::test]
async fn an_entry_point_someone_else_deployed_is_left_as_it_is() {
    // The stack and the CREATE2 deployer it installs, before the opt-in.
    let applied = Applied::fresh().await;
    let provider = ProviderBuilder::new().connect_http(applied.anvil.endpoint_url());
    let release = EntryPointRelease::V0_9;

    let stranger = Address::repeat_byte(0x45);
    provider
        .anvil_set_balance(stranger, Unit::ETHER.wei())
        .await
        .expect("anvil_setBalance");
    provider
        .anvil_impersonate_account(stranger)
        .await
        .expect("anvil_impersonateAccount");
    let tx = TransactionRequest::default()
        .from(stranger)
        .to(CREATE2_DEPLOYER)
        .input(release.deploy_input().expect("init code").into());
    let receipt = provider
        .send_transaction(tx)
        .await
        .expect("the stranger's deploy")
        .get_receipt()
        .await
        .expect("receipt");
    assert!(receipt.status(), "{receipt:?}");
    provider
        .anvil_stop_impersonating_account(stranger)
        .await
        .expect("anvil_stopImpersonatingAccount");

    declare_entry_point(&applied.path);
    let cfg = NetworkConfig::load(&applied.path).expect("config loads");
    let plan = Plan::build(&cfg, &cfg.file_rpc()).await.expect("plan");
    assert_eq!(plan.status_of(entry_point::COMPONENT), Some(Status::Ok));
    let deployer: Address = ANVIL_OWNER.parse().unwrap();
    let nonce = provider.get_transaction_count(deployer).await.unwrap();
    let summary = apply_with(&applied.path, apply::Options::default()).await;
    assert!(summary.deployed.is_empty(), "{:?}", summary.deployed);
    assert_eq!(
        provider.get_transaction_count(deployer).await.unwrap(),
        nonce
    );
}

/// `write_network_file` without its Telegram lines: a network that does not
/// launch Telegram.
fn write_network_file_without_telegram(dir: &Path, rpc: &str) -> PathBuf {
    let path = write_network_file(dir, rpc);
    let text = std::fs::read_to_string(&path).expect("read network file");
    let kept: String = text
        .lines()
        .filter(|line| !line.starts_with("telegram_"))
        .map(|line| format!("{line}\n"))
        .collect();
    std::fs::write(&path, kept).expect("write network file");
    path
}

/// A network that declares no Telegram contract converges without one: a
/// Telegram upgrade there is refused before anything is sent, then a fresh
/// apply lands every declared contract and no Telegram Platform Verifier,
/// root list or circuit verifier, and the plan after it names no Telegram
/// line.
#[tokio::test]
async fn a_network_without_telegram_deploys_no_telegram_contract() {
    let anvil = spawn_anvil();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file_without_telegram(dir.path(), &anvil.endpoint());
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    let deployer: Address = ANVIL_OWNER.parse().unwrap();
    let cfg = NetworkConfig::load(&path).expect("config loads");
    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");

    let err = Applier::connect(
        &cfg,
        &cfg.file_rpc(),
        &signer,
        apply::Options {
            confirm_fresh_deploy: true,
            upgrades: vec![apply::Upgrade::TelegramPlatformVerifier],
            ..Default::default()
        },
    )
    .await
    .expect("apply connects")
    .run(&path)
    .await
    .expect_err("the network declares no Telegram contract")
    .to_string();
    assert!(
        err.contains(&format!(
            "--upgrade names TelegramPlatformVerifier, but {} declares no \
             contracts.telegram_platform_verifier — nothing was sent",
            path.display()
        )),
        "{err}"
    );
    assert_eq!(provider.get_transaction_count(deployer).await.unwrap(), 0);

    apply_with(
        &path,
        apply::Options {
            confirm_fresh_deploy: true,
            ..Default::default()
        },
    )
    .await;
    assert_declared_and_present(&provider, &cfg).await;
    let factory = factory_address();
    for name in [names::TELEGRAM_PLATFORM_VERIFIER, names::TELEGRAM_JWT_ROOTS] {
        let address = predict_address(factory, name);
        assert!(
            provider.get_code_at(address).await.unwrap().is_empty(),
            "{name} has code at {address:#x}"
        );
    }
    assert!(provider
        .get_code_at(Circuit::OidcTelegram.verifier_address())
        .await
        .unwrap()
        .is_empty());
    assert!(!provider
        .get_code_at(Circuit::OidcGoogle.verifier_address())
        .await
        .unwrap()
        .is_empty());

    let plan = Plan::build(&cfg, &cfg.file_rpc())
        .await
        .expect("plan builds");
    assert!(!plan.has_deploys(), "{}", plan.render());
    assert!(
        !plan.render().to_lowercase().contains("telegram"),
        "{}",
        plan.render()
    );
}

/// An endpoint that quotes the base fee 1000 times over fills a fee far
/// above the network's cap: apply refuses its first send, sends nothing and
/// fails, naming the network, the cap and the fee but not the endpoint.
#[tokio::test]
async fn apply_sends_nothing_above_the_fee_cap_whatever_the_endpoint_quotes() {
    let anvil = spawn_anvil();
    let quoting = SkewedRpc::start(anvil.endpoint_url(), Skew::BaseFeeTimes(1_000)).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_network_file(dir.path(), quoting.endpoint());
    let cfg = NetworkConfig::load(&path).expect("config loads");
    let signer = SignerSource::from_spec(ANVIL_KEY).expect("local signer");
    let options = apply::Options {
        confirm_fresh_deploy: true,
        ..Default::default()
    };
    let err = Applier::connect(&cfg, &cfg.file_rpc(), &signer, options)
        .await
        .expect("apply connects")
        .run(&path)
        .await
        .expect_err("the first send is refused")
        .to_string();
    assert!(
        err.contains("anvil-local: refusing to send a transaction at ")
            && err.contains(&format!(
                "above max_fee_per_gas {ANVIL_MAX_FEE_PER_GAS} wei — nothing was sent"
            ))
            && !err.contains(quoting.endpoint()),
        "got: {err}"
    );
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    let owner: Address = ANVIL_OWNER.parse().expect("owner address");
    assert_eq!(
        provider.get_transaction_count(owner).await.expect("nonce"),
        0,
        "the deployer sent nothing"
    );
}
