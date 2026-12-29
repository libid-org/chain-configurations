//! Converge a chain onto the network file: deploy whatever the CHAIN lacks
//! (in dependency order), re-send the idempotent configuration ops, and
//! perform any explicitly requested upgrades.
//!
//! The file pre-declares every canonical address (validated to equal
//! `predict_address(factory, name)` at load), so apply reads presence from
//! chain state (`eth_getCode` at the declared address / the factory's
//! `deployedAt` record) and NEVER rewrites the file — after an apply the
//! config is byte-identical to before it.
//!
//! The flow is FACTORY-FIRST: step 0 makes sure the keyless CREATE2
//! deployer and the deterministic `LibidFactory` exist (installing them
//! where missing), verifies the factory sits at exactly its predicted
//! canonical address (the CANARY — a mismatch means the chain derives
//! CREATE2 addresses differently and the run aborts), and then every entry
//! contract deploys THROUGH the factory via CREATE3 under its canonical
//! name from [`crate::names`], so its address is a pure function of the
//! name — identical on every network. Implementations stay plain CREATE
//! deploys: their addresses are referenced by a proxy slot, not canonical,
//! and upgrades replace them without moving any entry address.
//!
//! The stack order is `script/Deploy.s.sol`'s: the Notary Service every
//! notarized session is authenticated through, the Proof Verifier the
//! identity registry dispatches bindings through, the identity registry
//! itself, and the Google JWT root list that pays the Notary Service for
//! each rotation. Three steps that script does not have: the handle escrow,
//! right after the identity registry it resolves through; the referral
//! splitter, where the network declares one, right after the escrow it pays
//! through ([`crate::splitter`]); and at the end the ceremony circuits'
//! Honk verifiers and a Platform Verifier per platform pinned to one of them
//! and registered into the Supported Version Set, without which the
//! registry accepts no binding for the platform. The declared Safes come
//! next ([`crate::safes`]), and the top-ups last
//! ([`crate::funding`]), so a run that fails before them sends no funds.

mod entry_point;
mod funding;
mod repoint;
mod safes;
mod splitter;

pub use repoint::{
    Repoint,
    Repointed,
    Target,
};

use std::{
    collections::BTreeMap,
    fmt,
    future::Future,
    path::Path,
    str::FromStr,
    time::Duration,
};

use alloy::{
    contract::{
        CallBuilder,
        CallDecoder,
        RawCallBuilder,
    },
    network::{
        EthereumWallet,
        TransactionBuilder,
    },
    primitives::{
        utils::Unit,
        Address,
        Bytes,
        U256,
    },
    providers::{
        ext::AnvilApi,
        DynProvider,
        Provider,
        ProviderBuilder,
    },
    rpc::{
        client::ClientBuilder,
        types::{
            TransactionReceipt,
            TransactionRequest,
        },
    },
    sol_types::{
        SolCall,
        SolValue,
    },
};
use anyhow::{
    anyhow,
    bail,
    Context,
    Result,
};
use futures_util::future::join_all;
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
        factory::LibidFactory,
        identity::IdentityRegistry,
        proxy::IUUPSUpgradeable,
    },
    deploy::{
        deploy_contract_from,
        Mined,
        ProxyReads,
    },
    factory::{
        ensure_create2_deployer,
        predict_address,
        FactoryGenesis,
        CREATE2_DEPLOYER,
        CREATE2_DEPLOYER_FUNDING_WEI,
        CREATE2_DEPLOYER_SIGNER,
    },
    landed::Landed,
    send_once,
    Artifacts,
};
use tokio::time::timeout;

use crate::{
    circuits::{
        Circuit,
        Site,
        Verifiers,
        Wired,
    },
    config::{
        DeclaredAddress,
        NetworkConfig,
        Stack,
    },
    fee_cap::FeeCap,
    funding::TopUp,
    names,
    platforms::{
        self,
        JwtRootsList,
        Platform,
        LAUNCH_VERIFIER_VERSION,
    },
    rpc::{
        DevChain,
        RpcEndpoint,
    },
    signer::SignerSource,
    splitter::Version,
};

/// A component an operator can explicitly upgrade. Every one is a UUPS
/// proxy: the implementation is replaced and the entry address, its
/// storage and its owner all survive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upgrade {
    /// The Notary Service — the trusted key set and the fee survive.
    NotaryService,
    /// The Proof Verifier — the Supported Version Set survives.
    ProofVerifier,
    /// The identity registry — every binding survives.
    IdentityRegistry,
    /// The handle escrow — every deposit, and the identity registry it
    /// resolves through, survive.
    HandleEscrow,
    /// The Google JWT root list — both key generations survive.
    GoogleJwtRoots,
    /// The Telegram JWT root list.
    TelegramJwtRoots,
    /// The `x/v1` Platform Verifier — its trust roots survive.
    /// Registration is not touched: the Proof Verifier points at the
    /// proxy, which does not move.
    XPlatformVerifier,
    /// The `github/v1` Platform Verifier.
    GitHubPlatformVerifier,
    /// The `google/v1` Platform Verifier.
    GooglePlatformVerifier,
    /// The `telegram/v1` Platform Verifier.
    TelegramPlatformVerifier,
    /// The upgradeable referral splitter, onto an implementation taking
    /// fees from the declared identity registry and paying through its
    /// escrow — its owner and settings survive. Refused where the network
    /// declares the first splitter, which is no proxy.
    ReferralSplitter,
}

impl Upgrade {
    /// The proxy's `[contracts]` key.
    pub fn contracts_key(self) -> &'static str {
        match self {
            Self::NotaryService => "notary_service",
            Self::ProofVerifier => "ceremony_proof_verifier",
            Self::IdentityRegistry => "identity_registry",
            Self::HandleEscrow => "handle_escrow",
            Self::GoogleJwtRoots => platforms::GOOGLE_JWT_ROOTS.contracts_key,
            Self::TelegramJwtRoots => platforms::TELEGRAM_JWT_ROOTS.contracts_key,
            Self::XPlatformVerifier => platforms::X.contracts_key,
            Self::GitHubPlatformVerifier => platforms::GITHUB.contracts_key,
            Self::GooglePlatformVerifier => platforms::GOOGLE.contracts_key,
            Self::TelegramPlatformVerifier => platforms::TELEGRAM.contracts_key,
            Self::ReferralSplitter => "referral_splitter",
        }
    }

    /// The compiled contract whose implementation is redeployed.
    pub fn contract(self) -> &'static str {
        match self {
            Self::NotaryService => "NotaryService",
            Self::ProofVerifier => "CeremonyProofVerifier",
            Self::IdentityRegistry => "IdentityRegistry",
            Self::HandleEscrow => "HandleEscrow",
            Self::GoogleJwtRoots => platforms::GOOGLE_JWT_ROOTS.contract,
            Self::TelegramJwtRoots => platforms::TELEGRAM_JWT_ROOTS.contract,
            Self::XPlatformVerifier => platforms::X.contract(),
            Self::GitHubPlatformVerifier => platforms::GITHUB.contract(),
            Self::GooglePlatformVerifier => platforms::GOOGLE.contract(),
            Self::TelegramPlatformVerifier => platforms::TELEGRAM.contract(),
            Self::ReferralSplitter => Version::UPGRADEABLE.contract,
        }
    }

    /// Every value `--upgrade` accepts, for the CLI help and the error.
    pub const VALUES: &'static [&'static str] = &[
        "notary-service",
        "proof-verifier",
        "identity-registry",
        "handle-escrow",
        "google-jwt-roots",
        "telegram-jwt-roots",
        "x-platform-verifier",
        "github-platform-verifier",
        "google-platform-verifier",
        "telegram-platform-verifier",
        "referral-splitter",
    ];
}

impl fmt::Display for Upgrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotaryService => "notary-service",
            Self::ProofVerifier => "proof-verifier",
            Self::IdentityRegistry => "identity-registry",
            Self::HandleEscrow => "handle-escrow",
            Self::GoogleJwtRoots => "google-jwt-roots",
            Self::TelegramJwtRoots => "telegram-jwt-roots",
            Self::XPlatformVerifier => "x-platform-verifier",
            Self::GitHubPlatformVerifier => "github-platform-verifier",
            Self::GooglePlatformVerifier => "google-platform-verifier",
            Self::TelegramPlatformVerifier => "telegram-platform-verifier",
            Self::ReferralSplitter => "referral-splitter",
        })
    }
}

impl FromStr for Upgrade {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim() {
            "notary-service" => Ok(Self::NotaryService),
            "proof-verifier" => Ok(Self::ProofVerifier),
            "identity-registry" => Ok(Self::IdentityRegistry),
            "handle-escrow" => Ok(Self::HandleEscrow),
            "google-jwt-roots" => Ok(Self::GoogleJwtRoots),
            "telegram-jwt-roots" => Ok(Self::TelegramJwtRoots),
            "x-platform-verifier" => Ok(Self::XPlatformVerifier),
            "github-platform-verifier" => Ok(Self::GitHubPlatformVerifier),
            "google-platform-verifier" => Ok(Self::GooglePlatformVerifier),
            "telegram-platform-verifier" => Ok(Self::TelegramPlatformVerifier),
            "referral-splitter" => Ok(Self::ReferralSplitter),
            other => bail!(
                "unknown upgrade component '{other}' (expected {})",
                Self::VALUES.join(", ")
            ),
        }
    }
}

/// Options for [`Applier::run`].
#[derive(Debug, Default)]
pub struct Options {
    /// Components to explicitly upgrade.
    pub upgrades: Vec<Upgrade>,
    /// Required when the FACTORY has no code on-chain (a virgin network):
    /// that first apply publishes the entire declared stack. With the
    /// factory present, apply converges incrementally without the flag.
    pub confirm_fresh_deploy: bool,
    /// Send each `[funding.<name>]` address below its target the
    /// shortfall, and on a chain without the keyless CREATE2 deployer, its
    /// one-time signer the install's cost. Without it apply sends no
    /// top-up, reports each shortfall, and refuses a chain without the
    /// deployer before anything is sent; with it, a file that declares no
    /// `[funding]` on a chain that has the deployer is refused before
    /// anything is sent.
    pub fund: bool,
}

/// What an apply run did. The network file is declarative and NEVER
/// rewritten, so there is nothing to report about it: every deployed
/// component landed at exactly the address the file already declares.
#[derive(Debug, Default)]
pub struct Summary {
    /// Freshly deployed components, as `(component, address)`.
    pub deployed: Vec<(String, Address)>,
    /// Explicitly upgraded components.
    pub upgraded: Vec<String>,
    /// On-chain configuration changes beyond the always-resent idempotent
    /// ops — signer and fee convergence, wiring, ownership handovers.
    pub configured: Vec<String>,
    /// Top-ups sent under `--fund`.
    pub funded: Vec<TopUp>,
    /// Addresses below their target that a run without `--fund` left
    /// as they were.
    pub underfunded: Vec<TopUp>,
}

impl Summary {
    /// Render for humans / the CI step summary.
    pub fn render(&self) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        if self.deployed.is_empty() {
            let _ = writeln!(out, "Deployed: none");
        } else {
            let _ =
                writeln!(out, "Deployed (all at their declared canonical addresses):");
            for (component, addr) in &self.deployed {
                let _ = writeln!(out, "  {component} = {addr:#x}");
            }
        }
        if self.upgraded.is_empty() {
            let _ = writeln!(out, "Upgraded: none");
        } else {
            let _ = writeln!(out, "Upgraded: {}", self.upgraded.join(", "));
        }
        if !self.configured.is_empty() {
            let _ = writeln!(out, "Configured: {}", self.configured.join(", "));
        }
        for top_up in &self.funded {
            let _ = writeln!(
                out,
                "Funded: {} {:#x} {} -> {} wei (sent {} wei)",
                top_up.funding.component(),
                top_up.funding.address,
                top_up.balance,
                top_up.funding.target,
                top_up.amount()
            );
        }
        for top_up in &self.underfunded {
            let _ = writeln!(
                out,
                "Below its funding target: {} {:#x} holds {} wei, tops up to {} wei — \
                 apply --fund sends {} wei",
                top_up.funding.component(),
                top_up.funding.address,
                top_up.balance,
                top_up.funding.target,
                top_up.amount()
            );
        }
        let _ = writeln!(out, "Config: declarative — never rewritten");
        out
    }
}

/// Converges the chain behind one endpoint onto one network file, signing
/// as its deployer. The file is never rewritten, and the endpoint decides
/// nothing about what is deployed: the file's chain id is enforced against
/// whatever answers.
pub struct Applier<'a> {
    provider: DynProvider,
    /// The newest block a receipt of this run named, as `provider` holds it.
    landed: Landed,
    artifacts: Artifacts,
    cfg: &'a NetworkConfig,
    /// The deployer's canonical factory.
    factory: Address,
    sender: Address,
    stack: Stack,
    opts: Options,
    summary: Summary,
    /// Circuit -> where its verifier is, located once before any circuit
    /// verifier or Platform Verifier is deployed or rotated, so one this run
    /// deploys or rotates does not move the answer for the platform after
    /// it.
    circuits: BTreeMap<Circuit, Site>,
}

/// How long a send waits for its receipt: a transaction that the node
/// dropped, or another took the nonce of, never has one.
const RECEIPT_DEADLINE: Duration = Duration::from_secs(300);

impl<'a> Applier<'a> {
    /// Sign with `signer` against `rpc`, once it reports the chain id `cfg`
    /// declares.
    pub async fn connect(
        cfg: &'a NetworkConfig,
        rpc: &RpcEndpoint,
        signer: &SignerSource,
        opts: Options,
    ) -> Result<Self> {
        let (wallet, sender) = signer.build_wallet(None).await?;
        tracing::info!(signer = %signer.describe(), "signing");
        Self::over(cfg, rpc, Some(wallet), sender, opts).await
    }

    /// Reads as the declared owner, or as the deployer where the file declares
    /// none, and signs nothing: what it checks is what a run signed by that
    /// key would send.
    pub async fn read_only(cfg: &'a NetworkConfig, rpc: &RpcEndpoint) -> Result<Self> {
        let sender = match cfg.accounts.owner_address() {
            Some(owner) => owner,
            None => cfg.accounts.deployer_address()?,
        };
        Self::over(cfg, rpc, None, sender, Options::default()).await
    }

    async fn over(
        cfg: &'a NetworkConfig,
        rpc: &RpcEndpoint,
        wallet: Option<EthereumWallet>,
        sender: Address,
        opts: Options,
    ) -> Result<Self> {
        tracing::info!(
            %sender,
            rpc = %rpc.describe(),
            max_fee_per_gas = cfg.network.max_fee_per_gas,
            "connecting"
        );
        // No signed send goes out above the network's fee cap, whatever the
        // endpoint quotes. Every state read and estimate after a receipt goes to that receipt's
        // block, retried while the backend lacks it: a load-balanced endpoint
        // can answer `latest` from a backend one block behind. A send is never retried:
        // the node may have taken the one whose answer is lost.
        let landed = Landed::default();
        let client = rpc.client(
            ClientBuilder::default()
                .layer(FeeCap::new(
                    cfg.network.name.clone(),
                    cfg.network.max_fee_per_gas,
                ))
                .layer(landed.clone())
                .layer(Landed::retry()),
        );
        let builder = ProviderBuilder::new();
        let provider = match wallet {
            Some(wallet) => builder.wallet(wallet).connect_client(client).erased(),
            None => builder.connect_client(client).erased(),
        };

        let chain_id = provider.get_chain_id().await.map_err(|e| {
            anyhow!("failed to read the chain id from {}: {e}", rpc.describe())
        })?;
        if chain_id != cfg.network.chain_id {
            bail!(
                "chain id mismatch: {} expects {}, {} reports {chain_id} — refusing to \
                 send anything",
                cfg.network.name,
                cfg.network.chain_id,
                rpc.describe()
            );
        }

        let artifacts = Artifacts::embedded();
        let factory = cfg.accounts.factory_genesis()?.address(&artifacts)?;
        Ok(Self {
            provider,
            landed,
            artifacts,
            cfg,
            factory,
            sender,
            stack: cfg.contracts.stack()?,
            opts,
            summary: Summary::default(),
            circuits: BTreeMap::new(),
        })
    }

    /// Converge the chain onto the file at `path`, which errors name.
    pub async fn run(mut self, path: &Path) -> Result<Summary> {
        // The signer must be the declared deployer: it is the factory's
        // genesis admin, the only key `factory.deploy` accepts, and what
        // every canonical address in the file was predicted from.
        let genesis = self.cfg.accounts.factory_genesis()?;
        if self.sender != genesis.admin {
            bail!(
                "apply signs as {:#x} but accounts.deployer of '{}' is {:#x} — the \
                 signer must be the deployer key: its factory, and every address \
                 declared in {}, follow from that key",
                self.sender,
                self.cfg.network.name,
                genesis.admin,
                path.display()
            );
        }
        if self.opts.fund
            && self.cfg.funding.is_empty()
            && self.code_present(CREATE2_DEPLOYER).await?
        {
            bail!(
                "--fund given but {} declares no [funding] and the CREATE2 deployer \
                 is installed, so there is nothing to fund — nothing was sent",
                path.display()
            );
        }
        // An upgrade of a contract this network does not launch would run
        // nowhere, one with no implementation to replace changes nothing,
        // and one named twice is a mistake in the list; refuse each before
        // anything is sent.
        for (i, upgrade) in self.opts.upgrades.iter().enumerate() {
            if self.opts.upgrades[..i].contains(upgrade) {
                bail!("--upgrade names {upgrade} twice — nothing was sent");
            }
            let key = upgrade.contracts_key();
            if self
                .cfg
                .contracts
                .declared(key)
                .and_then(DeclaredAddress::get)
                .is_none()
            {
                bail!(
                    "--upgrade names {}, but {} declares no contracts.{key} — \
                     nothing was sent",
                    upgrade.contract(),
                    path.display()
                );
            }
            self.implementation_code(*upgrade)
                .context("--upgrade refused: nothing was sent")?;
        }

        let notary_signer = self.cfg.accounts.notary_address()?;
        let notary_fee = self.cfg.notary_service.fee()?;
        // The operational owner the factory should END up with; defaults
        // to the deployer.
        let operational_owner = self.cfg.accounts.owner_address().unwrap_or(self.sender);

        // The keys of a service that is there change before any other send.
        // One this run upgrades first may not answer yet: its keys follow the
        // upgrade.
        let notary_service = self.stack.notary_service;
        if self.settled(
            Upgrade::NotaryService,
            self.code_present(notary_service).await?,
        ) {
            self.notary_keys().await?;
        }

        self.install_factory(genesis, path).await?;

        // ── Presence: what does the CHAIN have, of what the file declares? ─
        // Deployed-vs-not is read from chain state at the declared
        // (canonical, validated) addresses — config emptiness no longer
        // means anything.
        let stack = self.stack;
        let notary_service_present = self.code_present(stack.notary_service).await?;
        let proof_verifier_present = self.code_present(stack.proof_verifier).await?;
        let identity_registry_present =
            self.code_present(stack.identity_registry).await?;
        let handle_escrow_present = self.code_present(stack.handle_escrow).await?;

        // Does anything need `factory.deploy` (owner-gated)? Only then must
        // the apply signer own the factory: it does from genesis, unless an
        // earlier apply handed the factory to a different operational owner.
        let mut needs_factory_deploy = !(notary_service_present
            && proof_verifier_present
            && identity_registry_present
            && handle_escrow_present);
        needs_factory_deploy |= self.splitter_deploys(identity_registry_present).await?;
        let mut roots_lists = Vec::new();
        for list in self.cfg.contracts.jwt_roots_lists()? {
            let declared = self.cfg.contracts.address(list.contracts_key)?;
            let present = self.code_present(declared).await?;
            needs_factory_deploy |= !present;
            roots_lists.push((list, present));
        }
        for platform in self.cfg.contracts.launched()? {
            let declared = self.cfg.contracts.address(platform.contracts_key)?;
            needs_factory_deploy |= !self.code_present(declared).await?;
        }
        // A circuit verifier no Platform Verifier uses yet deploys through
        // the factory too, under a name carrying the pinned circuits release.
        for circuit in self.cfg.contracts.circuits()? {
            let site = self.verifiers().site(circuit).await?;
            if let Site::Named { address, .. } = site {
                needs_factory_deploy |= !self.code_present(address).await?;
            }
            self.circuits.insert(circuit, site);
        }
        if needs_factory_deploy {
            self.ensure_factory_ownership().await?;
        }

        self.notary_service(notary_service_present, notary_signer, notary_fee)
            .await?;
        self.proof_verifier(proof_verifier_present).await?;
        self.identity_registry(identity_registry_present).await?;
        self.handle_escrow(handle_escrow_present).await?;
        self.referral_splitter().await?;
        self.jwt_roots(&roots_lists).await?;

        // ── 6. A Platform Verifier per platform, on its circuit's verifier ─
        for platform in self.cfg.contracts.launched()? {
            self.platform_verifier(platform).await?;
        }
        self.check_accepts_bindings().await?;

        // Every requested upgrade ran inside its component's section above;
        // a component none of them owns would have been silently dropped.
        if self.summary.upgraded.len() != self.opts.upgrades.len() {
            bail!(
                "{} upgrade(s) requested, {} applied — a requested component has \
                 no section in apply",
                self.opts.upgrades.len(),
                self.summary.upgraded.len()
            );
        }

        // ── Factory ownership converges to the declared operational owner ─
        self.converge_factory_owner(operational_owner).await?;

        self.safes().await?;
        self.entry_point().await?;
        self.funding().await?;

        // Nothing is recorded back: the file already declares every
        // canonical address and the chain records the rest.
        Ok(self.summary)
    }

    /// Step 0, the deterministic-deployment substrate. The keyless CREATE2
    /// deployer and the LibidFactory are the hard onboarding gate: a chain
    /// that cannot host them cannot host the stack.
    async fn install_factory(
        &mut self,
        genesis: FactoryGenesis,
        path: &Path,
    ) -> Result<()> {
        let predicted_factory = self.factory;
        let factory_was_present = self.code_present(predicted_factory).await?;

        // The fresh-deploy guard keys on CHAIN STATE, not config emptiness:
        // a factory with no code means a virgin network, and this apply
        // would publish the entire declared stack.
        if !factory_was_present && !self.opts.confirm_fresh_deploy {
            bail!(
                "the LibidFactory has no code at its canonical address \
                 {predicted_factory:#x} on '{}' — this chain is VIRGIN, so this apply \
                 would be a FRESH DEPLOY of the whole stack declared in {}. Re-run \
                 with --confirm-fresh-deploy if the network is genuinely new; once \
                 the factory exists, apply converges incrementally without the flag.",
                self.cfg.network.name,
                path.display()
            );
        }

        // Installing the keyless deployer pays its one-time signer from the
        // deployer, so like every other transfer it waits for --fund.
        if !self.opts.fund && !self.code_present(CREATE2_DEPLOYER).await? {
            bail!(
                "the canonical CREATE2 deployer {CREATE2_DEPLOYER:#x} has no code on \
                 '{}' — installing it sends its keyless signer up to \
                 {CREATE2_DEPLOYER_FUNDING_WEI} wei from the deployer. Re-run with \
                 --fund to pay it; it was not installed.",
                self.cfg.network.name
            );
        }
        let install = format!(
            "CREATE2 deployer install (a payment to {CREATE2_DEPLOYER_SIGNER:#x}, then \
             that account's own transaction)"
        );
        self.receipt_of(&install, ensure_create2_deployer(&self.provider))
            .await
            .context("the canonical CREATE2 deployer is the onboarding gate")?;
        let installed = genesis.ensure(&self.provider, &self.artifacts);
        let libid_factory = self.receipt_of("LibidFactory install", installed).await?;

        // CANARY: after any install the factory must sit at exactly the
        // predicted address. A mismatch (or missing code) means the chain
        // does not derive CREATE2 addresses the standard way — every
        // "deterministic" address downstream would be wrong, so abort before
        // sending anything.
        if libid_factory != predicted_factory
            || !self.code_present(predicted_factory).await?
        {
            bail!(
                "FACTORY CANARY FAILED: the LibidFactory is not at its canonical \
                 predicted address {predicted_factory:#x} (got {libid_factory:#x}). \
                 This chain does not derive CREATE2 addresses the standard way \
                 (zkSync-Era-style derivation?), so cross-network address parity is \
                 impossible here — refusing to proceed."
            );
        }
        if !factory_was_present {
            tracing::info!(%libid_factory, "LibidFactory installed at its canonical address");
            self.summary
                .deployed
                .push(("contracts.factory".into(), libid_factory));
        }
        Ok(())
    }

    /// Step 1, the Notary Service: everything else takes its proxy address.
    async fn notary_service(
        &mut self,
        present: bool,
        notary_signer: Address,
        notary_fee: U256,
    ) -> Result<()> {
        let notary_service = self.stack.notary_service;
        if !present {
            let addr = self
                .deploy_named_proxy(
                    names::NOTARY_SERVICE,
                    "NotaryService",
                    NotaryService::initializeCall {
                        owner_: self.sender,
                        notary_: notary_signer,
                        fee_: notary_fee,
                    }
                    .abi_encode()
                    .into(),
                )
                .await?;
            tracing::info!(
                %addr,
                name = names::NOTARY_SERVICE,
                "NotaryService proxy deployed"
            );
            debug_assert_eq!(addr, notary_service);
            self.summary
                .deployed
                .push(("contracts.notary_service".into(), addr));
        }

        self.upgrade_if_requested(Upgrade::NotaryService, notary_service)
            .await?;

        self.notary_keys().await?;

        let service = NotaryService::new(notary_service, &self.provider);
        let on_chain_fee = service
            .fee()
            .call()
            .await
            .map_err(|e| anyhow!("NotaryService.fee read failed: {e}"))?;
        if on_chain_fee != notary_fee {
            self.send(service.setFee(notary_fee), "NotaryService.setFee")
                .await?;
            tracing::info!(from_wei = %on_chain_fee, to_wei = %notary_fee, "notary fee set");
            self.summary
                .configured
                .push(format!("notary fee {on_chain_fee} -> {notary_fee} wei"));
        }

        if let Some(recipient) = self.cfg.notary_service.fee_recipient.get() {
            let on_chain_recipient =
                service.feeRecipient().call().await.map_err(|e| {
                    anyhow!("NotaryService.feeRecipient read failed: {e}")
                })?;
            if on_chain_recipient != recipient {
                self.send(
                    service.setFeeRecipient(recipient),
                    "NotaryService.setFeeRecipient",
                )
                .await?;
                tracing::info!(
                    from = %on_chain_recipient,
                    to = %recipient,
                    "notary fee recipient set"
                );
                self.summary.configured.push(format!(
                    "notary fee recipient {on_chain_recipient:#x} -> {recipient:#x}"
                ));
            }
        }
        Ok(())
    }

    /// The Notary Service trusts none of the retired signers, and the declared
    /// one unless it is retired. The retired ones go first, so a run that
    /// stops later has taken them out. The file names each key once, so no
    /// send changes the answer read for another key.
    async fn notary_keys(&mut self) -> Result<()> {
        let accounts = &self.cfg.accounts;
        let retired = accounts.retired_notaries.iter().map(|key| (*key, false));
        let wanted: Vec<_> = retired
            .chain(accounts.trusted_notary()?.map(|signer| (signer, true)))
            .collect();
        let trusts =
            join_all(wanted.iter().map(|(key, _)| self.trusts_notary(*key))).await;
        for ((key, trusted), on_chain) in wanted.into_iter().zip(trusts) {
            // A read that failed stops the run at its key's turn, after the
            // sends for the keys before it.
            if on_chain? != trusted {
                self.set_notary(key, trusted).await?;
            }
        }
        Ok(())
    }

    /// Whether the Notary Service trusts `key`.
    async fn trusts_notary(&self, key: Address) -> Result<bool> {
        NotaryService::new(self.stack.notary_service, &self.provider)
            .isTrustedNotary(key)
            .call()
            .await
            .map_err(|e| anyhow!("NotaryService.isTrustedNotary read failed: {e}"))
    }

    /// Send `setNotary` for `key`, and check at the receipt's block that it
    /// took.
    async fn set_notary(&mut self, key: Address, trusted: bool) -> Result<()> {
        let service = NotaryService::new(self.stack.notary_service, &self.provider);
        let receipt = self
            .send(service.setNotary(key, trusted), "NotaryService.setNotary")
            .await?;
        let on_chain = service
            .isTrustedNotary(key)
            .block(receipt.block())
            .call()
            .await
            .map_err(|e| anyhow!("NotaryService.isTrustedNotary read failed: {e}"))?;
        let word = if trusted {
            "trusted"
        } else {
            "no longer trusted"
        };
        if on_chain != trusted {
            bail!(
                "NotaryService.setNotary landed, but notary key {key:#x} is not {word}"
            );
        }
        tracing::info!(%key, trusted, "notary key set");
        self.summary
            .configured
            .push(format!("notary key {key:#x} {word}"));
        Ok(())
    }

    /// Step 2, the Proof Verifier the identity registry dispatches through.
    async fn proof_verifier(&mut self, present: bool) -> Result<()> {
        let proof_verifier = self.stack.proof_verifier;
        if !present {
            let addr = self
                .deploy_named_proxy(
                    names::CEREMONY_PROOF_VERIFIER,
                    "CeremonyProofVerifier",
                    CeremonyProofVerifier::initializeCall {
                        owner_: self.sender,
                    }
                    .abi_encode()
                    .into(),
                )
                .await?;
            tracing::info!(
                %addr,
                name = names::CEREMONY_PROOF_VERIFIER,
                "CeremonyProofVerifier proxy deployed"
            );
            debug_assert_eq!(addr, proof_verifier);
            self.summary
                .deployed
                .push(("contracts.ceremony_proof_verifier".into(), addr));
        }

        self.upgrade_if_requested(Upgrade::ProofVerifier, proof_verifier)
            .await
    }

    /// Step 3, the identity registry, dispatching through the Proof Verifier.
    async fn identity_registry(&mut self, present: bool) -> Result<()> {
        let Stack {
            identity_registry,
            proof_verifier,
            ..
        } = self.stack;
        if !present {
            let addr = self
                .deploy_named_proxy(
                    names::IDENTITY_REGISTRY,
                    "IdentityRegistry",
                    IdentityRegistry::initializeCall {
                        owner_: self.sender,
                    }
                    .abi_encode()
                    .into(),
                )
                .await?;
            tracing::info!(
                %addr,
                name = names::IDENTITY_REGISTRY,
                "IdentityRegistry proxy deployed"
            );
            debug_assert_eq!(addr, identity_registry);
            self.summary
                .deployed
                .push(("contracts.identity_registry".into(), addr));
        }

        self.upgrade_if_requested(Upgrade::IdentityRegistry, identity_registry)
            .await?;

        let registry = IdentityRegistry::new(identity_registry, &self.provider);
        let wired =
            registry.proofVerifier().call().await.map_err(|e| {
                anyhow!("IdentityRegistry.proofVerifier read failed: {e}")
            })?;
        if wired != proof_verifier {
            self.send(
                registry.setProofVerifier(proof_verifier),
                "IdentityRegistry.setProofVerifier",
            )
            .await?;
            tracing::info!(%proof_verifier, "IdentityRegistry dispatches through the proof verifier");
            self.summary.configured.push(format!(
                "identity registry -> proof verifier {proof_verifier:#x}"
            ));
        }
        Ok(())
    }

    /// Step 4, the handle escrow, bound to the identity registry. `initialize`
    /// refuses a registry whose `nodeKeyed()` is not true, so the registry
    /// and any upgrade of it land first.
    async fn handle_escrow(&mut self, present: bool) -> Result<()> {
        let Stack {
            handle_escrow,
            identity_registry,
            ..
        } = self.stack;
        if !present {
            let addr = self
                .deploy_named_proxy(
                    names::HANDLE_ESCROW,
                    "HandleEscrow",
                    HandleEscrow::initializeCall {
                        owner_: self.sender,
                        registry_: identity_registry,
                    }
                    .abi_encode()
                    .into(),
                )
                .await?;
            tracing::info!(
                %addr,
                name = names::HANDLE_ESCROW,
                %identity_registry,
                "HandleEscrow proxy deployed"
            );
            debug_assert_eq!(addr, handle_escrow);
            self.summary
                .deployed
                .push(("contracts.handle_escrow".into(), addr));
        }

        self.upgrade_if_requested(Upgrade::HandleEscrow, handle_escrow)
            .await?;

        // The escrow has no setter for its registry, so apply can only check
        // it. One bound elsewhere pays out to whoever THAT contract says
        // holds a handle.
        let resolves_through = HandleEscrow::new(handle_escrow, &self.provider)
            .registry()
            .call()
            .await
            .map_err(|e| anyhow!("HandleEscrow.registry read failed: {e}"))?;
        if resolves_through != identity_registry {
            bail!(
                "the HandleEscrow at {handle_escrow:#x} resolves through \
                 {resolves_through:#x}, not the declared IdentityRegistry \
                 {identity_registry:#x}. apply cannot rebind it: that takes an escrow \
                 implementation that moves it, or a new canonical escrow name"
            );
        }
        Ok(())
    }

    /// Step 5, the JWT root lists, each with whether the chain has it. The
    /// notary services of those that this run neither deploys nor upgrades
    /// are read together; another list answers only once that is done.
    async fn jwt_roots(&mut self, lists: &[(&JwtRootsList, bool)]) -> Result<()> {
        let applier = &*self;
        let notaries = join_all(lists.iter().map(|&(list, present)| async move {
            if applier.settled(list.upgrade, present) {
                Some(applier.roots_notary(list).await)
            } else {
                None
            }
        }))
        .await;
        for (&(list, present), notary) in lists.iter().zip(notaries) {
            self.jwt_roots_list(list, present, notary).await?;
        }
        Ok(())
    }

    /// The notary service that `list` verifies its rotations through.
    async fn roots_notary(&self, list: &JwtRootsList) -> Result<Address> {
        let jwt_roots = self.cfg.contracts.address(list.contracts_key)?;
        JwtRoots::new(jwt_roots, &self.provider)
            .notaryService()
            .call()
            .await
            .map_err(|e| anyhow!("{}.notaryService read failed: {e}", list.contract))
    }

    /// One JWT root list, beside the verifier it serves. `roots_notary` is what
    /// it answered for its notary service, read here where it is `None`.
    async fn jwt_roots_list(
        &mut self,
        list: &JwtRootsList,
        present: bool,
        roots_notary: Option<Result<Address>>,
    ) -> Result<()> {
        let notary_service = self.stack.notary_service;
        let jwt_roots = self.cfg.contracts.address(list.contracts_key)?;
        if !present {
            let addr = self
                .deploy_named_proxy(
                    list.canonical_name,
                    list.contract,
                    JwtRoots::initializeCall {
                        owner_: self.sender,
                        notary_: notary_service,
                    }
                    .abi_encode()
                    .into(),
                )
                .await?;
            tracing::info!(
                %addr,
                name = list.canonical_name,
                "{} proxy deployed; the trust list starts EMPTY: point a keeper at it, \
                 or every binding of its platform reverts",
                list.contract
            );
            debug_assert_eq!(addr, jwt_roots);
            self.summary.deployed.push((list.component(), addr));
        }

        self.upgrade_if_requested(list.upgrade, jwt_roots).await?;

        let roots_notary = match roots_notary {
            Some(read) => read?,
            None => self.roots_notary(list).await?,
        };
        if roots_notary != notary_service {
            self.send(
                JwtRoots::new(jwt_roots, &self.provider).setNotaryService(notary_service),
                &format!("{}.setNotaryService", list.contract),
            )
            .await?;
            tracing::info!(
                %notary_service,
                "{} verifies through the notary service",
                list.contract
            );
            self.summary.configured.push(format!(
                "{} -> notary service {notary_service:#x}",
                list.contracts_key
            ));
        }
        Ok(())
    }

    /// The registry accepts a platform's bindings once its Proof Verifier
    /// routes the platform to a registered verifier.
    async fn check_accepts_bindings(&self) -> Result<()> {
        let identity_registry = self.stack.identity_registry;
        let registry = IdentityRegistry::new(identity_registry, &self.provider);
        for platform in self.cfg.contracts.launched()? {
            let accepts = registry
                .acceptsBindings(platform.id())
                .call()
                .await
                .map_err(|e| {
                    anyhow!("IdentityRegistry.acceptsBindings read failed: {e}")
                })?;
            if !accepts {
                bail!(
                    "IdentityRegistry {identity_registry:#x} accepts no {} binding after \
                     apply registered its verifier",
                    platform.label
                );
            }
        }
        Ok(())
    }

    /// Reads which circuit verifiers this chain's Platform Verifiers use.
    fn verifiers(&self) -> Verifiers<'_> {
        Verifiers {
            provider: &self.provider,
            artifacts: &self.artifacts,
            contracts: &self.cfg.contracts,
            factory: self.factory,
        }
    }

    /// Whether the contract of `component`, `present` on the chain or not,
    /// can be read ahead of its own step: the implementation running today
    /// may lack a getter that this run's upgrade brings.
    fn settled(&self, component: Upgrade, present: bool) -> bool {
        present && !self.opts.upgrades.contains(&component)
    }

    /// Send `call` from the signer, with its nonce read from the chain, and
    /// wait for the receipt. A transaction that reverted is an error.
    async fn send<P: Provider, D: CallDecoder>(
        &self,
        call: CallBuilder<P, D>,
        label: &str,
    ) -> Result<TransactionReceipt> {
        let sent = async { send_once!(call, label, &self.provider, self.sender) };
        self.receipt_of(label, sent).await
    }

    /// What `sent` gives, a send that waits for its receipt, or an error that
    /// names `label` once [`RECEIPT_DEADLINE`] is over.
    async fn receipt_of<T, E>(
        &self,
        label: &str,
        sent: impl Future<Output = Result<T, E>>,
    ) -> Result<T>
    where
        anyhow::Error: From<E>,
    {
        let ended = timeout(RECEIPT_DEADLINE, sent).await.with_context(|| {
            format!(
                "{label}: no receipt within {RECEIPT_DEADLINE:?}. The transaction may \
                 still land: see what {:#x} has pending before another run",
                self.sender
            )
        })?;
        Ok(ended?)
    }

    /// Whether `addr` has code on-chain — the declarative presence check.
    async fn code_present(&self, addr: Address) -> Result<bool> {
        Ok(!self
            .provider
            .get_code_at(addr)
            .await
            .map_err(|e| anyhow!("get_code({addr:#x}) failed: {e}"))?
            .is_empty())
    }

    /// Hand the factory over to `desired`, the declared `[accounts].owner`
    /// (default: the deployer). Ownable2Step: from the sender this
    /// INITIATES the handover; on a dev chain (anvil/hardhat) the
    /// acceptance is completed by impersonating the new owner, so local
    /// stacks end fully converged.
    async fn converge_factory_owner(&mut self, desired: Address) -> Result<()> {
        let sender = self.sender;
        let factory = self.factory;
        let contract = LibidFactory::new(factory, &self.provider);
        let current = contract
            .owner()
            .call()
            .await
            .map_err(|e| anyhow!("LibidFactory.owner read failed: {e}"))?;
        if current == desired {
            return Ok(());
        }
        if current != sender {
            // Nothing this signer can do; say so instead of failing the whole
            // apply after the chain already converged.
            tracing::warn!(
                owner = %current,
                signer = %sender,
                wanted = %desired,
                "factory owner is not the apply signer: cannot hand ownership to \
                 accounts.owner"
            );
            self.summary.configured.push(format!(
                "factory ownership NOT converged: owned by {current:#x}, wanted \
                 {desired:#x}"
            ));
            return Ok(());
        }

        let pending = contract
            .pendingOwner()
            .call()
            .await
            .map_err(|e| anyhow!("LibidFactory.pendingOwner read failed: {e}"))?;
        if pending != desired {
            self.send(
                contract.transferOwnership(desired),
                "LibidFactory.transferOwnership",
            )
            .await?;
            tracing::info!(from = %sender, to = %desired, "factory ownership handover initiated");
        }

        if self.provider.is_dev_chain().await? {
            // Complete the two-step locally: impersonate the operational
            // owner (e.g. the anvil #0 wallet) and accept.
            self.provider
                .anvil_set_balance(desired, Unit::ETHER.wei())
                .await
                .map_err(|e| anyhow!("anvil_setBalance failed: {e}"))?;
            self.provider
                .anvil_impersonate_account(desired)
                .await
                .map_err(|e| anyhow!("anvil_impersonateAccount failed: {e}"))?;
            let accept = TransactionRequest::default()
                .with_from(desired)
                .with_to(factory)
                .with_input(LibidFactory::acceptOwnershipCall {}.abi_encode());
            self.provider
                .eth_send_unsigned_transaction(accept)
                .await
                .map_err(|e| anyhow!("impersonated acceptOwnership failed: {e}"))?;
            self.provider
                .anvil_stop_impersonating_account(desired)
                .await
                .map_err(|e| anyhow!("anvil_stopImpersonatingAccount failed: {e}"))?;
            tracing::info!(from = %sender, to = %desired, "factory ownership converged (dev)");
            self.summary.configured.push(format!(
                "factory ownership transferred to accounts.owner {desired:#x} (dev)"
            ));
        } else {
            self.summary.configured.push(format!(
                "factory ownership handover to accounts.owner {desired:#x} initiated — \
                 pending acceptOwnership by that key"
            ));
        }
        Ok(())
    }

    /// Make sure the apply signer owns the factory (its `deploy` is
    /// owner-gated).
    ///
    /// - Signer already the owner: nothing to do.
    /// - Signer is the pending owner (an interrupted Ownable2Step handover):
    ///   `acceptOwnership`.
    /// - Otherwise a hard error: the signer is the deployer, the factory's
    ///   genesis admin, so another owner means an earlier apply handed the
    ///   factory to a different `accounts.owner`, and that key has to hand it
    ///   back before anything new can deploy.
    async fn ensure_factory_ownership(&self) -> Result<()> {
        let (factory, sender) = (self.factory, self.sender);
        let contract = LibidFactory::new(factory, &self.provider);
        let owner = contract
            .owner()
            .call()
            .await
            .map_err(|e| anyhow!("LibidFactory.owner read failed: {e}"))?;
        if owner == sender {
            return Ok(());
        }
        let pending = contract
            .pendingOwner()
            .call()
            .await
            .map_err(|e| anyhow!("LibidFactory.pendingOwner read failed: {e}"))?;
        if pending == sender {
            self.send(contract.acceptOwnership(), "LibidFactory.acceptOwnership")
                .await?;
            tracing::info!(from = %owner, to = %sender, "factory ownership accepted");
            return Ok(());
        }
        bail!(
            "the factory at {factory:#x} is owned by {owner:#x} but apply signs as \
             {sender:#x}. factory.deploy is owner-gated and the deployer is its genesis \
             admin, so that owner must transferOwnership back to the deployer first"
        )
    }

    /// CREATE3-deploy `creation_code` under `name` through the factory, with
    /// an explicit chain-fetched nonce (the rest of the apply flow manages
    /// nonces explicitly, so the provider's cached filler cannot be trusted
    /// here). Idempotent: a name the factory already deployed returns its
    /// recorded address without sending anything — that is how a
    /// partially-failed apply converges instead of tripping on the
    /// single-use name.
    ///
    /// The returned address is verified to equal `predict_address(factory,
    /// name)` — the whole point of the exercise.
    async fn factory_deploy_named(
        &self,
        name: &str,
        creation_code: Bytes,
    ) -> Result<Address> {
        let factory = self.factory;
        let contract = LibidFactory::new(factory, &self.provider);
        let predicted = predict_address(factory, name);

        let existing = contract
            .deployedAt(name.to_string())
            .call()
            .await
            .map_err(|e| anyhow!("factory deployedAt({name}) read failed: {e}"))?;
        if existing != Address::ZERO {
            tracing::info!(name, %existing, "already deployed by the factory; reusing");
            if existing != predicted {
                bail!(
                    "factory record for {name} is {existing:#x} but predict says \
                     {predicted:#x} — the deterministic invariant is broken"
                );
            }
            return Ok(existing);
        }

        // `deploy` is sent as raw calldata: alloy's `sol!` reserves the
        // `deploy` method name on generated contract instances.
        let call = LibidFactory::deployCall {
            name: name.to_string(),
            creationCode: creation_code,
        };
        self.send(
            RawCallBuilder::new_raw(&self.provider, Bytes::from(call.abi_encode()))
                .to(factory),
            &format!("factory deploy of {name}"),
        )
        .await?;
        let deployed = contract
            .deployedAt(name.to_string())
            .call()
            .await
            .map_err(|e| anyhow!("factory deployedAt({name}) re-read failed: {e}"))?;
        if deployed != predicted {
            bail!(
                "factory deployed {name} at {deployed:#x} but predict says \
                 {predicted:#x} — the deterministic invariant is broken"
            );
        }
        Ok(deployed)
    }

    /// Deploy `contract`'s implementation via plain CREATE (its address is
    /// referenced, not canonical), then CREATE3-deploy an ERC1967 proxy for
    /// it under `name` through the factory, initialized with the ABI-encoded
    /// `init_data`. The named-proxy shape of every UUPS entry contract.
    async fn deploy_named_proxy(
        &self,
        name: &str,
        contract: &str,
        init_data: Bytes,
    ) -> Result<Address> {
        let implementation_code = self.artifacts.bytecode(contract)?;
        self.deploy_named_proxy_from(name, contract, implementation_code, init_data)
            .await
    }

    /// [`Self::deploy_named_proxy`] with the implementation deployed from
    /// `implementation_code`: `contract`'s creation code and its constructor
    /// arguments.
    async fn deploy_named_proxy_from(
        &self,
        name: &str,
        contract: &str,
        implementation_code: Bytes,
        init_data: Bytes,
    ) -> Result<Address> {
        // Reuse before paying for an implementation nobody will point at.
        let record = LibidFactory::new(self.factory, &self.provider)
            .deployedAt(name.to_string())
            .call()
            .await
            .map_err(|e| anyhow!("factory deployedAt({name}) read failed: {e}"))?;
        if record != Address::ZERO {
            return self.factory_deploy_named(name, Bytes::new()).await;
        }

        let implementation = self
            .deploy_implementation(implementation_code, &format!("{contract} (impl)"))
            .await?;
        let creation_code = self.proxy_creation_code(implementation, init_data)?;
        self.factory_deploy_named(name, creation_code).await
    }

    /// Deploy `code` via plain CREATE.
    async fn deploy_implementation(&self, code: Bytes, label: &str) -> Result<Address> {
        let sent = deploy_contract_from(&self.provider, code, label, Some(self.sender));
        self.receipt_of(label, sent).await
    }

    /// The circuit verifier for `circuit`: the one its Platform Verifiers
    /// already use, or the copy under its [`factory_name`], deployed if the
    /// chain lacks it. A second apply finds code at the same address and sends
    /// nothing.
    ///
    /// [`factory_name`]: crate::circuits::FactoryNamed::factory_name
    async fn circuit_verifier(&mut self, circuit: Circuit) -> Result<Address> {
        let (name, address) = match self.circuits.get(&circuit) {
            Some(Site::InUse(address)) => return Ok(*address),
            Some(Site::Named { name, address }) => (name.clone(), *address),
            None => bail!("{} verifier was not located", circuit.name()),
        };
        if !self.code_present(address).await? {
            let creation_code = self.artifacts.bytecode(circuit.contract())?;
            let deployed = self.factory_deploy_named(&name, creation_code).await?;
            tracing::info!(
                circuit = circuit.name(),
                %deployed,
                %name,
                "circuit verifier deployed"
            );
            debug_assert_eq!(deployed, address);
            self.summary
                .deployed
                .push((format!("circuits.{}", circuit.name()), deployed));
        }
        Ok(address)
    }

    /// Deploy, wire and register one platform's Platform Verifier, on the
    /// verifier for the ceremony circuit its proofs are made under.
    async fn platform_verifier(&mut self, platform: &Platform) -> Result<()> {
        let proxy = self.cfg.contracts.address(platform.contracts_key)?;
        let circuit = self.circuit_verifier(platform.circuit()).await?;

        if !self.code_present(proxy).await? {
            // The initializer knows the contract's rules — a Notary Service
            // exactly where the profile notarizes — and the code at `circuit`
            // must be the verifier the implementation compiles in, so a
            // mis-wiring fails here rather than at the proxy's constructor.
            platform
                .verifier
                .circuit_codehash_at(&self.provider, &self.artifacts, circuit)
                .await?;
            let init = platform
                .initializer(
                    self.sender,
                    self.stack.notary_service,
                    circuit,
                    self.cfg.contracts.jwt_roots_of(platform)?,
                )
                .call()?;
            let deployed = self
                .deploy_named_proxy(
                    platform.canonical_name,
                    platform.contract(),
                    init.abi_encode().into(),
                )
                .await?;
            tracing::info!(
                platform = platform.label,
                %deployed,
                name = platform.canonical_name,
                "Platform Verifier deployed"
            );
            debug_assert_eq!(deployed, proxy);
            self.summary.deployed.push((platform.component(), deployed));
        }

        self.upgrade_if_requested(platform.upgrade, proxy).await?;
        self.converge_trust_roots(platform, proxy, circuit).await?;
        if let Some(list) = platform.jwt_roots {
            self.converge_jwt_roots(platform, list, proxy).await?;
        }
        self.register_verifier(platform, proxy).await
    }

    /// Point a Platform Verifier at its circuit's verifier when the one it
    /// uses lacks the vendored code; one that holds it stays, whatever its
    /// address. A circuits release with new code lands under a new factory
    /// name, and the proxy's implementation compiles in the code hash it
    /// accepts, so the rotation needs `--upgrade` of that Platform Verifier
    /// in the same run; without it apply stops before sending
    /// `setTrustRoots`.
    ///
    /// The surface is `PlatformVerifierBase`'s, identical in every Platform
    /// Verifier. The Notary Service the proxy holds is kept: zero for
    /// Google, whose profile notarizes nothing.
    async fn converge_trust_roots(
        &mut self,
        platform: &Platform,
        proxy: Address,
        circuit: Address,
    ) -> Result<()> {
        let Wired {
            address: wired,
            vendored,
        } = self.verifiers().wired(platform).await?;
        if wired == circuit || vendored {
            return Ok(());
        }
        platform
            .verifier
            .rotation_codehash_at(&self.provider, &self.artifacts, proxy, circuit)
            .await
            .with_context(|| {
                format!(
                    "{} pins {wired:#x}; rotating it onto {circuit:#x} takes \
                     --upgrade {} in the same apply",
                    platform.label, platform.upgrade
                )
            })?;
        let verifier = PlatformVerifierBase::new(proxy, &self.provider);
        let notary =
            verifier.notaryService().call().await.map_err(|e| {
                anyhow!("{}.notaryService read failed: {e}", platform.label)
            })?;
        self.send(
            verifier.setTrustRoots(notary, circuit),
            &format!("{}.setTrustRoots", platform.label),
        )
        .await?;
        tracing::info!(
            platform = platform.label,
            from = %wired,
            to = %circuit,
            "circuit verifier rotated"
        );
        self.summary.configured.push(format!(
            "{} circuit verifier {wired:#x} -> {circuit:#x}",
            platform.label
        ));
        Ok(())
    }

    /// An OIDC verifier reads its trusted moduli through its root list; a
    /// drifted pointer is a verifier trusting a list nobody rotates. The
    /// `GooglePlatformVerifier` binding serves every OIDC verifier: their
    /// `jwtRoots` and `setJwtRoots` share one signature (tested below).
    async fn converge_jwt_roots(
        &mut self,
        platform: &Platform,
        list: &JwtRootsList,
        proxy: Address,
    ) -> Result<()> {
        let jwt_roots = self.cfg.contracts.address(list.contracts_key)?;
        let verifier = GooglePlatformVerifier::new(proxy, &self.provider);
        let wired =
            verifier.jwtRoots().call().await.map_err(|e| {
                anyhow!("{}.jwtRoots read failed: {e}", platform.contract())
            })?;
        if wired == jwt_roots {
            return Ok(());
        }
        self.send(
            verifier.setJwtRoots(jwt_roots),
            &format!("{}.setJwtRoots", platform.contract()),
        )
        .await?;
        tracing::info!(
            platform = platform.label,
            %jwt_roots,
            "verifier reads roots from {}",
            list.contract
        );
        self.summary.configured.push(format!(
            "{} verifier -> jwt roots {jwt_roots:#x}",
            platform.label
        ));
        Ok(())
    }

    /// Register the verifier in the Supported Version Set. Until this lands,
    /// `IdentityRegistry.bind` reverts `UnknownVersion` and every resolver
    /// for the platform reverts `UnknownPlatform`.
    async fn register_verifier(
        &mut self,
        platform: &Platform,
        proxy: Address,
    ) -> Result<()> {
        let platform_id = platform.id();
        let version_set =
            CeremonyProofVerifier::new(self.stack.proof_verifier, &self.provider);
        let registered = version_set
            .verifierOf(platform_id, LAUNCH_VERIFIER_VERSION)
            .call()
            .await
            .map_err(|e| anyhow!("CeremonyProofVerifier.verifierOf read failed: {e}"))?;
        if registered == proxy {
            return Ok(());
        }
        self.send(
            version_set.setVerifier(platform_id, LAUNCH_VERIFIER_VERSION, proxy),
            &format!("CeremonyProofVerifier.setVerifier({})", platform.label),
        )
        .await?;
        tracing::info!(
            platform = platform.label,
            version = LAUNCH_VERIFIER_VERSION,
            %proxy,
            "Platform Verifier registered"
        );
        self.summary.configured.push(format!(
            "{} verifier v{LAUNCH_VERIFIER_VERSION} -> {proxy:#x}",
            platform.label
        ));
        Ok(())
    }

    /// The creation code, constructor arguments included, of the
    /// implementation `upgrade` puts behind its proxy.
    fn implementation_code(&self, upgrade: Upgrade) -> Result<Bytes> {
        match upgrade {
            Upgrade::ReferralSplitter => self
                .cfg
                .splitter()?
                .context("no contracts.referral_splitter is declared")?
                .implementation(&self.artifacts, &self.stack),
            _ => Ok(self.artifacts.bytecode(upgrade.contract())?),
        }
    }

    /// Replace a UUPS proxy's implementation with one freshly deployed from
    /// `code`, `upgrade`'s contract with its constructor arguments: the
    /// steps of `upgrade_uups`, which deploys without them. The entry
    /// address, its storage and its owner all survive; an upgrade the
    /// proxy's EIP-1967 slot does not show is an error.
    async fn upgrade_proxy(
        &self,
        upgrade: Upgrade,
        proxy: Address,
        code: Bytes,
    ) -> Result<Address> {
        let contract = upgrade.contract();
        let new_impl = self
            .deploy_implementation(code, &format!("{contract} (new impl)"))
            .await?;
        self.point(upgrade, proxy, new_impl).await?;
        Ok(new_impl)
    }

    /// Point `proxy` to `implementation`. A proxy whose EIP-1967 slot does not
    /// show it afterwards is an error.
    async fn point(
        &self,
        component: Upgrade,
        proxy: Address,
        implementation: Address,
    ) -> Result<TransactionReceipt> {
        let contract = component.contract();
        let receipt = self
            .send(
                IUUPSUpgradeable::new(proxy, &self.provider)
                    .upgradeToAndCall(implementation, Bytes::new()),
                &format!("{contract}.upgradeToAndCall"),
            )
            .await
            .with_context(|| format!("{contract} at {proxy:#x}"))?;
        let found = self
            .provider
            .implementation_of(proxy, receipt.block())
            .await?;
        if found != implementation {
            bail!(
                "{contract} at {proxy:#x} runs {found:#x} after upgradeToAndCall, not \
                 {implementation:#x}"
            );
        }
        Ok(receipt)
    }

    /// Run `upgrade` on its `proxy` if `--upgrade` names it.
    /// Called from the component's own section, once its proxy has code
    /// and BEFORE anything reads or writes through it: the implementation
    /// running today may predate a getter the wiring reads (a HandleEscrow
    /// from before libid-contracts 0.15 has no `registry()`), and the
    /// upgrade is what makes that read answer.
    async fn upgrade_if_requested(
        &mut self,
        upgrade: Upgrade,
        proxy: Address,
    ) -> Result<()> {
        if !self.opts.upgrades.contains(&upgrade) {
            return Ok(());
        }
        let code = self.implementation_code(upgrade)?;
        let new_impl = self.upgrade_proxy(upgrade, proxy, code).await?;
        tracing::info!(
            contract = upgrade.contract(),
            %proxy,
            %new_impl,
            "proxy upgraded"
        );
        self.summary
            .upgraded
            .push(format!("{} -> {new_impl:#x}", upgrade.contract()));
        Ok(())
    }

    /// ERC1967Proxy creation code ++ `abi.encode(implementation, initData)`
    /// — the bytes a CREATE3 name is deployed from.
    fn proxy_creation_code(
        &self,
        implementation: Address,
        init_data: Bytes,
    ) -> Result<Bytes> {
        let mut code = self.artifacts.bytecode("ERC1967Proxy")?.to_vec();
        code.extend_from_slice(&(implementation, init_data).abi_encode_params());
        Ok(code.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every `--upgrade` value round-trips, and each names a canonical
    /// contract the config actually declares.
    #[test]
    fn every_upgrade_value_parses_and_names_a_canonical_proxy() {
        for value in Upgrade::VALUES {
            let upgrade: Upgrade = value.parse().expect("value parses");
            assert_eq!(upgrade.to_string(), *value);
            assert!(
                names::canonical_name(upgrade.contracts_key()).is_some(),
                "{value} names no canonical contract"
            );
        }
    }

    /// Each launch platform's `--upgrade` replaces that platform's
    /// Platform Verifier.
    #[test]
    fn each_platform_names_the_upgrade_of_its_own_verifier() {
        for platform in platforms::LAUNCH {
            assert_eq!(platform.upgrade.contracts_key(), platform.contracts_key);
            assert_eq!(platform.upgrade.contract(), platform.contract());
        }
    }

    /// Each JWT root list's `--upgrade` replaces that list.
    #[test]
    fn each_root_list_names_its_own_upgrade() {
        for list in platforms::LAUNCH.iter().filter_map(|p| p.jwt_roots) {
            assert_eq!(list.upgrade.contracts_key(), list.contracts_key);
            assert_eq!(list.upgrade.contract(), list.contract);
        }
    }

    /// An unknown component lists the ones that exist rather than failing
    /// bare. `notary` and `identity-names` are what the Notary Service and
    /// the identity registry used to answer to, so a stale runbook fails
    /// loudly instead of upgrading nothing.
    #[test]
    fn an_unknown_upgrade_value_lists_the_known_ones() {
        for stale in ["notary", "identity-names"] {
            let err = stale.parse::<Upgrade>().unwrap_err().to_string();
            assert!(err.contains("notary-service"), "got: {err}");
            assert!(err.contains("identity-registry"), "got: {err}");
        }
    }
}
