//! Read-only comparison of desired state (the network file) against the
//! chain. No signer, no transactions — safe to run from anywhere.
//!
//! A file pre-declares EVERY address, so presence is read from CHAIN STATE.
//! A component is either "declared + present" (ok) or "declared + missing"
//! (DEPLOY — apply would put it at exactly the declared address). Declared
//! at a WRONG address never reaches the plan: `NetworkConfig::load` rejects
//! a canonical key that does not equal `predict_address(factory, name)`.
//! Once the factory exists the plan also diffs its on-chain `deployedAt`
//! records against the config to surface drift. A declared referral
//! splitter follows the escrow it pays through ([`crate::splitter`]), the
//! declared Safes come next ([`crate::safes`]), and the top-ups
//! close the plan ([`crate::funding`]). Its first line says whether the
//! chain's EVM runs what the contracts are compiled to (`evm`).

mod checks;
mod evm;
mod funding;
mod safes;
mod splitter;

use std::collections::BTreeMap;

use alloy::{
    eips::BlockId,
    primitives::Address,
    providers::{
        DynProvider,
        Provider,
        ProviderBuilder,
    },
    rpc::client::ClientBuilder,
};
use anyhow::{
    anyhow,
    Context,
    Result,
};
use checks::{
    AcceptsBindings,
    CircuitVerifier,
    Code,
    Create2Deployer,
    EscrowRegistry,
    FactoryOwner,
    FactoryRecord,
    NotaryFee,
    NotaryFeeRecipient,
    NotarySigner,
    Registration,
    RegistryProofVerifier,
    RetiredNotary,
    RootsNotaryService,
    RootsRotation,
    RootsTrust,
    TrustRoots,
    VerifierJwtRoots,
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
        factory::LibidFactory,
        identity::IdentityRegistry,
    },
    factory::{
        predict_address,
        FactoryGenesis,
        CREATE2_DEPLOYER,
    },
    Artifacts,
};
use serde::Serialize;

use crate::{
    circuits::{
        Circuit,
        Verifiers,
    },
    config::NetworkConfig,
    entry_point,
    names,
    platforms::{
        JwtRootsList,
        Platform,
        LAUNCH_VERIFIER_VERSION,
    },
    rpc::RpcEndpoint,
};

/// What a plan concluded about one component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Desired and present; nothing to do.
    Ok,
    /// Missing; `apply` would deploy it.
    Deploy,
    /// Present but configuration would be (re-)sent or recorded.
    Configure,
    /// Not requested by the config; skipped.
    Skipped,
    /// Something looks wrong; `apply` will not fix it silently.
    Warn,
}

/// One line of the plan.
#[derive(Debug, Clone, Serialize)]
pub struct Item {
    /// Component name, e.g. `contracts.identity_registry`.
    pub component: String,
    /// What apply would do.
    pub status: Status,
    /// Human-readable detail.
    pub detail: String,
}

impl Item {
    /// One plan line.
    pub(crate) fn new(
        component: impl Into<String>,
        status: Status,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            component: component.into(),
            status,
            detail: detail.into(),
        }
    }
}

/// The whole plan.
#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    /// Network name from the file.
    pub network: String,
    /// The endpoint that answered, by origin — `--rpc-url`'s, or the file's
    /// `network.rpc_url` when the file names one and no flag was given.
    /// Scheme, host and port: a private endpoint's key stays out of every
    /// plan and every summary of one.
    pub rpc_origin: String,
    /// Chain id the file expects.
    pub chain_id_expected: u64,
    /// Chain id the RPC reported.
    pub chain_id_actual: u64,
    /// Per-component findings.
    pub items: Vec<Item>,
}

impl Plan {
    /// Whether `apply` would send any transaction beyond the always-resent
    /// idempotent configuration ops.
    pub fn has_deploys(&self) -> bool {
        self.items.iter().any(|i| i.status == Status::Deploy)
    }

    /// The status recorded for one component, if the plan covers it.
    pub fn status_of(&self, component: &str) -> Option<Status> {
        self.items
            .iter()
            .find(|i| i.component == component)
            .map(|i| i.status)
    }

    /// Render for humans.
    pub fn render(&self) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Plan for {} via {} (chain {} — RPC reports {})",
            self.network, self.rpc_origin, self.chain_id_expected, self.chain_id_actual
        );
        for item in &self.items {
            let tag = match item.status {
                Status::Ok => "ok       ",
                Status::Deploy => "DEPLOY   ",
                Status::Configure => "configure",
                Status::Skipped => "skipped  ",
                Status::Warn => "WARN     ",
            };
            let _ = writeln!(out, "  [{tag}] {:<38} {}", item.component, item.detail);
        }
        out
    }
}

impl Plan {
    /// Compare the desired state with the chain behind `rpc`.
    pub async fn build(cfg: &NetworkConfig, rpc: &RpcEndpoint) -> Result<Self> {
        let provider = ProviderBuilder::new()
            .connect_client(rpc.client(ClientBuilder::default()))
            .erased();
        let chain_id_actual = provider.get_chain_id().await.map_err(|e| {
            anyhow!("failed to read the chain id from {}: {e}", rpc.describe())
        })?;

        let mut planner = Planner {
            provider,
            artifacts: Artifacts::embedded(),
            cfg,
            items: Vec::new(),
        };
        if chain_id_actual != cfg.network.chain_id {
            planner.push(Item::new(
                "network.chain_id",
                Status::Warn,
                format!(
                    "file says {} but the RPC reports {chain_id_actual} — apply would \
                     refuse to send anything",
                    cfg.network.chain_id
                ),
            ));
        }
        planner.evm().await;
        planner.stack().await?;
        planner.safes().await?;
        planner.entry_point().await?;
        planner.funding().await?;

        Ok(Plan {
            network: cfg.network.name.clone(),
            rpc_origin: rpc.origin(),
            chain_id_expected: cfg.network.chain_id,
            chain_id_actual,
            items: planner.items,
        })
    }
}

/// Reads the chain for one plan, one component at a time, and collects
/// what each read means.
struct Planner<'a> {
    provider: DynProvider,
    artifacts: Artifacts,
    cfg: &'a NetworkConfig,
    items: Vec<Item>,
}

impl Planner<'_> {
    fn push(&mut self, item: impl Into<Item>) {
        self.items.push(item.into());
    }

    /// Whether `address` has code, recorded as `component`'s line.
    async fn code(&mut self, component: &str, address: Address) -> Result<bool> {
        let present = !self
            .provider
            .get_code_at(address)
            .await
            .map_err(|e| anyhow!("get_code({component}) failed: {e}"))?
            .is_empty();
        self.push(Code {
            component: component.into(),
            address,
            present,
        });
        Ok(present)
    }

    /// The declared EntryPoint: present, or a deploy for apply.
    async fn entry_point(&mut self) -> Result<()> {
        if let Some(erc4337) = &self.cfg.erc4337 {
            self.code(entry_point::COMPONENT, erc4337.entry_point.address())
                .await?;
        }
        Ok(())
    }

    /// Every component, in deploy order.
    async fn stack(&mut self) -> Result<()> {
        // ── The onboarding gate ──────────────────────────────────────────
        let predicted_factory = self
            .cfg
            .accounts
            .factory_genesis()?
            .address(&self.artifacts)?;
        let present = !self
            .provider
            .get_code_at(CREATE2_DEPLOYER)
            .await
            .map_err(|e| anyhow!("get_code(create2_deployer) failed: {e}"))?
            .is_empty();
        self.push(Create2Deployer { present });

        let factory = self.cfg.contracts.address("factory")?;
        let factory_present = self.code("contracts.factory", factory).await?;
        if factory != predicted_factory {
            // Unreachable through `load`, which validates the equality; kept
            // so a caller building a config by hand still gets told.
            self.push(Item::new(
                "contracts.factory",
                Status::Warn,
                format!("declared {factory:#x} but predicted {predicted_factory:#x}"),
            ));
        }

        // ── The stack, in deploy order ───────────────────────────────────
        let stack = self.cfg.contracts.stack()?;
        if self
            .code("contracts.notary_service", stack.notary_service)
            .await?
        {
            self.notary_service(stack.notary_service).await;
        }
        let proof_verifier = self
            .code("contracts.ceremony_proof_verifier", stack.proof_verifier)
            .await?
            .then_some(stack.proof_verifier);
        let identity_registry_present = self
            .code("contracts.identity_registry", stack.identity_registry)
            .await?;
        if identity_registry_present {
            self.identity_registry(stack.identity_registry, stack.proof_verifier)
                .await;
        }
        let handle_escrow_present = self
            .code("contracts.handle_escrow", stack.handle_escrow)
            .await?;
        if handle_escrow_present {
            self.handle_escrow(stack.handle_escrow, stack.identity_registry)
                .await;
        }
        self.referral_splitter(stack, identity_registry_present)
            .await?;
        for list in self.cfg.contracts.jwt_roots_lists()? {
            let address = self.cfg.contracts.address(list.contracts_key)?;
            if self.code(&list.component(), address).await? {
                self.jwt_roots(list, address, stack.notary_service).await;
            }
        }

        // ── The ceremony circuit verifiers ───────────────────────────────
        // The one the Platform Verifiers use when it holds the vendored
        // code; otherwise apply deploys one through the factory under a name
        // carrying the pinned circuits release, known here before the chain
        // has anything on it.
        let mut verifiers: BTreeMap<Circuit, Address> = BTreeMap::new();
        for circuit in self.cfg.contracts.circuits()? {
            verifiers.insert(circuit, self.circuit(circuit).await?);
        }

        // ── The Platform Verifiers ───────────────────────────────────────
        for platform in self.cfg.contracts.launched()? {
            let circuit = *verifiers
                .get(&platform.circuit())
                .ok_or_else(|| anyhow!("{} has no circuit plan", platform.label))?;
            self.platform_verifier(platform, circuit, proof_verifier)
                .await?;
            if identity_registry_present {
                self.accepts_bindings(platform, stack.identity_registry)
                    .await;
            }
        }

        // ── Factory bookkeeping ──────────────────────────────────────────
        if factory_present {
            self.factory_records(factory).await;
        }
        Ok(())
    }

    /// The declared notary signer must be trusted and no retired one may be,
    /// the declared fee must be the one the service charges, and a declared
    /// fee recipient the one it sweeps to.
    async fn notary_service(&mut self, address: Address) {
        let service = NotaryService::new(address, &self.provider);
        match self.cfg.accounts.trusted_notary() {
            Ok(Some(signer)) => {
                let trusted = service
                    .isTrustedNotary(signer)
                    .call()
                    .await
                    .map_err(|e| e.to_string());
                self.items.push(NotarySigner { signer, trusted }.into());
            }
            Ok(None) => self.items.push(Item::new(
                "notary_service.signer",
                Status::Warn,
                "NO DECLARED NOTARY KEY IS TRUSTED, AND SIGN-INS WITH X AND GITHUB STOP, \
                 THOSE WITH GOOGLE AND TELEGRAM WITHIN 30 DAYS: \
                 accounts.retired_notaries lists accounts.notary",
            )),
            Err(e) => {
                self.items.push(Item::new(
                    "notary_service.signer",
                    Status::Warn,
                    e.to_string(),
                ));
                return;
            }
        }
        for key in &self.cfg.accounts.retired_notaries {
            let trusted = service
                .isTrustedNotary(*key)
                .call()
                .await
                .map_err(|e| e.to_string());
            self.items.push(RetiredNotary { key: *key, trusted }.into());
        }

        let declared = match self.cfg.notary_service.fee() {
            Ok(fee) => fee,
            Err(e) => {
                self.items.push(Item::new(
                    "notary_service.fee",
                    Status::Warn,
                    e.to_string(),
                ));
                return;
            }
        };
        let on_chain = service.fee().call().await.map_err(|e| e.to_string());
        self.items.push(NotaryFee { declared, on_chain }.into());

        if let Some(declared) = self.cfg.notary_service.fee_recipient.get() {
            let on_chain = service
                .feeRecipient()
                .call()
                .await
                .map_err(|e| e.to_string());
            self.items
                .push(NotaryFeeRecipient { declared, on_chain }.into());
        }
    }

    /// The identity registry dispatches every binding through the Proof
    /// Verifier.
    async fn identity_registry(&mut self, address: Address, proof_verifier: Address) {
        let wired = IdentityRegistry::new(address, &self.provider)
            .proofVerifier()
            .call()
            .await
            .map_err(|e| e.to_string());
        self.push(RegistryProofVerifier {
            declared: proof_verifier,
            wired,
        });
    }

    /// Whether the registry accepts the platform's bindings.
    async fn accepts_bindings(
        &mut self,
        platform: &'static Platform,
        identity_registry: Address,
    ) {
        let accepts = IdentityRegistry::new(identity_registry, &self.provider)
            .acceptsBindings(platform.id())
            .call()
            .await
            .map_err(|e| e.to_string());
        self.push(AcceptsBindings { platform, accepts });
    }

    /// The identity registry the escrow resolves through.
    async fn handle_escrow(&mut self, address: Address, identity_registry: Address) {
        let on_chain = HandleEscrow::new(address, &self.provider)
            .registry()
            .call()
            .await
            .map_err(|e| e.to_string());
        self.push(EscrowRegistry {
            declared: identity_registry,
            on_chain,
        });
    }

    /// The Notary Service the root list pays, and whether it holds fresh
    /// keys.
    async fn jwt_roots(
        &mut self,
        list: &'static JwtRootsList,
        address: Address,
        notary_service: Address,
    ) {
        let roots = JwtRoots::new(address, &self.provider);
        let on_chain = roots
            .notaryService()
            .call()
            .await
            .map_err(|e| e.to_string());
        let read = self.roots_trust(&roots).await.map_err(|e| e.to_string());
        self.push(RootsNotaryService {
            list,
            declared: notary_service,
            on_chain,
        });
        self.push(RootsRotation { list, read });
    }

    /// Whether a root list wants a rotation, and how long its keys are
    /// trusted by the chain's clock.
    async fn roots_trust(
        &self,
        roots: &JwtRoots::JwtRootsInstance<&DynProvider>,
    ) -> Result<(bool, RootsTrust)> {
        let needed = roots.needsRotation().call().await?;
        let observed_at = roots.freshestObservedAt().call().await?;
        let lifetime = roots.READING_LIFETIME().call().await?;
        let head = self
            .provider
            .get_block(BlockId::latest())
            .await?
            .context("the chain has no latest block")?;
        let trust = RootsTrust::at(head.header.timestamp, observed_at, lifetime);
        Ok((needed, trust))
    }

    /// Reads which circuit verifiers the Platform Verifiers use, a new one
    /// deploying under the declared factory.
    fn verifiers(&self) -> Result<Verifiers<'_>> {
        Ok(Verifiers {
            provider: &self.provider,
            artifacts: &self.artifacts,
            contracts: &self.cfg.contracts,
            factory: self.cfg.contracts.address("factory")?,
        })
    }

    /// A ceremony circuit's verifier; returns where it is, or would be,
    /// deployed.
    async fn circuit(&mut self, circuit: Circuit) -> Result<Address> {
        let verifiers = self.verifiers()?;
        let site = verifiers.site(circuit).await?;
        let address = site.address();
        let codehash = verifiers.code_hash(address).await?;
        let vendored = circuit.runtime_codehash(&self.artifacts)?;
        self.push(CircuitVerifier {
            circuit,
            site,
            codehash,
            vendored,
        });
        Ok(address)
    }

    /// One platform's Platform Verifier: whether it exists, whether its
    /// implementation pins the vendored circuit verifier and its trust
    /// roots point at the deployed one at `circuit_address`, whether it
    /// reads the declared root list when its profile reads one, and whether
    /// it is registered in the Supported Version Set of `proof_verifier`,
    /// when that has code.
    async fn platform_verifier(
        &mut self,
        platform: &'static Platform,
        circuit_address: Address,
        proof_verifier: Option<Address>,
    ) -> Result<()> {
        let vendored = platform.circuit().runtime_codehash(&self.artifacts)?;
        let proxy = self.cfg.contracts.address(platform.contracts_key)?;

        if self.code(&platform.component(), proxy).await? {
            let wired = self
                .verifiers()?
                .wired(platform)
                .await
                .map_err(|e| format!("{e:#}"));
            let verifier = PlatformVerifierBase::new(proxy, &self.provider);
            let pinned = verifier
                .circuitCodehash()
                .call()
                .await
                .map_err(|e| e.to_string());
            self.push(TrustRoots {
                platform,
                circuit_address,
                vendored,
                wired,
                pinned,
            });
            if let Some(list) = platform.jwt_roots {
                // Every OIDC verifier shares GooglePlatformVerifier's
                // `jwtRoots` signature.
                let on_chain = GooglePlatformVerifier::new(proxy, &self.provider)
                    .jwtRoots()
                    .call()
                    .await
                    .map_err(|e| e.to_string());
                self.push(VerifierJwtRoots {
                    platform,
                    declared: self.cfg.contracts.address(list.contracts_key)?,
                    on_chain,
                });
            }
        }

        let registered = match proof_verifier {
            Some(proof_verifier) => Some(
                CeremonyProofVerifier::new(proof_verifier, &self.provider)
                    .verifierOf(platform.id(), LAUNCH_VERIFIER_VERSION)
                    .call()
                    .await
                    .map_err(|e| e.to_string()),
            ),
            None => None,
        };
        self.push(Registration {
            platform,
            proxy,
            registered,
        });
        Ok(())
    }

    /// Diff the factory's own `deployedAt` records against the declared
    /// table, and its owner against `accounts.owner`.
    async fn factory_records(&mut self, factory: Address) {
        let contract = LibidFactory::new(factory, &self.provider);
        for (c, declared) in self.cfg.contracts.canonical() {
            let recorded = contract
                .deployedAt(c.name.to_string())
                .call()
                .await
                .map_err(|e| e.to_string());
            self.items.push(
                FactoryRecord {
                    contract: c,
                    declared,
                    recorded,
                }
                .into(),
            );
        }
        let owner = contract.owner().call().await.map_err(|e| e.to_string());
        self.push(FactoryOwner {
            declared: self.cfg.accounts.owner_address(),
            owner,
        });
    }
}

/// The canonical address a component would land at under `genesis`'s
/// factory — the prediction the declarative table is built from.
pub fn predicted(genesis: FactoryGenesis, key: &str) -> Result<Address> {
    let artifacts = Artifacts::embedded();
    let factory = genesis.address(&artifacts)?;
    let name = names::canonical_name(key)
        .ok_or_else(|| anyhow!("{key} is not a canonical contract"))?;
    Ok(predict_address(factory, name))
}
