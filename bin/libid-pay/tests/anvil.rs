//! `libid-pay bind` against the committed local-dev stack on anvil, with a
//! stub X verifier standing in for the ceremony: each refusal the chain
//! decides, then the bind and publish, then reruns that send only what has
//! not landed. Requires the `anvil` binary on PATH (foundry).

mod support;

/// How long one run of the command may take; a send that waits on a block
/// that never comes runs past it.
const DEADLINE: Duration = Duration::from_secs(60);

use std::{
    path::{
        Path,
        PathBuf,
    },
    process::{
        Output,
        Stdio,
    },
    time::{
        Duration,
        SystemTime,
        UNIX_EPOCH,
    },
};

use alloy::{
    network::EthereumWallet,
    node_bindings::{
        Anvil,
        AnvilInstance,
    },
    primitives::{
        Address,
        Bytes,
        B256,
        U256,
    },
    providers::{
        ext::AnvilApi,
        DynProvider,
        Provider,
        ProviderBuilder,
    },
    rpc::types::TransactionRequest,
    signers::local::PrivateKeySigner,
};
use libid_contracts::{
    bindings::{
        ceremony::CeremonyProofVerifier,
        identity::IdentityRegistry,
    },
    testing::{
        deploy_stub_platform_verifier,
        StubPlatformVerifier,
    },
    Artifacts,
};
use libid_deploy::{
    apply::{
        self,
        Applier,
    },
    config::NetworkConfig,
    platforms::{
        self,
        LAUNCH_VERIFIER_VERSION,
    },
    rpc::RpcEndpoint,
    signer::SignerSource,
};
use libid_pay::{
    bind::Terms,
    handoff::Handoff,
};
use serde::Serialize;
use support::{
    local_dev,
    local_terms,
    Parts,
};
use tokio::{
    io::AsyncWriteExt as _,
    process::Command,
    time::timeout,
};

/// A handoff as the site serves it: the value a decimal string.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Served {
    chain_id: u64,
    to: Address,
    data: Bytes,
    value: String,
    platform: String,
    handle: String,
    expires_at: u64,
}

impl Served {
    /// Writes `handoff` to `path` as the site serves it.
    fn write(handoff: &Handoff, path: &Path) {
        let served = Self {
            chain_id: handoff.chain_id,
            to: handoff.to,
            data: handoff.data.clone(),
            value: handoff.value.to_string(),
            platform: handoff.platform.clone(),
            handle: handoff.handle.clone(),
            expires_at: handoff.expires_at,
        };
        let text = serde_json::to_string(&served).expect("a handoff serializes");
        std::fs::write(path, text).expect("the handoff file writes");
    }
}

/// The local-dev stack, applied to a fresh anvil by its own deployer.
struct Stack {
    anvil: AnvilInstance,
    cfg: NetworkConfig,
    terms: Terms,
    /// The deployer, which owns every contract.
    owner: DynProvider,
    dir: tempfile::TempDir,
}

impl Stack {
    async fn deployed() -> Self {
        let anvil = Anvil::new()
            .try_spawn()
            .expect("anvil spawns (is foundry on PATH?)");
        let path = local_dev();
        let cfg = NetworkConfig::load(&path).expect("local-dev loads");
        let rpc =
            RpcEndpoint::resolve(&cfg, Some(&anvil.endpoint())).expect("the endpoint");
        let signer = SignerSource::from_spec(&cfg.aws.kms_deployer).expect("anvil #0");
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
        let key: PrivateKeySigner = cfg.aws.kms_deployer.parse().expect("anvil #0's key");
        let owner = ProviderBuilder::new()
            .wallet(EthereumWallet::from(key))
            .connect_http(anvil.endpoint_url())
            .erased();
        let terms = local_terms();
        Self {
            anvil,
            cfg,
            terms,
            owner,
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    /// Registers a new stub X verifier quoting `fee` and returns it.
    async fn verify_x_with(&self, fee: U256) -> Address {
        let stub = deploy_stub_platform_verifier(
            &self.owner,
            &Artifacts::embedded(),
            platforms::X.id(),
            fee,
            None,
        )
        .await
        .expect("the stub deploys");
        let stack = self.cfg.contracts.stack().expect("the stack");
        let receipt = CeremonyProofVerifier::new(stack.proof_verifier, &self.owner)
            .setVerifier(platforms::X.id(), LAUNCH_VERIFIER_VERSION, stub)
            .send()
            .await
            .expect("setVerifier sends")
            .get_receipt()
            .await
            .expect("setVerifier lands");
        assert!(receipt.status());
        stub
    }

    fn registry(&self) -> IdentityRegistry::IdentityRegistryInstance<&DynProvider> {
        IdentityRegistry::new(self.terms.registry, &self.owner)
    }

    /// `handle`'s node on X.
    async fn node(&self, handle: &str) -> B256 {
        self.registry()
            .handleNodeOf(platforms::X.id(), handle.into())
            .call()
            .await
            .expect("handleNodeOf")
    }

    async fn nonce(&self, account: Address) -> u64 {
        self.owner
            .get_transaction_count(account)
            .await
            .expect("the nonce")
    }

    /// Writes the flow's handoff binding `handle` to `payer` and returns its
    /// path.
    async fn handoff(&self, payer: Address, handle: &str) -> PathBuf {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the clock")
            .as_secs();
        let handoff =
            Parts::new(&self.terms, payer, self.node(handle).await, now + 3_600)
                .handoff();
        let path = self.dir.path().join(format!("{payer}.json"));
        Served::write(&handoff, &path);
        path
    }

    /// `libid-pay bind` as `payer` for `handle`, answering the prompt with
    /// `answer`, or with `--yes` when there is none. A run past [`DEADLINE`]
    /// is killed and fails the test.
    async fn pay(
        &self,
        payer: &PrivateKeySigner,
        handoff: &Path,
        handle: &str,
        answer: Option<&str>,
    ) -> Run {
        let mut command = Command::new(env!("CARGO_BIN_EXE_libid-pay"));
        command
            .arg("bind")
            .arg("--network")
            .arg(local_dev())
            .args(["--rpc-url", &self.anvil.endpoint()])
            .args(["--signer", &alloy::hex::encode(payer.to_bytes())])
            .arg("--handoff")
            .arg(handoff)
            .args(["--handle", handle])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if answer.is_none() {
            command.arg("--yes");
        }
        let mut child = command.spawn().expect("libid-pay runs");
        let mut stdin = child.stdin.take().expect("stdin");
        stdin
            .write_all(answer.unwrap_or_default().as_bytes())
            .await
            .expect("the answer writes");
        drop(stdin);
        let output = timeout(DEADLINE, child.wait_with_output())
            .await
            .unwrap_or_else(|_| panic!("libid-pay ran past {DEADLINE:?}"))
            .expect("libid-pay exits");
        Run(output)
    }
}

/// One run of the command.
struct Run(Output);

impl Run {
    /// Asserts it failed and said `text`.
    fn refused(&self, text: &str) {
        let stderr = String::from_utf8_lossy(&self.0.stderr);
        assert!(!self.0.status.success(), "it succeeded: {:?}", self.0);
        assert!(stderr.contains(text), "{text:?} not in: {stderr}");
    }

    /// Asserts it succeeded and returns its stdout.
    fn passed(&self) -> String {
        assert!(self.0.status.success(), "it failed: {:?}", self.0);
        String::from_utf8_lossy(&self.0.stdout).into_owned()
    }
}

#[tokio::test]
async fn bind_refuses_what_the_chain_would_not_take_then_binds_and_publishes_once() {
    let stack = Stack::deployed().await;
    // The launch X verifier prices a proof as the file does.
    let launch = stack
        .registry()
        .quoteBind(platforms::X.id(), LAUNCH_VERIFIER_VERSION)
        .call()
        .await
        .expect("quoteBind");
    assert_eq!(launch, stack.terms.proof_fee);
    let payer = PrivateKeySigner::random();
    let handoff = stack.handoff(payer.address(), "alice").await;

    // A verifier quoting other than the file's price.
    let cheap = stack.verify_x_with(U256::from(1)).await;
    stack
        .pay(&payer, &handoff, "alice", None)
        .await
        .refused(&format!(
        "the registry quotes 1 wei for the proof; the network file prices it at {} wei",
        stack.terms.proof_fee
    ));
    let stub = stack.verify_x_with(stack.terms.proof_fee).await;
    assert_ne!(cheap, stub);

    // A handle the proof does not prove.
    stack
        .pay(&payer, &handoff, "bob", None)
        .await
        .refused("\"bob\" is handle node");

    // Enough for the value, not for its gas at the cap.
    let short = stack.terms.price() + U256::from(10u64.pow(15));
    stack
        .owner
        .anvil_set_balance(payer.address(), short)
        .await
        .expect("anvil_setBalance");
    stack
        .pay(&payer, &handoff, "alice", None)
        .await
        .refused(&format!("the payer {} holds {short} wei", payer.address()));
    let funded = U256::from(10u64.pow(19));
    stack
        .owner
        .anvil_set_balance(payer.address(), funded)
        .await
        .expect("anvil_setBalance");

    // A claim the registry refuses.
    let observed = StubPlatformVerifier::new(stub, &stack.owner);
    observed
        .setObservedAt(0)
        .send()
        .await
        .expect("setObservedAt sends")
        .get_receipt()
        .await
        .expect("setObservedAt lands");
    stack
        .pay(&payer, &handoff, "alice", None)
        .await
        .refused("the bind would revert: IdentityRegistry::NoObservationTime()");
    observed
        .setObservedAt(1_770_000_000)
        .send()
        .await
        .expect("setObservedAt sends")
        .get_receipt()
        .await
        .expect("setObservedAt lands");

    // A transaction of the payer's in flight.
    stack
        .owner
        .anvil_set_auto_mine(false)
        .await
        .expect("automine off");
    let payer_wallet = ProviderBuilder::new()
        .wallet(EthereumWallet::from(payer.clone()))
        .connect_http(stack.anvil.endpoint_url());
    let in_flight = payer_wallet
        .send_transaction(
            TransactionRequest::default()
                .to(payer.address())
                .value(U256::ZERO),
        )
        .await
        .expect("a transfer sends");
    stack
        .pay(&payer, &handoff, "alice", None)
        .await
        .refused("has 1 transaction(s) pending");
    stack.owner.evm_mine(None).await.expect("evm_mine");
    stack
        .owner
        .anvil_set_auto_mine(true)
        .await
        .expect("automine on");
    in_flight.get_receipt().await.expect("the transfer lands");

    // A prompt answered no.
    let before = stack.nonce(payer.address()).await;
    stack
        .pay(&payer, &handoff, "alice", Some("no\n"))
        .await
        .refused("aborted — nothing was sent");
    assert_eq!(stack.nonce(payer.address()).await, before);

    let stdout = stack
        .pay(&payer, &handoff, "alice", Some("yes\n"))
        .await
        .passed();
    assert!(stdout.contains("Sends 2 transactions"), "{stdout}");
    assert!(stdout.contains("bind: 0x"), "{stdout}");
    assert!(stdout.contains("publish: 0x"), "{stdout}");
    assert!(
        stdout.contains(&format!("primary handle of {}: alice", payer.address())),
        "{stdout}"
    );
    assert_eq!(stack.nonce(payer.address()).await, before + 2);
    let node = stack.node("alice").await;
    let registry = stack.registry();
    assert_eq!(
        registry
            .handleBinding(node)
            .call()
            .await
            .expect("handleBinding")
            .holder,
        payer.address()
    );
    let primary = registry
        .primaryHandleOf(payer.address())
        .call()
        .await
        .expect("primaryHandleOf");
    assert_eq!(
        (primary.platformId, primary.handle.as_str()),
        (platforms::X.id(), "alice")
    );

    // A rerun sends nothing.
    let stdout = stack.pay(&payer, &handoff, "alice", None).await.passed();
    assert!(stdout.contains("bind: landed before this run"), "{stdout}");
    assert!(stdout.contains("publish: set before this run"), "{stdout}");
    assert_eq!(stack.nonce(payer.address()).await, before + 2);
}

/// A bind that landed without its publish, as a wallet sending the handoff
/// leaves it: the command publishes alone.
#[tokio::test]
async fn bind_publishes_alone_after_a_bind_that_landed() {
    let stack = Stack::deployed().await;
    stack.verify_x_with(stack.terms.proof_fee).await;
    let payer = PrivateKeySigner::random();
    stack
        .owner
        .anvil_set_balance(payer.address(), U256::from(10u64.pow(19)))
        .await
        .expect("anvil_setBalance");
    let path = stack.handoff(payer.address(), "alice").await;
    let handoff = Handoff::read(&path).expect("the handoff reads");
    let receipt = ProviderBuilder::new()
        .wallet(EthereumWallet::from(payer.clone()))
        .connect_http(stack.anvil.endpoint_url())
        .send_transaction(
            TransactionRequest::default()
                .to(handoff.to)
                .value(handoff.value)
                .input(handoff.data.into()),
        )
        .await
        .expect("the bind sends")
        .get_receipt()
        .await
        .expect("the bind lands");
    assert!(receipt.status(), "{receipt:?}");
    let before = stack.nonce(payer.address()).await;

    // Nothing left for the publish's gas.
    stack
        .owner
        .anvil_set_balance(payer.address(), U256::ZERO)
        .await
        .expect("anvil_setBalance");
    stack
        .pay(&payer, &path, "alice", None)
        .await
        .refused(&format!("the payer {} holds 0 wei", payer.address()));
    stack
        .owner
        .anvil_set_balance(payer.address(), U256::from(10u64.pow(19)))
        .await
        .expect("anvil_setBalance");

    let stdout = stack
        .pay(&payer, &path, "alice", Some("yes\n"))
        .await
        .passed();
    assert!(stdout.contains("bind: landed before this run"), "{stdout}");
    assert!(stdout.contains("Sends 1 transaction: publish"), "{stdout}");
    assert!(stdout.contains("publish: 0x"), "{stdout}");
    assert_eq!(stack.nonce(payer.address()).await, before + 1);
    let primary = stack
        .registry()
        .primaryHandleOf(payer.address())
        .call()
        .await
        .expect("primaryHandleOf");
    assert_eq!(primary.handle, "alice");
}
