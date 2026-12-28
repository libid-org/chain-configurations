//! `[payment]` on an anvil with the Safe v1.4.1 contracts: the
//! `registry_fees` Safe pays the refund payer once, and every refusal leaves
//! each balance as it was. Requires the `anvil` binary on PATH (foundry).

use std::path::{
    Path,
    PathBuf,
};

use alloy::{
    hex,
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
    signers::local::PrivateKeySigner,
    sol,
};
use libid_deploy::{
    apply::{
        Applier,
        Options,
    },
    config::NetworkConfig,
    payment::{
        refund_payer,
        SafePayment,
        Standing,
        PAYING_SAFE,
    },
    plan::{
        Plan,
        Status,
    },
    rpc::RpcEndpoint,
    safes::{
        ISafe,
        ISafeCalls,
        ISafeProxyFactory,
        OwnerSet,
        Safe,
        PROXY_FACTORY,
        SAFE_CONTRACTS,
    },
    signer::SignerSource,
};

sol! {
    interface ISafeHash {
        function getTransactionHash(
            address to,
            uint256 value,
            bytes data,
            uint8 operation,
            uint256 safeTxGas,
            uint256 baseGas,
            uint256 gasPrice,
            address gasToken,
            address refundReceiver,
            uint256 _nonce
        ) external view returns (bytes32);
    }
}

const LOCAL: u64 = 31_337;
/// Code that refuses every call.
const REFUSES: &[u8] = &[0xfe];

/// A chain with the deployer's `registry_fees` Safe, and the committed
/// local-dev file with a `[payment]` for it.
struct Chain {
    anvil: AnvilInstance,
    provider: DynProvider,
    deployer: Address,
    dir: tempfile::TempDir,
}

/// What a test compares before and after a run.
#[derive(Debug, PartialEq, Eq)]
struct Held {
    nonce: U256,
    safe: U256,
    payer: U256,
    deployer_sent: u64,
}

impl Chain {
    async fn start(chain_id: u64) -> Self {
        let anvil = Anvil::new()
            .chain_id(chain_id)
            .try_spawn()
            .expect("anvil spawns (is foundry on PATH?)");
        let signer = PrivateKeySigner::from(anvil.keys()[0].clone());
        let deployer = signer.address();
        let provider = ProviderBuilder::new()
            .wallet(EthereumWallet::from(signer))
            .connect_http(anvil.endpoint_url())
            .erased();
        for contract in SAFE_CONTRACTS {
            provider
                .anvil_set_code(contract.address, contract.runtime_code().unwrap())
                .await
                .unwrap();
        }
        let chain = Self {
            anvil,
            provider,
            deployer,
            dir: tempfile::tempdir().expect("tempdir"),
        };
        ISafeProxyFactory::new(PROXY_FACTORY, &chain.provider)
            .call_builder(&chain.declared().create_call())
            .send()
            .await
            .unwrap()
            .get_receipt()
            .await
            .unwrap();
        chain
    }

    fn declared(&self) -> Safe<'static> {
        Safe {
            name: PAYING_SAFE,
            deployer: self.deployer,
        }
    }

    fn safe(&self) -> Address {
        self.declared().address()
    }

    async fn fund_safe(&self, wei: u64) {
        self.provider
            .anvil_set_balance(self.safe(), U256::from(wei))
            .await
            .unwrap();
    }

    fn payment(&self, amount: u64, nonce: u64) -> SafePayment {
        SafePayment::new(
            LOCAL,
            self.safe(),
            refund_payer(LOCAL).unwrap(),
            U256::from(amount),
            nonce,
        )
        .unwrap()
    }

    /// The committed local-dev file with this payment.
    fn file(&self, amount: u64, nonce: u64, deployer_adds_up_to: u64) -> PathBuf {
        let committed =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../networks/local-dev.toml");
        let body = std::fs::read_to_string(committed).expect("local-dev.toml");
        let path = self.dir.path().join("network.toml");
        let payer = refund_payer(LOCAL).unwrap();
        std::fs::write(
            &path,
            format!(
                "{body}\n[payment]\nrefund_payer = \"{payer:#x}\"\namount_wei = \
                 \"{amount}\"\nsafe_nonce = {nonce}\ndeployer_adds_up_to_wei = \
                 \"{deployer_adds_up_to}\"\n"
            ),
        )
        .expect("write the network file");
        path
    }

    fn rpc(&self, cfg: &NetworkConfig) -> RpcEndpoint {
        RpcEndpoint::resolve(cfg, Some(&self.anvil.endpoint())).unwrap()
    }

    /// Runs `pay` on `path` as the deployer: where the payment stood, or the
    /// whole refusal.
    async fn pay(&self, path: &Path) -> Result<Standing, String> {
        let cfg = NetworkConfig::load(path).expect("config loads");
        let key = SignerSource::PrivateKey(hex::encode(self.anvil.keys()[0].to_bytes()));
        let pay = Applier::connect(&cfg, &self.rpc(&cfg), &key, Options::default())
            .await
            .expect("connects")
            .pay()
            .await
            .map_err(|e| format!("{e:#}"))?;
        let standing = pay.standing;
        if standing != Standing::NonceUsed {
            pay.send().await.map_err(|e| format!("{e:#}"))?;
        }
        Ok(standing)
    }

    /// The deployer's next nonce, which `pay` moves behind this provider's
    /// back.
    async fn next_nonce(&self) -> u64 {
        self.provider
            .get_transaction_count(self.deployer)
            .await
            .unwrap()
    }

    async fn held(&self) -> Held {
        let payer = refund_payer(LOCAL).unwrap();
        Held {
            nonce: ISafe::new(self.safe(), &self.provider)
                .nonce()
                .call()
                .await
                .unwrap(),
            safe: self.provider.get_balance(self.safe()).await.unwrap(),
            payer: self.provider.get_balance(payer).await.unwrap(),
            deployer_sent: self.next_nonce().await,
        }
    }

    /// Asserts that `pay` on `path` is refused with `reason` and moves
    /// nothing.
    async fn assert_refused(&self, path: &Path, reason: &str) {
        let before = self.held().await;
        let refusal = self.pay(path).await.expect_err("refused");
        assert!(refusal.contains(reason), "{refusal}");
        assert_eq!(self.held().await, before);
    }

    /// One Safe transaction that moves the owners to `target`.
    async fn change_owners(&self, target: OwnerSet) {
        let safe = self.declared();
        let current = safe.owner_set(&self.provider).await.unwrap();
        ISafe::new(safe.address(), &self.provider)
            .call_builder(&safe.exec_batch(&current.calls_to(&target)))
            .nonce(self.next_nonce().await)
            .send()
            .await
            .unwrap()
            .get_receipt()
            .await
            .unwrap();
    }

    /// Sends `call` with a fresh nonce of the deployer: whether it landed.
    async fn send_raw(&self, call: &ISafeCalls::execTransactionCall) -> bool {
        ISafe::new(self.safe(), &self.provider)
            .call_builder(call)
            .nonce(self.next_nonce().await)
            .gas(500_000)
            .send()
            .await
            .unwrap()
            .get_receipt()
            .await
            .unwrap()
            .status()
    }

    async fn signature(&self, payment: &SafePayment) -> Bytes {
        SignerSource::PrivateKey(hex::encode(self.anvil.keys()[0].to_bytes()))
            .key(None)
            .await
            .unwrap()
            .sign_payment(payment)
            .await
            .unwrap()
    }
}

/// The hash is the Safe's own, on two chains: the chain id is part of it.
#[tokio::test]
async fn the_hash_is_the_safes_own_on_each_chain() {
    let mut hashes: Vec<B256> = Vec::new();
    for chain_id in [LOCAL, 8_453] {
        let chain = Chain::start(chain_id).await;
        let to = refund_payer(chain_id).unwrap();
        let ours =
            SafePayment::new(chain_id, chain.safe(), to, U256::from(700), 3).unwrap();
        let theirs = ISafe::new(chain.safe(), &chain.provider)
            .call_builder(&ISafeHash::getTransactionHashCall {
                to,
                value: U256::from(700),
                data: Bytes::new(),
                operation: 0,
                safeTxGas: U256::ZERO,
                baseGas: U256::ZERO,
                gasPrice: U256::ZERO,
                gasToken: Address::ZERO,
                refundReceiver: Address::ZERO,
                _nonce: U256::from(3),
            })
            .call()
            .await
            .unwrap();
        assert_eq!(ours.hash(), theirs, "chain {chain_id}");
        hashes.push(theirs);
    }
    assert_ne!(hashes[0], hashes[1]);
}

/// A payment lands, a second run sends nothing, and the plan calls it done.
#[tokio::test]
async fn a_payment_lands_once_and_a_second_run_sends_nothing() {
    let chain = Chain::start(LOCAL).await;
    chain.fund_safe(1_000).await;
    let path = chain.file(700, 0, 0);
    let cfg = NetworkConfig::load(&path).unwrap();
    let before = chain.held().await;
    let plan = Plan::build(&cfg, &chain.rpc(&cfg)).await.unwrap();
    assert_eq!(plan.status_of("payment"), Some(Status::Configure));

    let due = Standing::Due {
        deployer_adds: U256::ZERO,
    };
    assert_eq!(chain.pay(&path).await, Ok(due));
    let paid = chain.held().await;
    assert_eq!(
        paid,
        Held {
            nonce: U256::from(1),
            safe: U256::from(300),
            payer: before.payer + U256::from(700),
            deployer_sent: before.deployer_sent + 1,
        }
    );

    assert_eq!(chain.pay(&path).await, Ok(Standing::NonceUsed));
    assert_eq!(chain.held().await, paid);
    let plan = Plan::build(&cfg, &chain.rpc(&cfg)).await.unwrap();
    assert_eq!(plan.status_of("payment"), Some(Status::Ok));
}

/// The Safe itself refuses the signature of a payment that landed, sent
/// again with a fresh nonce of the deployer.
#[tokio::test]
async fn the_safe_refuses_a_second_send_of_the_same_signature() {
    let chain = Chain::start(LOCAL).await;
    chain.fund_safe(2_000).await;
    let payment = chain.payment(700, 0);
    let exec = payment.exec(chain.signature(&payment).await);
    assert!(chain.send_raw(&exec).await);
    let paid = chain.held().await;
    assert!(!chain.send_raw(&exec).await);
    assert_eq!(
        chain.held().await,
        Held {
            deployer_sent: paid.deployer_sent + 1,
            ..paid
        }
    );
}

/// A signature pays its own amount to its own receiver and nothing else.
#[tokio::test]
async fn the_safe_refuses_a_changed_amount_or_receiver() {
    let chain = Chain::start(LOCAL).await;
    chain.fund_safe(2_000).await;
    let payment = chain.payment(700, 0);
    let exec = payment.exec(chain.signature(&payment).await);
    let before = chain.held().await;
    let mut more = exec.clone();
    more.value = U256::from(701);
    assert!(!chain.send_raw(&more).await);
    let mut elsewhere = exec.clone();
    elsewhere.to = Address::repeat_byte(0x11);
    assert!(!chain.send_raw(&elsewhere).await);
    let after = chain.held().await;
    assert_eq!((after.nonce, after.safe), (before.nonce, before.safe));
    assert!(chain.send_raw(&exec).await, "unchanged, it pays");
}

/// A nonce that an owner change used pays nothing.
#[tokio::test]
async fn a_nonce_an_owner_change_used_pays_nothing() {
    let chain = Chain::start(LOCAL).await;
    chain.fund_safe(1_000).await;
    chain
        .change_owners(OwnerSet {
            owners: vec![chain.deployer, chain.anvil.addresses()[1]],
            threshold: 1,
        })
        .await;
    let before = chain.held().await;
    let path = chain.file(700, 0, 0);
    assert_eq!(chain.pay(&path).await, Ok(Standing::NonceUsed));
    assert_eq!(chain.held().await, before);
}

/// A nonce the Safe has not reached is refused.
#[tokio::test]
async fn a_nonce_above_the_safes_next_is_refused() {
    let chain = Chain::start(LOCAL).await;
    chain.fund_safe(1_000).await;
    chain
        .assert_refused(&chain.file(700, 1, 0), "payment.safe_nonce is 1")
        .await;
}

/// The deployer adds exactly what the Safe lacks, in the same transaction,
/// and one wei above its maximum is refused.
#[tokio::test]
async fn the_deployer_adds_what_the_safe_lacks_up_to_its_maximum() {
    let chain = Chain::start(LOCAL).await;
    chain.fund_safe(600).await;
    chain
        .assert_refused(&chain.file(700, 0, 99), "lacks 100 wei")
        .await;

    let before = chain.held().await;
    let due = Standing::Due {
        deployer_adds: U256::from(100),
    };
    assert_eq!(chain.pay(&chain.file(700, 0, 100)).await, Ok(due));
    let paid = chain.held().await;
    assert_eq!(paid.payer, before.payer + U256::from(700));
    assert_eq!(paid.safe, U256::ZERO);
    assert_eq!(paid.nonce, U256::from(1));
}

/// A transfer the receiver refuses reverts everything: the nonce, the Safe's
/// balance and the deployer's part stay, and the same payment lands later.
#[tokio::test]
async fn a_failed_transfer_moves_nothing_and_can_run_again() {
    let chain = Chain::start(LOCAL).await;
    chain.fund_safe(600).await;
    let payer = refund_payer(LOCAL).unwrap();
    let path = chain.file(700, 0, 100);
    chain
        .provider
        .anvil_set_code(payer, REFUSES.into())
        .await
        .unwrap();
    chain.assert_refused(&path, "send failed").await;

    let payment = chain.payment(700, 0);
    let exec = payment.exec(chain.signature(&payment).await);
    let before = chain.held().await;
    assert!(!chain.send_raw(&exec).await, "mined, it reverts");
    let after = chain.held().await;
    assert_eq!((after.nonce, after.safe), (before.nonce, before.safe));

    chain
        .provider
        .anvil_set_code(payer, Bytes::new())
        .await
        .unwrap();
    assert!(chain.pay(&path).await.is_ok());
}

/// A second owner changes nothing while one signature is enough; two needed
/// signatures refuse the payment.
#[tokio::test]
async fn the_deployer_must_be_able_to_sign_alone() {
    let chain = Chain::start(LOCAL).await;
    chain.fund_safe(1_000).await;
    let owners = vec![chain.deployer, chain.anvil.addresses()[1]];
    chain
        .change_owners(OwnerSet {
            owners: owners.clone(),
            threshold: 1,
        })
        .await;
    assert!(chain.pay(&chain.file(200, 1, 0)).await.is_ok());

    chain
        .change_owners(OwnerSet {
            owners,
            threshold: 2,
        })
        .await;
    chain
        .assert_refused(&chain.file(200, 3, 0), "cannot sign alone")
        .await;
}

/// The run without a signer refuses what the payment would be refused for,
/// and shows every field of one that can go out.
#[tokio::test]
async fn a_run_without_a_signer_checks_and_shows_the_payment() {
    let chain = Chain::start(LOCAL).await;
    chain.fund_safe(600).await;
    let dry = async |path: PathBuf| {
        let cfg = NetworkConfig::load(&path).unwrap();
        let applier = Applier::read_only_deployer(&cfg, &chain.rpc(&cfg))
            .await
            .unwrap();
        applier
            .pay()
            .await
            .map(|pay| pay.render())
            .map_err(|e| format!("{e:#}"))
    };
    let refused = dry(chain.file(700, 0, 0)).await.expect_err("refused");
    assert!(refused.contains("lacks 100 wei"), "{refused}");
    let shown = dry(chain.file(700, 0, 100)).await.unwrap();
    for part in [
        format!("{:#x}, holds 600 wei", chain.safe()),
        format!("{:#x}, holds 0 wei", refund_payer(LOCAL).unwrap()),
        "700 wei".into(),
        "0, the Safe's next is 0".into(),
        "100 wei, at most 100 wei".into(),
        "operation call, data empty, safeTxGas 0".into(),
        format!("{:#x}", chain.payment(700, 0).hash()),
    ] {
        assert!(shown.contains(&part), "{part} is not in\n{shown}");
    }
}

/// A file that names another receiver than the chain's refund payer does not
/// load, nor does one without the Safe the payment leaves.
#[tokio::test]
async fn a_file_with_another_receiver_or_without_the_safe_does_not_load() {
    let chain = Chain::start(LOCAL).await;
    let path = chain.file(700, 0, 0);
    let body = std::fs::read_to_string(&path).unwrap();
    let payer = format!("refund_payer = \"{:#x}\"", refund_payer(LOCAL).unwrap());
    let other = format!("refund_payer = \"{:#x}\"", refund_payer(1).unwrap());
    let safe = body.find("[safes.registry_fees]").expect("the Safe");
    let payment = body.find("[payment]").expect("the payment");
    for (changed, reason) in [
        (
            body.replace(&payer, &other),
            "the one address a payment goes to",
        ),
        (
            format!("{}{}", &body[..safe], &body[payment..]),
            "safes.registry_fees, which is not declared",
        ),
    ] {
        std::fs::write(&path, changed).unwrap();
        let refusal = format!("{:#}", NetworkConfig::load(&path).expect_err("refused"));
        assert!(refusal.contains(reason), "{refusal}");
    }
}

/// A payment to anyone but the chain's refund payer, or of nothing, cannot be
/// made.
#[test]
fn a_payment_goes_to_the_refund_payer_of_its_chain_alone() {
    let safe = Address::repeat_byte(0x5a);
    let mainnet = refund_payer(1).unwrap();
    let testnet = refund_payer(LOCAL).unwrap();
    let make = |chain, to, amount| {
        SafePayment::new(chain, safe, to, U256::from(amount), 0).map(|p| p.to())
    };
    assert_eq!(make(1, mainnet, 5).unwrap(), mainnet);
    for (chain, to, amount) in [(1, testnet, 5), (LOCAL, mainnet, 5), (1, mainnet, 0)] {
        assert!(make(chain, to, amount).is_err(), "{chain} {to:#x} {amount}");
    }
    assert!(make(999_999, mainnet, 5).is_err(), "an unknown chain");
}
