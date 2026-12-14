//! The fee cap on apply's RPC client: which sends it holds to
//! `max_fee_per_gas`, which it refuses, and which pass.

use alloy::{
    consensus::{
        SignableTransaction,
        Signed,
        TxEip1559,
        TxLegacy,
    },
    eips::Encodable2718,
    network::TxSignerSync,
    primitives::{
        address,
        Signature,
        TxKind,
    },
    rpc::json_rpc::Request,
    signers::local::PrivateKeySigner,
};

use alloy::{
    consensus::{
        Transaction,
        TxEnvelope,
    },
    eips::Decodable2718,
    primitives::{
        hex,
        Bytes,
    },
    rpc::json_rpc::{
        RequestPacket,
        ResponsePacket,
        SerializedRequest,
    },
    transports::{
        TransportError,
        TransportErrorKind,
        TransportFut,
    },
};
use libid_contracts::factory::CREATE2_DEPLOYER_INSTALL_TX;
use libid_deploy::fee_cap::FeeCap;
use std::task::{
    Context,
    Poll,
};
use tower::{
    Layer,
    Service,
};

const CAP: u128 = 50_000_000_000;

/// An `eth_sendRawTransaction` request carrying `raw`.
fn send_raw(raw: &[u8]) -> SerializedRequest {
    send_raw_as("eth_sendRawTransaction", raw)
}

/// A `method` request carrying `raw`, as `eth_sendRawTransaction` does.
fn send_raw_as(method: &'static str, raw: &[u8]) -> SerializedRequest {
    Request::new(method, 1u64.into(), (Bytes::copy_from_slice(raw),))
        .serialize()
        .expect("request serializes")
}

/// `tx` signed by a throwaway key, encoded as the wire carries it.
fn signed<T: SignableTransaction<Signature>>(mut tx: T) -> Vec<u8>
where
    TxEnvelope: From<Signed<T>>,
{
    let signer = PrivateKeySigner::random();
    let signature = signer.sign_transaction_sync(&mut tx).expect("signs");
    TxEnvelope::from(tx.into_signed(signature)).encoded_2718()
}

fn eip1559(max_fee_per_gas: u128) -> Vec<u8> {
    signed(TxEip1559 {
        chain_id: 1,
        gas_limit: 21_000,
        max_fee_per_gas,
        max_priority_fee_per_gas: 1,
        to: TxKind::Call(address!("0x00000000000000000000000000000000000000aa")),
        ..Default::default()
    })
}

fn legacy(gas_price: u128) -> Vec<u8> {
    signed(TxLegacy {
        chain_id: Some(1),
        gas_limit: 21_000,
        gas_price,
        to: TxKind::Call(address!("0x00000000000000000000000000000000000000aa")),
        ..Default::default()
    })
}

#[test]
fn an_eip1559_fill_passes_at_the_cap_and_is_refused_above_it() {
    let cap = FeeCap::new("base", CAP);
    cap.check(&send_raw(&eip1559(CAP))).expect("at the cap");
    let message = cap
        .check(&send_raw(&eip1559(CAP + 1)))
        .expect_err("refused")
        .to_string();
    assert!(
        message.contains(&format!(
            "base: refusing to send a transaction at {} wei",
            CAP + 1
        )) && message.contains(&format!("max_fee_per_gas {CAP} wei")),
        "{message}"
    );
}

#[test]
fn a_legacy_fill_is_held_to_the_cap_by_its_gas_price() {
    let cap = FeeCap::new("bsc", CAP);
    cap.check(&send_raw(&legacy(CAP))).expect("at the cap");
    let message = cap
        .check(&send_raw(&legacy(CAP + 1)))
        .expect_err("refused")
        .to_string();
    assert!(
        message.contains(&format!("at {} wei per gas", CAP + 1)),
        "{message}"
    );
}

#[test]
fn a_send_that_does_not_decode_is_refused() {
    let cap = FeeCap::new("base", CAP);
    let message = cap
        .check(&send_raw(&[0x02, 0xc0]))
        .expect_err("refused")
        .to_string();
    assert!(message.contains("does not decode"), "{message}");
}

#[test]
fn the_create2_deployer_install_passes_at_its_fixed_gas_price() {
    let install = hex::decode(CREATE2_DEPLOYER_INSTALL_TX).expect("hex");
    let fee = TxEnvelope::decode_2718_exact(&install[..])
        .expect("decodes")
        .max_fee_per_gas();
    assert!(fee > CAP, "the install's {fee} wei is above the cap");
    FeeCap::new("base", CAP)
        .check(&send_raw(&install))
        .expect("passes");
}

#[test]
fn a_sync_raw_send_is_held_to_the_cap_like_the_plain_one() {
    let cap = FeeCap::new("base", CAP);
    let sync = "eth_sendRawTransactionSync";
    cap.check(&send_raw_as(sync, &eip1559(CAP)))
        .expect("at the cap");
    let message = cap
        .check(&send_raw_as(sync, &eip1559(CAP + 1)))
        .expect_err("refused")
        .to_string();
    assert!(
        message.contains(&format!("at {} wei per gas", CAP + 1)),
        "{message}"
    );
}

#[test]
fn a_send_method_whose_fee_it_does_not_read_is_refused() {
    let message = FeeCap::new("base", CAP)
        .check(&send_raw_as("eth_sendPrivateTransaction", &eip1559(1)))
        .expect_err("refused")
        .to_string();
    assert!(
        message.contains("base: refusing eth_sendPrivateTransaction"),
        "{message}"
    );
}

/// A send method spelled in another letter case is refused, its fee
/// unread, like any send whose fee the cap does not read.
#[test]
fn a_send_method_in_another_letter_case_is_refused() {
    for method in [
        "ETH_sendRawTransaction",
        "eth_SendRawTransaction",
        "Eth_sendRawTransactionSync",
        "eth_SendTransaction",
    ] {
        let message = FeeCap::new("base", CAP)
            .check(&send_raw_as(method, &eip1559(1)))
            .expect_err(method)
            .to_string();
        assert!(
            message.contains(&format!("base: refusing {method}")),
            "{message}"
        );
    }
}

#[test]
fn a_dev_chain_unsigned_send_passes() {
    let request = Request::new("eth_sendTransaction", 1u64.into(), ())
        .serialize()
        .expect("request serializes");
    FeeCap::new("base", 0).check(&request).expect("passes");
}

#[test]
fn other_methods_pass_unchecked() {
    let request = Request::new("eth_gasPrice", 1u64.into(), ())
        .serialize()
        .expect("request serializes");
    FeeCap::new("base", 0).check(&request).expect("passes");
}

/// An endpoint that answers every packet with an error naming itself, so a
/// test tells a refusal by the cap from a packet that reached it.
#[derive(Clone)]
struct Endpoint;

impl Service<RequestPacket> for Endpoint {
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: RequestPacket) -> Self::Future {
        Box::pin(async { Err(TransportErrorKind::custom_str("the endpoint got it")) })
    }
}

#[tokio::test]
async fn a_batch_is_refused_when_any_send_in_it_is_above_the_cap() {
    let packet =
        RequestPacket::Batch(vec![send_raw(&eip1559(CAP)), send_raw(&eip1559(CAP + 1))]);
    let message = FeeCap::new("base", CAP)
        .layer(Endpoint)
        .call(packet)
        .await
        .expect_err("refused")
        .to_string();
    assert!(
        message.contains(&format!("at {} wei per gas", CAP + 1)),
        "{message}"
    );
}
