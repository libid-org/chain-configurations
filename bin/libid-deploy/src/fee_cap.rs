//! An RPC client layer that holds every signed transaction to the network's
//! fee cap.
//!
//! A signed transaction leaves the deployer only through
//! `eth_sendRawTransaction`. [`FeeCap`] decodes each one before it goes out
//! and refuses it when the fee per gas it may pay is above the network's
//! `max_fee_per_gas`: the EIP-1559 `maxFeePerGas`, or a legacy or EIP-2930
//! `gasPrice`. The fee is whatever the provider's fillers took from the
//! endpoint's quotes, so the cap bounds what an apply pays whatever the
//! endpoint answers. A send that does not decode is refused too. The refusal
//! names the network, the cap and the fee, never the endpoint or the request.
//!
//! The canonical CREATE2 deployer's install, [`CREATE2_DEPLOYER_INSTALL_TX`],
//! passes at its fixed 100 gwei: its keyless signer pays for it from the
//! fixed `CREATE2_DEPLOYER_FUNDING_WEI` the deployer sends it, a transfer held
//! to the cap like any other.
//!
//! Other methods pass unchanged, a dev chain's `eth_sendTransaction` among
//! them: the node signs that one with an account it holds, not the deployer.

use std::task::{
    Context,
    Poll,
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
use tower::{
    Layer,
    Service,
};

/// The method that carries a signed transaction.
const SEND_RAW: &str = "eth_sendRawTransaction";

/// The layer: the network's name, which refusals carry, and its cap in wei
/// per gas.
#[derive(Clone, Debug)]
pub struct FeeCap {
    network: String,
    max_fee_per_gas: u128,
}

impl FeeCap {
    /// The cap `max_fee_per_gas` wei per gas on `network`.
    pub fn new(network: impl Into<String>, max_fee_per_gas: u128) -> Self {
        Self {
            network: network.into(),
            max_fee_per_gas,
        }
    }

    /// Refuses `request` when it sends a transaction above the cap, other
    /// than the CREATE2 deployer's install, or one that does not decode.
    pub fn check(&self, request: &SerializedRequest) -> Result<(), TransportError> {
        if request.method() != SEND_RAW {
            return Ok(());
        }
        let raw = request
            .params()
            .and_then(|params| serde_json::from_str::<(Bytes,)>(params.get()).ok())
            .map(|(raw,)| raw);
        if raw
            .as_ref()
            .is_some_and(|raw| hex::encode_prefixed(raw) == CREATE2_DEPLOYER_INSTALL_TX)
        {
            return Ok(());
        }
        let fee = raw
            .and_then(|raw| TxEnvelope::decode_2718_exact(&raw).ok())
            .map(|envelope| envelope.max_fee_per_gas())
            .ok_or_else(|| {
                TransportErrorKind::custom_str(&format!(
                    "{}: refusing to send a transaction that does not decode as a \
                     signed transaction, so its fee per gas cannot be held to \
                     max_fee_per_gas {} wei",
                    self.network, self.max_fee_per_gas
                ))
            })?;
        if fee > self.max_fee_per_gas {
            return Err(TransportErrorKind::custom_str(&format!(
                "{}: refusing to send a transaction at {fee} wei per gas, above \
                 max_fee_per_gas {} wei — nothing was sent",
                self.network, self.max_fee_per_gas
            )));
        }
        Ok(())
    }
}

impl<S> Layer<S> for FeeCap {
    type Service = FeeCapService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        FeeCapService {
            inner,
            cap: self.clone(),
        }
    }
}

/// The transport [`FeeCap`] wraps.
#[derive(Clone, Debug)]
pub struct FeeCapService<S> {
    inner: S,
    cap: FeeCap,
}

impl<S> Service<RequestPacket> for FeeCapService<S>
where
    S: Service<RequestPacket, Response = ResponsePacket, Error = TransportError>
        + Send
        + Clone
        + 'static,
    S::Future: Send + 'static,
{
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, packet: RequestPacket) -> Self::Future {
        let checked = packet.requests().iter().try_for_each(|r| self.cap.check(r));
        let mut inner = self.inner.clone();
        Box::pin(async move {
            checked?;
            inner.call(packet).await
        })
    }
}

#[cfg(test)]
mod tests {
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

    use super::*;

    const CAP: u128 = 50_000_000_000;

    /// An `eth_sendRawTransaction` request carrying `raw`.
    fn send_raw(raw: &[u8]) -> SerializedRequest {
        Request::new(SEND_RAW, 1u64.into(), (Bytes::copy_from_slice(raw),))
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
    fn other_methods_pass_unchecked() {
        let request = Request::new("eth_gasPrice", 1u64.into(), ())
            .serialize()
            .expect("request serializes");
        FeeCap::new("base", 0).check(&request).expect("passes");
    }
}
