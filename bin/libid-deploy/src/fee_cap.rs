//! An RPC client layer that holds every signed transaction to the network's
//! fee cap.
//!
//! A signed transaction leaves the deployer through `eth_sendRawTransaction`
//! or a method named after it (`eth_sendRawTransactionSync`). [`FeeCap`]
//! decodes each one before it goes out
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
//! Any other `eth_send*` method is refused, its fee unread, and so is any
//! method that differs from `eth_send` only in letter case. A dev chain's
//! `eth_sendTransaction` passes: the node signs that one with an account it
//! holds, not the deployer. Methods that send nothing pass unchanged.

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

/// The method that carries a signed transaction, and the prefix of the ones
/// named after it.
const SEND_RAW: &str = "eth_sendRawTransaction";
/// The prefix of every method that sends, in any letter case.
const SEND: &str = "eth_send";
/// The send a dev chain's node signs itself.
const SEND_UNSIGNED: &str = "eth_sendTransaction";

/// Whether a request sends a transaction.
pub(crate) trait Sends {
    /// Its method is an `eth_send*`, in any letter case.
    fn sends(&self) -> bool;
}

impl Sends for SerializedRequest {
    fn sends(&self) -> bool {
        self.method()
            .get(..SEND.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(SEND))
    }
}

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
    /// than the CREATE2 deployer's install, one that does not decode, or
    /// sends by a method whose fee it does not read.
    pub fn check(&self, request: &SerializedRequest) -> Result<(), TransportError> {
        let method = request.method();
        if !request.sends() || method == SEND_UNSIGNED {
            return Ok(());
        }
        if !method.starts_with(SEND_RAW) {
            return Err(TransportErrorKind::custom_str(&format!(
                "{}: refusing {method}, a send whose fee per gas cannot be held to \
                 max_fee_per_gas {} wei — nothing was sent",
                self.network, self.max_fee_per_gas
            )));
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
