//! An RPC client layer that repeats reads, and sends a transaction once.
//!
//! A retry layer sends a call again after an answer such as HTTP 503, which
//! says nothing about whether the node took the call. A read may go out
//! again. A transaction may have been mined by then, so [`SendOnce`] passes
//! every `eth_send*` call around the retry layer, and the caller gets the
//! error of its one send.

use std::task::{
    Context,
    Poll,
};

use alloy::{
    rpc::json_rpc::{
        RequestPacket,
        ResponsePacket,
    },
    transports::{
        TransportError,
        TransportFut,
    },
};
use tower::{
    Layer,
    Service,
};

use crate::fee_cap::Sends;

/// The layer: `retry`, for every call that sends nothing.
#[derive(Clone, Debug)]
pub struct SendOnce<R> {
    retry: R,
}

impl<R> SendOnce<R> {
    /// Repeats through `retry` the calls that send nothing.
    pub fn around(retry: R) -> Self {
        Self { retry }
    }
}

impl<S: Clone, R: Layer<S>> Layer<S> for SendOnce<R> {
    type Service = SendOnceService<S, R::Service>;

    fn layer(&self, inner: S) -> Self::Service {
        SendOnceService {
            retrying: self.retry.layer(inner.clone()),
            once: inner,
        }
    }
}

/// The transport [`SendOnce`] wraps, bare and under its retry layer.
#[derive(Clone, Debug)]
pub struct SendOnceService<S, T> {
    once: S,
    retrying: T,
}

impl<S, T> Service<RequestPacket> for SendOnceService<S, T>
where
    S: Service<
        RequestPacket,
        Response = ResponsePacket,
        Error = TransportError,
        Future = TransportFut<'static>,
    >,
    T: Service<
        RequestPacket,
        Response = ResponsePacket,
        Error = TransportError,
        Future = TransportFut<'static>,
    >,
{
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        match self.once.poll_ready(cx) {
            Poll::Ready(Ok(())) => self.retrying.poll_ready(cx),
            waiting => waiting,
        }
    }

    fn call(&mut self, packet: RequestPacket) -> Self::Future {
        if packet.requests().iter().any(Sends::sends) {
            self.once.call(packet)
        } else {
            self.retrying.call(packet)
        }
    }
}
