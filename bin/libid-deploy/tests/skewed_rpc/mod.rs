//! A JSON-RPC endpoint in front of anvil that answers one kind of request
//! the way a load-balanced production endpoint can get it wrong, or refuses
//! every request as a provider can. Every other request passes through
//! unchanged.

use std::{
    convert::Infallible,
    sync::{
        atomic::{
            AtomicU32,
            Ordering,
        },
        Arc,
    },
};

use alloy::{
    eips::BlockId,
    primitives::{
        Address,
        Selector,
        U64,
    },
    providers::{
        DynProvider,
        Provider,
        ProviderBuilder,
    },
    rpc::{
        json_rpc::{
            ErrorPayload,
            Id,
            Response,
            ResponsePayload,
            RpcError,
        },
        types::{
            FeeHistory,
            TransactionRequest,
        },
    },
};
use http_body_util::{
    BodyExt,
    Full,
};
use hyper::{
    body::{
        Bytes,
        Incoming,
    },
    server::conn::http1,
    service::service_fn,
    Request,
    Response as HttpResponse,
    StatusCode,
};
use hyper_util::rt::TokioIo;
use serde::{
    Deserialize,
    Serialize,
};
use serde_json::value::{
    to_raw_value,
    RawValue,
};
use tokio::{
    net::{
        TcpListener,
        TcpStream,
    },
    task::JoinHandle,
};
use url::Url;

/// The state reads a skew applies to, each with the position of its block
/// parameter.
const READS: [(&str, usize); 5] = [
    ("eth_call", 1),
    ("eth_estimateGas", 1),
    ("eth_getBalance", 1),
    ("eth_getCode", 1),
    ("eth_getStorageAt", 2),
];

/// What the endpoint gets wrong.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Skew {
    /// A state read at `latest` answers from the block before the head: the
    /// backend serving it has not seen the block that mined the transaction
    /// just confirmed. The latest block it names is that block too. A read
    /// at a named block is answered there.
    LatestBehind,
    /// The first `eth_blockNumber` names the block before the head, as a
    /// backend does that has not seen the newest one.
    NumberBehind,
    /// `eth_estimateGas` answers half the gas the transaction needs, so it
    /// is mined and runs out of gas.
    HalfGasEstimate,
    /// The first this many state reads at a named block answer `header not
    /// found`, as Arbitrum's RPC answers for a block the backend serving the
    /// read has not seen yet.
    UnseenBlock(u32),
    /// `eth_feeHistory` quotes every base fee this many times over, so a
    /// fee filled from it is that many times what the chain charges.
    BaseFeeTimes(u128),
    /// Every request is answered, at this status and without reaching the
    /// upstream, with a JSON-RPC error whose message names the path and
    /// query it was sent to and whose data holds the whole URL.
    Refuse(StatusCode),
    /// The first signed transaction reaches the node, and the endpoint
    /// answers it `503`: the sender never learns that it was taken.
    SendUnanswered,
    /// Every `eth_call` of the function with this selector answers an error
    /// of the backend's own, which says nothing about the contract.
    CallUnavailable(Selector),
    /// The same, but only where the function's first argument is this address.
    CallAboutUnavailable(Selector, Address),
}

/// The endpoint, serving until it is dropped.
pub(crate) struct SkewedRpc {
    endpoint: String,
    server: JoinHandle<()>,
}

impl SkewedRpc {
    /// Serve on a free local port, forwarding to `upstream` with `skew`.
    pub(crate) async fn start(upstream: Url, skew: Skew) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let upstream = Upstream {
            node: ProviderBuilder::new().connect_http(upstream).erased(),
            skew,
            skewed: Arc::new(AtomicU32::new(0)),
            origin: endpoint.clone(),
        };
        let server = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.expect("accept");
                tokio::spawn(upstream.clone().serve(stream));
            }
        });
        Self { endpoint, server }
    }

    /// `http://127.0.0.1:<port>`.
    pub(crate) fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

impl Drop for SkewedRpc {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// The data of a [`Skew::Refuse`] error: the URL the request was sent to.
#[derive(Serialize)]
struct Asked {
    url: String,
}

/// A JSON-RPC request, its `params` left out by a method that takes none.
#[derive(Deserialize)]
struct Call {
    id: Id,
    method: String,
    #[serde(default)]
    params: Vec<Box<RawValue>>,
}

impl Call {
    /// Whether the transaction at `params[0]` calls the function `selector`,
    /// with `about` as its first argument where one is given.
    fn calls(&self, selector: Selector, about: Option<Address>) -> bool {
        let mut start = selector.to_vec();
        start.extend(about.iter().flat_map(|address| address.into_word()));
        self.params
            .first()
            .map(|tx| {
                serde_json::from_str::<TransactionRequest>(tx.get())
                    .expect("a transaction request")
            })
            .and_then(|tx| tx.input.into_input())
            .is_some_and(|input| input.starts_with(&start))
    }

    /// The block this read names at `params[at]`: `None` for `latest` or
    /// none given.
    fn named_block(&self, at: usize) -> Option<BlockId> {
        let block = serde_json::from_str::<BlockId>(self.params.get(at)?.get())
            .expect("a block id");
        (block != BlockId::latest()).then_some(block)
    }
}

/// The node behind the endpoint, and what the endpoint gets wrong.
#[derive(Clone)]
struct Upstream {
    node: DynProvider,
    skew: Skew,
    /// Requests [`Skew::UnseenBlock`] or [`Skew::SendUnanswered`] skewed so
    /// far.
    skewed: Arc<AtomicU32>,
    /// `http://127.0.0.1:<port>`, the endpoint's own origin.
    origin: String,
}

impl Upstream {
    /// Answers each request that comes over `stream`, until it closes.
    async fn serve(self, stream: TcpStream) {
        let service = service_fn(|request| self.respond(request));
        http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await
            .expect("serve");
    }

    /// The response to `request`, with [`Self::answer`]'s status and body.
    async fn respond(
        &self,
        request: Request<Incoming>,
    ) -> Result<HttpResponse<Full<Bytes>>, Infallible> {
        let asked = request
            .uri()
            .path_and_query()
            .map(ToString::to_string)
            .unwrap_or_default();
        let body = request
            .into_body()
            .collect()
            .await
            .expect("request body")
            .to_bytes();
        let (status, answer) = self.answer(&body, &asked).await;
        let response = HttpResponse::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(Full::new(answer))
            .expect("response builds");
        Ok(response)
    }

    /// The upstream's answer to `body`, sent to the path and query `asked`,
    /// skewed, with its HTTP status.
    async fn answer(&self, body: &[u8], asked: &str) -> (StatusCode, Bytes) {
        let mut call: Call = serde_json::from_slice(body).expect("a JSON-RPC request");
        if let Skew::Refuse(status) = self.skew {
            let refusal = ErrorPayload {
                code: -32601,
                message: format!("no route for {asked}").into(),
                data: Some(
                    to_raw_value(&Asked {
                        url: format!("{}{asked}", self.origin),
                    })
                    .expect("data serializes"),
                ),
            };
            return (status, call.id.reply(ResponsePayload::Failure(refusal)));
        }
        if let Some((_, at)) = READS.iter().find(|(method, _)| *method == call.method) {
            match (self.skew, call.named_block(*at)) {
                (Skew::LatestBehind, None) => self.lag(&mut call.params, *at).await,
                (Skew::UnseenBlock(reads), Some(_)) if self.among_first(reads) => {
                    return (
                        StatusCode::OK,
                        call.id.reply(ResponsePayload::Failure(ErrorPayload {
                            code: -32000,
                            message: "header not found".into(),
                            data: None,
                        })),
                    );
                }
                _ => {}
            }
        }
        if matches!(self.skew, Skew::LatestBehind)
            && call.method == "eth_getBlockByNumber"
            && call.named_block(0).is_none()
        {
            self.lag(&mut call.params, 0).await;
        }
        let unavailable = match self.skew {
            Skew::CallUnavailable(selector) => Some((selector, None)),
            Skew::CallAboutUnavailable(selector, about) => Some((selector, Some(about))),
            _ => None,
        };
        if let Some((selector, about)) = unavailable {
            if call.method == "eth_call" && call.calls(selector, about) {
                let failure = ErrorPayload {
                    code: -32000,
                    message: "backend unavailable".into(),
                    data: None,
                };
                return (
                    StatusCode::OK,
                    call.id.reply(ResponsePayload::Failure(failure)),
                );
            }
        }
        let params = to_raw_value(&call.params).expect("params serialize");
        let payload = match self
            .node
            .raw_request_dyn(call.method.clone().into(), &params)
            .await
        {
            Ok(result)
                if matches!(self.skew, Skew::NumberBehind)
                    && call.method == "eth_blockNumber"
                    && self.among_first(1) =>
            {
                let head: U64 = serde_json::from_str(result.get()).expect("a number");
                let behind = to_raw_value(&(head - U64::from(1)));
                ResponsePayload::Success(behind.expect("the number serializes"))
            }
            Ok(result) => ResponsePayload::Success(self.skewed(&call.method, result)),
            Err(RpcError::ErrorResp(error)) => ResponsePayload::Failure(error),
            Err(e) => panic!("upstream {}: {e}", call.method),
        };
        if matches!(self.skew, Skew::SendUnanswered)
            && call.method == "eth_sendRawTransaction"
            && self.among_first(1)
        {
            return (StatusCode::SERVICE_UNAVAILABLE, Bytes::new());
        }
        (StatusCode::OK, call.id.reply(payload))
    }

    /// Whether this request is one of the first `count` that the skew
    /// applies to.
    fn among_first(&self, count: u32) -> bool {
        self.skewed
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |skewed| {
                (skewed < count).then(|| skewed + 1)
            })
            .is_ok()
    }

    /// Point a read at `latest`, its block at `params[at]` or left out,
    /// at the block before the head.
    async fn lag(&self, params: &mut Vec<Box<RawValue>>, at: usize) {
        let head = self.node.get_block_number().await.expect("head");
        let behind = to_raw_value(&BlockId::number(head.saturating_sub(1)))
            .expect("block serializes");
        match params.get_mut(at) {
            Some(block) => *block = behind,
            None => params.push(behind),
        }
    }

    /// The upstream's `result` for `method`, as the skew answers it: the gas
    /// estimate [`Skew::HalfGasEstimate`] halves, the base fees
    /// [`Skew::BaseFeeTimes`] multiplies.
    fn skewed(&self, method: &str, result: Box<RawValue>) -> Box<RawValue> {
        match (self.skew, method) {
            (Skew::HalfGasEstimate, "eth_estimateGas") => {
                let gas: U64 =
                    serde_json::from_str(result.get()).expect("a gas estimate");
                to_raw_value(&(gas / U64::from(2))).expect("gas serializes")
            }
            (Skew::BaseFeeTimes(times), "eth_feeHistory") => {
                let mut history: FeeHistory =
                    serde_json::from_str(result.get()).expect("a fee history");
                for fee in &mut history.base_fee_per_gas {
                    *fee *= times;
                }
                to_raw_value(&history).expect("fee history serializes")
            }
            _ => result,
        }
    }
}

/// Answers a request by its id.
trait Replies {
    /// The response to the request.
    fn reply(self, payload: ResponsePayload) -> Bytes;
}

impl Replies for Id {
    fn reply(self, payload: ResponsePayload) -> Bytes {
        serde_json::to_vec(&Response { id: self, payload })
            .expect("response serializes")
            .into()
    }
}
