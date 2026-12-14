//! A JSON-RPC endpoint that answers every call with a JSON-RPC error whose
//! message names the path and query it was asked at, and whose data holds
//! the whole URL, as a provider's error can.

use std::convert::Infallible;

use alloy::rpc::json_rpc::{
    ErrorPayload,
    Id,
    Response,
    ResponsePayload,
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
    StatusCode,
};
use hyper_util::rt::TokioIo;
use serde::{
    Deserialize,
    Serialize,
};
use serde_json::value::to_raw_value;
use tokio::{
    net::TcpListener,
    task::JoinHandle,
};

/// The endpoint, serving until it is dropped.
pub struct ErringRpc {
    endpoint: String,
    server: JoinHandle<()>,
}

impl ErringRpc {
    /// Serve on a free local port, every answer with `status`.
    pub async fn start(status: StatusCode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let origin = endpoint.clone();
        let server = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.expect("accept");
                let origin = origin.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request: hyper::Request<Incoming>| {
                        let origin = origin.clone();
                        async move {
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
                            let call: Call = serde_json::from_slice(&body)
                                .expect("a JSON-RPC request");
                            let answer = hyper::Response::builder()
                                .status(status)
                                .header("content-type", "application/json")
                                .body(Full::new(call.refused(&origin, &asked)))
                                .expect("response builds");
                            Ok::<_, Infallible>(answer)
                        }
                    });
                    http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await
                        .expect("serve");
                });
            }
        });
        Self { endpoint, server }
    }

    /// `http://127.0.0.1:<port>`.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

impl Drop for ErringRpc {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// A JSON-RPC request, read for its id.
#[derive(Deserialize)]
struct Call {
    id: Id,
}

/// The error's data: the URL the call was sent to.
#[derive(Serialize)]
struct Asked {
    url: String,
}

impl Call {
    /// The error answering this call at `origin` + `asked`.
    fn refused(self, origin: &str, asked: &str) -> Bytes {
        let data = Asked {
            url: format!("{origin}{asked}"),
        };
        let payload: ResponsePayload = ResponsePayload::Failure(ErrorPayload {
            code: -32601,
            message: format!("no route for {asked}").into(),
            data: Some(to_raw_value(&data).expect("data serializes")),
        });
        serde_json::to_vec(&Response {
            id: self.id,
            payload,
        })
        .expect("response serializes")
        .into()
    }
}
