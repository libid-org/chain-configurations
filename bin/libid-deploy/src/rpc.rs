//! Where the JSON-RPC calls go.
//!
//! A network file is the source of truth for what a chain should hold and
//! which chain that is. A real network's file names a public endpoint with
//! no key, which a plan reads through; the apply job passes the `RPC_URL`
//! secret of the network's GitHub environment, and a host may pass a URL,
//! both as `--rpc-url`. `local-dev` names its compose service. The flag
//! wins outright, the file is the default, and an override that is
//! unusable is an error, never a fallback. Nothing but the transport
//! moves: the declared chain id is enforced against whatever answers, and
//! every address stays a function of the file's declarations.

use std::{
    borrow::Cow,
    cmp::Reverse,
    fmt,
    task::{
        Context as TaskContext,
        Poll,
    },
};

use alloy::{
    network::EthereumWallet,
    providers::{
        DynProvider,
        Provider,
        ProviderBuilder,
    },
    rpc::{
        client::{
            ClientBuilder,
            RpcClient,
        },
        json_rpc::{
            ErrorPayload,
            RequestPacket,
            Response,
            ResponsePacket,
            ResponsePayload,
        },
    },
    transports::{
        http::{
            reqwest,
            Http,
        },
        HttpError,
        IntoBoxTransport,
        RpcError,
        TransportError,
        TransportErrorKind,
        TransportFut,
    },
};
use anyhow::{
    anyhow,
    bail,
    Context,
    Result,
};
use libid_contracts::landed::Landed;
use percent_encoding::percent_decode_str;
use serde_json::value::RawValue;
use tower::{
    Layer,
    Service,
};
use url::{
    Position,
    Url,
};

use crate::{
    config::NetworkConfig,
    fee_cap::FeeCap,
};

/// What kind of node answers: a dev chain (anvil or hardhat) takes the
/// cheat calls apply makes there and nowhere else.
pub(crate) trait DevChain {
    /// Whether `web3_clientVersion` reports anvil or hardhat.
    async fn is_dev_chain(&self) -> Result<bool>;
}

impl<P: Provider> DevChain for P {
    async fn is_dev_chain(&self) -> Result<bool> {
        let version = self
            .get_client_version()
            .await
            .map_err(|e| anyhow!("web3_clientVersion failed: {e}"))?
            .to_lowercase();
        Ok(version.contains("anvil") || version.contains("hardhat"))
    }
}

/// Parse an HTTP(S) JSON-RPC URL. A refusal names `label`, the URL's
/// source, and what is wrong with it, never the value, which may carry a
/// key. The transport is HTTP only, so any other scheme is rejected here
/// rather than at the first request.
pub fn parse_rpc_url(raw: &str, label: &str) -> Result<Url> {
    let url: Url = raw
        .trim()
        .parse()
        .map_err(|e| anyhow!("invalid {label}: {e}"))?;
    match url.scheme() {
        "http" | "https" => Ok(url),
        scheme => bail!(
            "invalid {label}: scheme '{scheme}' is not http or https — \
             libid-deploy speaks JSON-RPC over HTTP"
        ),
    }
}

/// The shortest path segment or query value read as a key: provider keys
/// run to 20 characters and more, and a version such as `v2` stays.
const KEY_CHARS: usize = 8;

/// The endpoint one command talks to, and where that choice came from.
#[derive(Clone, PartialEq, Eq)]
pub struct RpcEndpoint {
    url: Url,
    source: Source,
}

/// Where an endpoint came from.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    /// `--rpc-url`, with the origin of the file's endpoint when the file
    /// names one, so prompts and logs can say what was bypassed.
    Flag { file: Option<String> },
    /// The file's `network.rpc_url`.
    File,
}

impl RpcEndpoint {
    /// The endpoint the flag or the file names, if either names one:
    /// `--rpc-url` when given, else the file's `network.rpc_url`. An
    /// override that does not parse is an error naming the flag; nothing
    /// falls back to the file.
    pub fn named(
        cfg: &NetworkConfig,
        override_url: Option<&str>,
    ) -> Result<Option<Self>> {
        Ok(match (override_url, cfg.network.rpc_url()) {
            (Some(raw), file) => Some(Self {
                url: parse_rpc_url(raw, "--rpc-url")?,
                source: Source::Flag {
                    file: file
                        .map(|f| {
                            parse_rpc_url(f, "network.rpc_url")
                                .map(|u| u.origin().ascii_serialization())
                        })
                        .transpose()?,
                },
            }),
            (None, Some(raw)) => Some(Self {
                url: parse_rpc_url(raw, "network.rpc_url")?,
                source: Source::File,
            }),
            (None, None) => None,
        })
    }

    /// The endpoint a command that contacts the chain talks to: the one
    /// [`Self::named`], and where neither the flag nor the file names one,
    /// an error naming both places an endpoint comes from.
    pub fn resolve(cfg: &NetworkConfig, override_url: Option<&str>) -> Result<Self> {
        Self::named(cfg, override_url)?.with_context(|| {
            format!(
                "no endpoint for '{name}': the network file names no rpc_url and no \
                 --rpc-url was given — name the network's public endpoint in the \
                 file, or pass --rpc-url",
                name = cfg.network.name
            )
        })
    }

    /// The client every command talks to this endpoint through: `layers`,
    /// outermost first, over an [`EndpointTransport`].
    pub fn client<L>(&self, layers: ClientBuilder<L>) -> RpcClient
    where
        L: Layer<EndpointTransport>,
        L::Service: IntoBoxTransport,
    {
        let http = Http::new(self.url.clone());
        let is_local = http.guess_local();
        layers.transport(
            EndpointTransport {
                http,
                endpoint: self.clone(),
            },
            is_local,
        )
    }

    /// A provider that signs with `wallet` and talks to this endpoint
    /// through the layers every signed send leaves by. No signed send goes
    /// out above `cfg`'s fee cap, whatever the endpoint quotes. Every state
    /// read and estimate after a receipt goes to that receipt's block,
    /// retried while the backend lacks it: a load-balanced endpoint can
    /// answer `latest` from a backend one block behind. An endpoint that
    /// reports another chain than `cfg`'s is refused before anything is sent.
    pub async fn signing_provider(
        &self,
        cfg: &NetworkConfig,
        wallet: EthereumWallet,
    ) -> Result<DynProvider> {
        let client = self.client(
            ClientBuilder::default()
                .layer(FeeCap::new(
                    cfg.network.name.clone(),
                    cfg.network.max_fee_per_gas,
                ))
                .layer(Landed::default())
                .layer(Landed::retry()),
        );
        let provider = ProviderBuilder::new()
            .wallet(wallet)
            .connect_client(client)
            .erased();
        let chain_id = provider.get_chain_id().await.map_err(|e| {
            anyhow!("failed to read the chain id from {}: {e}", self.describe())
        })?;
        if chain_id != cfg.network.chain_id {
            bail!(
                "chain id mismatch: {} expects {}, {} reports {chain_id} — refusing to \
                 send anything",
                cfg.network.name,
                cfg.network.chain_id,
                self.describe()
            );
        }
        Ok(provider)
    }

    /// Whether `--rpc-url` named the endpoint.
    pub fn is_override(&self) -> bool {
        matches!(self.source, Source::Flag { .. })
    }

    /// The endpoint by origin: scheme, host and port, never the path or
    /// the query, where a private endpoint carries its key.
    pub fn origin(&self) -> String {
        self.url.origin().ascii_serialization()
    }

    /// For prompts, logs and errors: the endpoint, by origin, and its
    /// provenance.
    pub fn describe(&self) -> String {
        match &self.source {
            Source::Flag { file: Some(file) } => {
                format!(
                    "{} (--rpc-url; network.rpc_url names {file})",
                    self.origin()
                )
            }
            Source::Flag { file: None } => {
                format!("{} (--rpc-url; the file names no endpoint)", self.origin())
            }
            Source::File => format!("{} (network.rpc_url)", self.origin()),
        }
    }

    /// `text` with the endpoint's URL named by its origin, and each copy of
    /// a part of it that may hold a key, on its own, replaced too: an error
    /// page may echo the path it was asked for without the host, and a
    /// provider's message may name the key alone.
    fn named_by_origin(&self, text: &str) -> String {
        let mut named = text.replace(self.url.as_str(), &self.origin());
        for (part, placeholder) in self.keyed_parts() {
            named = named.replace(part.as_ref(), placeholder);
        }
        named
    }

    /// The parts of the URL a key may ride in, longest first, each with
    /// its placeholder: the path and query together, the path, the query,
    /// the user name and password together, and each path segment, query
    /// value, user name and password of [`KEY_CHARS`] or more. Each part
    /// comes as written in the URL and, where it differs, percent-decoded,
    /// as a server may echo it.
    fn keyed_parts(&self) -> Vec<(Cow<'_, str>, &'static str)> {
        let path = self.url.path();
        let query = self.url.query().unwrap_or_default();
        let userinfo = self
            .url
            .password()
            .map(|_| &self.url[Position::BeforeUsername..Position::AfterPassword]);
        let whole = [
            (
                &self.url[Position::BeforePath..Position::AfterQuery],
                "<path>",
            ),
            (path, "<path>"),
            (query, "<query>"),
        ]
        .into_iter()
        .chain(userinfo.map(|userinfo| (userinfo, "<key>")))
        .map(|(part, placeholder)| (part, placeholder, 1));
        let values = query
            .split('&')
            .map(|pair| pair.split_once('=').map_or(pair, |(_, value)| value));
        let keys = path
            .split('/')
            .chain(values)
            .chain([self.url.username()])
            .chain(self.url.password())
            .map(|part| (part, "<key>", KEY_CHARS));
        let mut parts = Vec::new();
        for (part, placeholder, shortest) in whole.chain(keys) {
            let decoded = percent_decode_str(part).decode_utf8_lossy();
            let decoded = (decoded != part).then(|| Cow::Owned(decoded.into_owned()));
            for spelling in [Cow::Borrowed(part)].into_iter().chain(decoded) {
                if spelling.chars().count() >= shortest && spelling != "/" {
                    parts.push((spelling, placeholder));
                }
            }
        }
        parts.sort_by_key(|(part, _)| Reverse(part.len()));
        parts
    }
}

/// An endpoint prints as [`RpcEndpoint::describe`] does, by origin.
impl fmt::Debug for RpcEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RpcEndpoint")
            .field(&self.describe())
            .finish()
    }
}

/// The HTTP transport to one endpoint, whose errors name the endpoint by
/// its origin. reqwest writes the whole URL into an error, and the
/// provider's retry layer copies an error's text into its own, so the
/// mapping sits under every layer.
#[derive(Clone)]
pub struct EndpointTransport {
    http: Http<reqwest::Client>,
    endpoint: RpcEndpoint,
}

impl EndpointTransport {
    /// `error` with the endpoint named by its origin: a reqwest error
    /// without its URL, and the text of an HTTP error's body, of a body
    /// that is not JSON-RPC and of a bare error object the body holds, each
    /// [named by origin](RpcEndpoint::named_by_origin).
    fn by_origin(&self, error: TransportError) -> TransportError {
        match error {
            RpcError::Transport(TransportErrorKind::Custom(custom)) => {
                match custom.downcast::<reqwest::Error>() {
                    Ok(error) => TransportErrorKind::custom(error.without_url()),
                    Err(custom) => {
                        RpcError::Transport(TransportErrorKind::Custom(custom))
                    }
                }
            }
            RpcError::Transport(TransportErrorKind::HttpError(error)) => {
                RpcError::Transport(TransportErrorKind::HttpError(
                    self.body_by_origin(error),
                ))
            }
            RpcError::Transport(TransportErrorKind::HttpErrorWithRetryAfter {
                error,
                retry_after,
            }) => RpcError::Transport(TransportErrorKind::HttpErrorWithRetryAfter {
                error: self.body_by_origin(error),
                retry_after,
            }),
            RpcError::DeserError { err, text } => RpcError::DeserError {
                err,
                text: self.endpoint.named_by_origin(&text),
            },
            RpcError::ErrorResp(payload) => {
                RpcError::ErrorResp(self.payload_by_origin(payload))
            }
            error => error,
        }
    }

    /// `packet` with each JSON-RPC error it holds
    /// [named by origin](RpcEndpoint::named_by_origin): an endpoint answers
    /// an error inside a response, on a success status or an error one.
    fn packet_by_origin(&self, packet: ResponsePacket) -> ResponsePacket {
        match packet {
            ResponsePacket::Single(response) => {
                ResponsePacket::Single(self.response_by_origin(response))
            }
            ResponsePacket::Batch(responses) => ResponsePacket::Batch(
                responses
                    .into_iter()
                    .map(|response| self.response_by_origin(response))
                    .collect(),
            ),
        }
    }

    /// `response`, its error [named by origin](RpcEndpoint::named_by_origin).
    fn response_by_origin(&self, response: Response) -> Response {
        let Response { id, payload } = response;
        let payload = match payload {
            ResponsePayload::Failure(error) => {
                ResponsePayload::Failure(self.payload_by_origin(error))
            }
            success => success,
        };
        Response { id, payload }
    }

    /// An error's message and data [named by origin](RpcEndpoint::named_by_origin).
    fn payload_by_origin(&self, payload: ErrorPayload) -> ErrorPayload {
        ErrorPayload {
            code: payload.code,
            message: self.endpoint.named_by_origin(&payload.message).into(),
            data: payload.data.and_then(|data| self.data_by_origin(data)),
        }
    }

    /// An error's `data` [named by origin](RpcEndpoint::named_by_origin),
    /// or none when the named text is no longer JSON.
    fn data_by_origin(&self, data: Box<RawValue>) -> Option<Box<RawValue>> {
        let named = self.endpoint.named_by_origin(data.get());
        if named == data.get() {
            return Some(data);
        }
        RawValue::from_string(named).ok()
    }

    /// `error` with its body [named by origin](RpcEndpoint::named_by_origin):
    /// a body that failed to read carries reqwest's error text.
    fn body_by_origin(&self, error: HttpError) -> HttpError {
        HttpError {
            status: error.status,
            body: self.endpoint.named_by_origin(&error.body),
        }
    }
}

/// A transport prints as its endpoint does, by origin.
impl fmt::Debug for EndpointTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointTransport")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl Service<RequestPacket> for EndpointTransport {
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        self.http.poll_ready(cx)
    }

    fn call(&mut self, request: RequestPacket) -> Self::Future {
        let sent = self.http.call(request);
        let transport = self.clone();
        Box::pin(async move {
            sent.await
                .map(|packet| transport.packet_by_origin(packet))
                .map_err(|error| transport.by_origin(error))
        })
    }
}

#[cfg(test)]
mod tests {
    use alloy::rpc::json_rpc::Id;

    use super::*;

    fn config(rpc_url: &str) -> NetworkConfig {
        let text = crate::config::tests::canonical_toml()
            .replace("http://localhost:8545", rpc_url);
        toml::from_str(&text).expect("canonical config parses")
    }

    /// No flag: the file's endpoint, and nothing says it was bypassed.
    #[test]
    fn the_file_is_the_default() {
        let rpc = RpcEndpoint::resolve(&config("http://anvil:8545"), None).unwrap();
        assert_eq!(rpc.url.as_str(), "http://anvil:8545/");
        assert!(!rpc.is_override());
        assert_eq!(rpc.describe(), "http://anvil:8545 (network.rpc_url)");
    }

    /// The flag wins outright and the file's value is only reported.
    #[test]
    fn the_flag_beats_the_file() {
        let rpc = RpcEndpoint::resolve(
            &config("http://anvil:8545"),
            Some("http://127.0.0.1:8545"),
        )
        .unwrap();
        assert_eq!(rpc.url.as_str(), "http://127.0.0.1:8545/");
        assert!(rpc.is_override());
        assert_eq!(
            rpc.describe(),
            "http://127.0.0.1:8545 (--rpc-url; network.rpc_url names \
             http://anvil:8545)"
        );
    }

    /// A private endpoint carries its key in the path or the query. The
    /// transport keeps the whole URL; what is written about it is the
    /// origin, so the key reaches no log, prompt or step summary.
    #[test]
    fn a_keyed_endpoint_is_named_by_its_origin_alone() {
        let keyed = "https://eth-sepolia.example/v2/4ba1ed2eKEY?token=TOKEN";
        let rpc =
            RpcEndpoint::resolve(&config("http://anvil:8545"), Some(keyed)).unwrap();
        assert_eq!(rpc.url.as_str(), keyed);
        assert_eq!(rpc.origin(), "https://eth-sepolia.example");
        assert_eq!(
            rpc.describe(),
            "https://eth-sepolia.example (--rpc-url; network.rpc_url names \
             http://anvil:8545)"
        );
        for secret in ["4ba1ed2eKEY", "TOKEN", "/v2/"] {
            assert!(!rpc.describe().contains(secret), "{}", rpc.describe());
        }
    }

    /// A batch of one answer stays a batch, its error named by origin.
    #[test]
    fn a_batch_of_one_stays_a_batch() {
        let keyed = "https://eth-sepolia.example/v2/4ba1ed2eKEY";
        let rpc =
            RpcEndpoint::resolve(&config("http://anvil:8545"), Some(keyed)).unwrap();
        let transport = EndpointTransport {
            http: Http::new(rpc.url.clone()),
            endpoint: rpc,
        };
        let refused = Response {
            id: Id::Number(1),
            payload: ResponsePayload::Failure(ErrorPayload {
                code: -32601,
                message: "no route for /v2/4ba1ed2eKEY".into(),
                data: None,
            }),
        };
        let ResponsePacket::Batch(answers) =
            transport.packet_by_origin(ResponsePacket::Batch(vec![refused]))
        else {
            panic!("a batch of one came back as a single answer");
        };
        let [answer] = answers.as_slice() else {
            panic!("one answer in, {} out", answers.len());
        };
        let ResponsePayload::Failure(error) = &answer.payload else {
            panic!("the error became a success");
        };
        assert_eq!(error.message, "no route for <path>");
    }

    /// The URL's user name and password are replaced where a server echoes
    /// them together, and each on its own when long enough to be a key: a
    /// short one stays where its letters stand in other words.
    #[test]
    fn userinfo_is_replaced() {
        let short = "https://user0123456:pw@eth-sepolia.example/v2";
        let rpc =
            RpcEndpoint::resolve(&config("http://anvil:8545"), Some(short)).unwrap();
        assert_eq!(
            rpc.named_by_origin("auth failed for user0123456:pw, upgrade pwd"),
            "auth failed for <key>, upgrade pwd"
        );
        let long = "https://u:longpassword1@eth-sepolia.example/v2";
        let rpc = RpcEndpoint::resolve(&config("http://anvil:8545"), Some(long)).unwrap();
        assert_eq!(
            rpc.named_by_origin("bad password longpassword1 for u"),
            "bad password <key> for u"
        );
    }

    /// A part written percent-encoded in the URL is replaced in both its
    /// spellings, as written and decoded.
    #[test]
    fn a_percent_encoded_part_is_replaced_decoded_too() {
        let keyed = "https://ab%2Dcd:pa%2Dss@eth-sepolia.example/v2/4ba1ed2e%2DKEY?token=TOKEN%2DVALUE";
        let rpc =
            RpcEndpoint::resolve(&config("http://anvil:8545"), Some(keyed)).unwrap();
        let named = rpc.named_by_origin(
            "no project 4ba1ed2e-KEY or 4ba1ed2e%2DKEY, token TOKEN-VALUE, for ab-cd:pa-ss",
        );
        assert_eq!(named, "no project <key> or <key>, token <key>, for <key>");
    }

    /// A key that starts a longer query value is replaced as part of that
    /// value, so no tail of the value is left.
    #[test]
    fn a_key_that_starts_a_longer_value_is_replaced_whole() {
        let keyed = "https://eth-sepolia.example/v2/4ba1ed2eKEY?token=4ba1ed2eKEYLONGER";
        let rpc =
            RpcEndpoint::resolve(&config("http://anvil:8545"), Some(keyed)).unwrap();
        assert_eq!(
            rpc.named_by_origin("invalid token 4ba1ed2eKEYLONGER for 4ba1ed2eKEY"),
            "invalid token <key> for <key>"
        );
    }

    /// The text a server or reqwest writes into an error names the endpoint
    /// by its origin: the whole URL, a path and query echoed without the
    /// host, the key alone, an error page that is not JSON-RPC, and an
    /// error the body holds, its data included.
    #[test]
    fn an_error_body_names_the_endpoint_by_its_origin() {
        let keyed = "https://eth-sepolia.example/v2/4ba1ed2eKEY?token=TOKEN";
        let rpc =
            RpcEndpoint::resolve(&config("http://anvil:8545"), Some(keyed)).unwrap();
        let transport = EndpointTransport {
            http: Http::new(rpc.url.clone()),
            endpoint: rpc,
        };
        let not_json = || serde_json::from_str::<()>("<").unwrap_err();
        for error in [
            TransportErrorKind::http_error(
                502,
                format!(
                    "<failed to read response body: error decoding response body \
                     for url ({keyed})>"
                ),
            ),
            TransportErrorKind::http_error(
                404,
                "Cannot POST /v2/4ba1ed2eKEY?token=TOKEN".to_string(),
            ),
            TransportErrorKind::http_error(
                404,
                "<h1>Not Found</h1><p>/v2/4ba1ed2eKEY</p>".to_string(),
            ),
            TransportError::deser_err(
                not_json(),
                "<html>no route for /v2/4ba1ed2eKEY?token=TOKEN</html>",
            ),
            TransportError::deser_err(
                not_json(),
                r#"{"code":-32000,"message":"no route for /v2/4ba1ed2eKEY?token=TOKEN"}"#,
            ),
            TransportErrorKind::http_error(
                401,
                "unknown API key 4ba1ed2eKEY".to_string(),
            ),
            TransportError::deser_err(
                not_json(),
                r#"{"code":-32000,"message":"refused","data":{"key":"4ba1ed2eKEY","url":"https://eth-sepolia.example/v2/4ba1ed2eKEY?token=TOKEN"}}"#,
            ),
        ] {
            let error = transport.by_origin(error);
            let text = format!("{error} {error:?}");
            for secret in ["4ba1ed2eKEY", "TOKEN"] {
                assert!(!text.contains(secret), "{text}");
            }
        }
    }

    /// An endpoint and its transport print by origin under `{:?}` too.
    #[test]
    fn debug_names_the_endpoint_by_its_origin() {
        let keyed = "https://eth-sepolia.example/v2/4ba1ed2eKEY?token=TOKEN";
        let rpc =
            RpcEndpoint::resolve(&config("http://anvil:8545"), Some(keyed)).unwrap();
        let transport = EndpointTransport {
            http: Http::new(rpc.url.clone()),
            endpoint: rpc.clone(),
        };
        let text = format!("{rpc:?} {transport:?}");
        assert!(text.contains("https://eth-sepolia.example"), "{text}");
        for secret in ["4ba1ed2eKEY", "TOKEN", "/v2/"] {
            assert!(!text.contains(secret), "{text}");
        }
    }

    /// A file that names no endpoint is served by the flag, and the
    /// description says the file had nothing to bypass.
    #[test]
    fn the_flag_serves_a_file_that_names_no_endpoint() {
        let rpc =
            RpcEndpoint::resolve(&config(""), Some("http://127.0.0.1:8545")).unwrap();
        assert_eq!(rpc.url.as_str(), "http://127.0.0.1:8545/");
        assert!(rpc.is_override());
        assert_eq!(
            rpc.describe(),
            "http://127.0.0.1:8545 (--rpc-url; the file names no endpoint)"
        );
    }

    /// Neither the flag nor the file names an endpoint: there is none, which
    /// is an error only for a command that contacts the chain.
    #[test]
    fn a_file_without_an_endpoint_names_none() {
        assert_eq!(RpcEndpoint::named(&config(""), None).unwrap(), None);
    }

    /// Without the flag, such a file is an error naming both places an
    /// endpoint comes from — never a guess.
    #[test]
    fn a_file_without_an_endpoint_needs_the_flag() {
        let err = RpcEndpoint::resolve(&config(""), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("--rpc-url"), "{err}");
        assert!(err.contains("names no rpc_url"), "{err}");
        assert!(err.contains("'canonical-test'"), "{err}");
    }

    /// An override that does not parse is an error naming the flag, even
    /// though the file's endpoint is fine — no fallback.
    #[test]
    fn an_unparseable_override_is_an_error_not_a_fallback() {
        for bad in ["", "   ", "127.0.0.1:8545", "not a url"] {
            let err = RpcEndpoint::resolve(&config("http://anvil:8545"), Some(bad))
                .unwrap_err()
                .to_string();
            assert!(err.contains("--rpc-url"), "{bad:?}: {err}");
        }
    }

    /// A refused URL is named by its source and its fault alone: neither a
    /// value that does not parse nor one with another scheme is printed.
    #[test]
    fn a_refused_url_is_not_printed() {
        for (bad, fault) in [
            ("wss://eth-sepolia.example/v2/MARKERKEY", "'wss'"),
            (
                "https://eth-sepolia.example:99999/v2/MARKERKEY",
                "invalid port",
            ),
        ] {
            for err in [
                RpcEndpoint::resolve(&config("http://anvil:8545"), Some(bad)),
                RpcEndpoint::resolve(&config(bad), None),
            ]
            .map(|resolved| format!("{:#}", resolved.unwrap_err()))
            {
                assert!(err.contains(fault), "{err}");
                assert!(!err.contains("MARKER"), "{err}");
                assert!(!err.contains("eth-sepolia"), "{err}");
            }
        }
    }

    /// Only HTTP(S) is a transport this binary has; anything else fails
    /// before the first request, wherever it came from.
    #[test]
    fn a_non_http_scheme_is_rejected_from_either_source() {
        let err = RpcEndpoint::resolve(
            &config("http://anvil:8545"),
            Some("ws://127.0.0.1:8546"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("--rpc-url"), "{err}");
        assert!(err.contains("'ws'"), "{err}");

        let err = RpcEndpoint::resolve(&config("ws://anvil:8546"), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("network.rpc_url"), "{err}");
        assert!(err.contains("'ws'"), "{err}");
    }
}
