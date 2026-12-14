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

use std::task::{
    Context as TaskContext,
    Poll,
};

use alloy::{
    providers::Provider,
    rpc::{
        client::{
            ClientBuilder,
            RpcClient,
        },
        json_rpc::{
            RequestPacket,
            ResponsePacket,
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
use tower::{
    Layer,
    Service,
};
use url::Url;

use crate::config::NetworkConfig;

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

/// Parse an HTTP(S) JSON-RPC URL; `label` names its source in the error.
/// The transport is HTTP only, so any other scheme is rejected here rather
/// than at the first request.
pub fn parse_rpc_url(raw: &str, label: &str) -> Result<Url> {
    let url: Url = raw
        .trim()
        .parse()
        .map_err(|e| anyhow!("invalid {label} {raw:?}: {e}"))?;
    match url.scheme() {
        "http" | "https" => Ok(url),
        scheme => bail!(
            "invalid {label} {raw:?}: scheme '{scheme}' is not http or https — \
             libid-deploy speaks JSON-RPC over HTTP"
        ),
    }
}

/// The endpoint one command talks to, and where that choice came from.
#[derive(Debug, Clone, PartialEq, Eq)]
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

    /// The endpoint's whole URL, key included.
    #[cfg(test)]
    fn url(&self) -> &Url {
        &self.url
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
}

/// The HTTP transport to one endpoint, whose errors name the endpoint by
/// its origin. reqwest writes the whole URL into an error, and the
/// provider's retry layer copies an error's text into its own, so the
/// mapping sits under every layer.
#[derive(Clone, Debug)]
pub struct EndpointTransport {
    http: Http<reqwest::Client>,
    endpoint: RpcEndpoint,
}

impl EndpointTransport {
    /// `error` with the endpoint named by its origin: a reqwest error
    /// without its URL, and an HTTP error's body with the URL replaced.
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
            error => error,
        }
    }

    /// `error` with each copy of the endpoint's URL in its body replaced by
    /// the origin: a body that failed to read carries reqwest's error text.
    fn body_by_origin(&self, error: HttpError) -> HttpError {
        HttpError {
            status: error.status,
            body: error
                .body
                .replace(self.endpoint.url.as_str(), &self.endpoint.origin()),
        }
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
        Box::pin(async move { sent.await.map_err(|error| transport.by_origin(error)) })
    }
}

#[cfg(test)]
mod tests {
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
        assert_eq!(rpc.url().as_str(), "http://anvil:8545/");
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
        assert_eq!(rpc.url().as_str(), "http://127.0.0.1:8545/");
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
        assert_eq!(rpc.url().as_str(), keyed);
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

    /// An HTTP error whose body holds the endpoint's URL, as a body that
    /// failed to read holds reqwest's error text, names it by its origin.
    #[test]
    fn an_http_error_body_names_the_endpoint_by_its_origin() {
        let keyed = "https://eth-sepolia.example/v2/4ba1ed2eKEY?token=TOKEN";
        let rpc =
            RpcEndpoint::resolve(&config("http://anvil:8545"), Some(keyed)).unwrap();
        let transport = EndpointTransport {
            http: Http::new(rpc.url().clone()),
            endpoint: rpc,
        };
        let error = transport.by_origin(TransportErrorKind::http_error(
            502,
            format!("<failed to read response body: error decoding response body for url ({keyed})>"),
        ));
        let text = format!("{error} {error:?}");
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
        assert_eq!(rpc.url().as_str(), "http://127.0.0.1:8545/");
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
            assert!(err.contains(&format!("{bad:?}")), "{bad:?}: {err}");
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
