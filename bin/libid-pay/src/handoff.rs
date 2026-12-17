//! The bind transaction handles.link's agent-link flow hands an agent: what
//! `GET /api/agent-link/<session>` returns once the account's owner signed in.

use std::path::Path;

use alloy::primitives::{
    Address,
    Bytes,
    U256,
};
use anyhow::{
    Context,
    Result,
};
use serde::Deserialize;

/// One handoff, field for field as the site stores it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Handoff {
    /// The chain the transaction is for.
    pub chain_id: u64,
    /// The contract it calls: the identity registry.
    pub to: Address,
    /// Its calldata, a `bindWithFeeCall`.
    pub data: Bytes,
    /// The wei it carries, a decimal string on the wire.
    pub value: U256,
    /// The platform key the identity was proved on.
    pub platform: String,
    /// The handle the sign-in showed.
    pub handle: String,
    /// When the proof's authorization ends, in unix seconds.
    pub expires_at: u64,
}

impl Handoff {
    /// The handoff saved at `path`.
    pub fn read(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading the handoff {}", path.display()))?;
        serde_json::from_str(&text)
            .with_context(|| format!("parsing the handoff {}", path.display()))
    }
}
