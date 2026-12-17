//! A handoff as handles.link's agent-link flow builds one, from its parts.

use std::path::{
    Path,
    PathBuf,
};

use alloy::{
    primitives::{
        Address,
        Bytes,
        B256,
    },
    sol_types::{
        SolCall,
        SolValue,
    },
};
use libid_contracts::{
    bindings::{
        ceremony::{
            Attestation,
            TlsNotaryProof,
        },
        identity::IdentityRegistry::bindWithFeeCallCall,
    },
    operation_list::BIND_DOMAIN,
};
use libid_deploy::{
    config::NetworkConfig,
    platforms::{
        self,
        LAUNCH_VERIFIER_VERSION,
    },
};
use libid_pay::{
    bind::Terms,
    handoff::Handoff,
};

/// The committed `networks/local-dev.toml`.
pub fn local_dev() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../networks/local-dev.toml")
}

/// The terms local-dev declares.
pub fn local_terms() -> Terms {
    let cfg = NetworkConfig::load(&local_dev()).expect("local-dev loads");
    Terms::of(&cfg).expect("local-dev declares a bind's terms")
}

/// A handoff's parts: the proof, the call carrying it, and the handoff
/// carrying the call. [`Parts::handoff`] encodes each into the next, unless
/// bytes stand in for an encoding.
#[derive(Debug, Clone)]
pub struct Parts {
    pub proof: TlsNotaryProof,
    pub call: bindWithFeeCallCall,
    pub handoff: Handoff,
    /// The call's payload in place of the proof's encoding.
    pub payload: Option<Bytes>,
    /// The handoff's data in place of the call's encoding.
    pub data: Option<Bytes>,
}

impl Parts {
    /// The parts of the hidden X bind of `node` to `payer` the flow hands
    /// off under `terms`, its authorization ending at `expires_at`.
    pub fn new(terms: &Terms, payer: Address, node: B256, expires_at: u64) -> Self {
        let session = |byte: u8| Attestation {
            attestedData: vec![byte; 3].into(),
            proof: vec![byte; 2].into(),
        };
        let proof = TlsNotaryProof {
            ceremonyVersion: 1,
            operationDomain: BIND_DOMAIN,
            authorizationNonce: B256::repeat_byte(0x07),
            transactionData: payer.abi_encode().into(),
            tokenSession: session(0x0a),
            identitySession: session(0x0b),
            idNode: B256::repeat_byte(0x0c),
            handleNode: node,
            proof: vec![0x0d; 5].into(),
        };
        let call = bindWithFeeCallCall {
            platformId: platforms::X.id(),
            verifierVersion: LAUNCH_VERIFIER_VERSION,
            payload: Bytes::new(),
            handle: String::new(),
            primary: false,
            feeAmount: terms.fee,
            feeReceiver: terms.splitter,
            feeData: Bytes::new(),
        };
        let handoff = Handoff {
            chain_id: terms.chain_id,
            to: terms.registry,
            data: Bytes::new(),
            value: terms.price(),
            platform: platforms::X.key.to_owned(),
            handle: "alice".to_owned(),
            expires_at,
        };
        Self {
            proof,
            call,
            handoff,
            payload: None,
            data: None,
        }
    }

    /// The handoff, its call carrying the proof and its data the call.
    pub fn handoff(&self) -> Handoff {
        let mut call = self.call.clone();
        call.payload = self
            .payload
            .clone()
            .unwrap_or_else(|| self.proof.abi_encode().into());
        Handoff {
            data: self
                .data
                .clone()
                .unwrap_or_else(|| call.abi_encode().into()),
            ..self.handoff.clone()
        }
    }
}
