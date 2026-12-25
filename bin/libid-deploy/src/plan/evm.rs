//! Whether the chain's EVM runs what the contracts are compiled to: each
//! instruction newer than Paris that their code holds, and each precompile
//! they call. A chain without one still deploys the code, and the first
//! call that reaches it fails.

use alloy::{
    primitives::{
        hex,
        Address,
        Bytes,
    },
    providers::Provider,
    rpc::types::TransactionRequest,
};

use super::{
    checks::Answer,
    Item,
    Planner,
    Status,
};

/// The plan line.
const COMPONENT: &str = "network.evm";

/// One `eth_call` whose answer is known.
struct Probe {
    /// What the call needs from the chain.
    feature: &'static str,
    /// The precompile called, or none to run `input` as code.
    precompile: Option<Address>,
    /// The call's data.
    input: &'static [u8],
    /// The data a chain with the feature returns. A missing precompile is an
    /// address without code: its call succeeds and returns nothing.
    answer: &'static [u8],
}

/// The word every program returns.
const WORD: &[u8] =
    &hex!("000000000000000000000000000000000000000000000000000000000000002a");

/// Everything the contracts need.
const PROBES: [Probe; 9] = [
    // PUSH1 2a, PUSH0, MSTORE; return the word at 0.
    Probe {
        feature: "PUSH0",
        precompile: None,
        input: &hex!("602a5f5260206000f3"),
        answer: WORD,
    },
    // Store 2a at 0, copy the word to 0x20; return the copy.
    Probe {
        feature: "MCOPY",
        precompile: None,
        input: &hex!("602a6000526020600060205e60206020f3"),
        answer: WORD,
    },
    // TSTORE 2a at slot 0, TLOAD it; return what it read.
    Probe {
        feature: "TSTORE and TLOAD",
        precompile: None,
        input: &hex!("602a60005d60005c60005260206000f3"),
        answer: WORD,
    },
    // A signature of a known address.
    Probe {
        feature: "ecrecover",
        precompile: Some(Address::with_last_byte(1)),
        input: &hex!(
            "18c547e4f7b0f325ad1e56f57e26c745b09a3e503d86e00e5255ff7f715d3d1c"
            "000000000000000000000000000000000000000000000000000000000000001c"
            "73b1693892219d736caba55bdb67216e485557ea6b6af75f37096c9aa6a5a75f"
            "eeb940b1d03b21e36b0e47e79769f095fe2ab855bd91e3a38756b7d75a9c4549"
        ),
        answer: &hex!("000000000000000000000000a94f5374fce5edbc8e2a8697c15331677e6ebf0b"),
    },
    // The hash of nothing.
    Probe {
        feature: "SHA-256",
        precompile: Some(Address::with_last_byte(2)),
        input: &[],
        answer: &hex!("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    },
    // The inverse of 2 as a proof's verifier asks for one: 2^(r - 2) mod r,
    // r the order of BN254's scalar field. A chain may refuse numbers of
    // this size and still answer small ones.
    Probe {
        feature: "MODEXP",
        precompile: Some(Address::with_last_byte(5)),
        input: &hex!(
            "0000000000000000000000000000000000000000000000000000000000000020"
            "0000000000000000000000000000000000000000000000000000000000000020"
            "0000000000000000000000000000000000000000000000000000000000000020"
            "0000000000000000000000000000000000000000000000000000000000000002"
            "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffffff"
            "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001"
        ),
        answer: &hex!("183227397098d014dc2822db40c0ac2e9419f4243cdcb848a1f0fac9f8000001"),
    },
    // The generator (1, 2) plus the point at infinity.
    Probe {
        feature: "BN254 addition",
        precompile: Some(Address::with_last_byte(6)),
        input: &hex!(
            "0000000000000000000000000000000000000000000000000000000000000001"
            "0000000000000000000000000000000000000000000000000000000000000002"
            "0000000000000000000000000000000000000000000000000000000000000000"
            "0000000000000000000000000000000000000000000000000000000000000000"
        ),
        answer: BN254_GENERATOR,
    },
    // The generator times one.
    Probe {
        feature: "BN254 multiplication",
        precompile: Some(Address::with_last_byte(7)),
        input: &hex!(
            "0000000000000000000000000000000000000000000000000000000000000001"
            "0000000000000000000000000000000000000000000000000000000000000002"
            "0000000000000000000000000000000000000000000000000000000000000001"
        ),
        answer: BN254_GENERATOR,
    },
    // e(P, Q) · e(-P, Q) is one: two pairs, as a proof's verifier sends. A
    // chain may limit the size or the gas and still answer a smaller call.
    Probe {
        feature: "BN254 pairing",
        precompile: Some(Address::with_last_byte(8)),
        input: &hex!(
            "0000000000000000000000000000000000000000000000000000000000000001"
            "0000000000000000000000000000000000000000000000000000000000000002"
            "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2"
            "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed"
            "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b"
            "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa"
            "0000000000000000000000000000000000000000000000000000000000000001"
            "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45"
            "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2"
            "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed"
            "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b"
            "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa"
        ),
        answer: &hex!("0000000000000000000000000000000000000000000000000000000000000001"),
    },
];

/// The point (1, 2).
const BN254_GENERATOR: &[u8] = &hex!(
    "0000000000000000000000000000000000000000000000000000000000000001"
    "0000000000000000000000000000000000000000000000000000000000000002"
);

/// What the chain answered to every probe, in their order.
struct Evm {
    answers: Vec<Answer<Bytes>>,
}

impl From<Evm> for Item {
    fn from(evm: Evm) -> Self {
        let missing: Vec<String> = PROBES
            .iter()
            .zip(evm.answers)
            .filter_map(|(probe, answer)| match answer {
                Ok(data) if data.as_ref() == probe.answer => None,
                Ok(data) => Some(format!("{} (answered {data})", probe.feature)),
                Err(e) => Some(format!("{} ({e})", probe.feature)),
            })
            .collect();
        if missing.is_empty() {
            Item::new(
                COMPONENT,
                Status::Ok,
                "runs every instruction and precompile the contracts use",
            )
        } else {
            Item::new(
                COMPONENT,
                Status::Warn,
                format!(
                    "the contracts use these, and the chain did not answer them as it should: {}",
                    missing.join(", ")
                ),
            )
        }
    }
}

impl Planner<'_> {
    /// The chain's answer to every [`Probe`], in one line.
    pub(crate) async fn evm(&mut self) {
        let mut answers = Vec::with_capacity(PROBES.len());
        for probe in &PROBES {
            let mut call = TransactionRequest::default()
                .input(Bytes::from_static(probe.input).into());
            if let Some(precompile) = probe.precompile {
                call = call.to(precompile);
            }
            let answer = self.provider.call(call).await.map_err(|e| e.to_string());
            answers.push(answer);
        }
        self.push(Evm { answers });
    }
}
