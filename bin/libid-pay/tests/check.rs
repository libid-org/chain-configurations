//! The checks `bind` makes before it opens an endpoint: each refusal from one
//! change to a handoff the flow makes for the payer.

mod support;

use alloy::{
    primitives::{
        address,
        keccak256,
        Address,
        Bytes,
        B256,
        U256,
    },
    sol_types::{
        SolCall,
        SolValue,
    },
};
use libid_contracts::{
    bindings::identity::IdentityRegistry::publishCall,
    operation_list::{
        Operation,
        BIND_DOMAIN,
        OPERATIONS_DOMAIN,
    },
};
use libid_deploy::platforms;
use libid_pay::bind::{
    Bind,
    Refusal,
};
use support::{
    local_terms,
    Parts,
};

const PAYER: Address = address!("0x1111111111111111111111111111111111111111");
const OTHER: Address = address!("0x2222222222222222222222222222222222222222");
const NOW: u64 = 1_790_000_000;

/// The flow's handoff for `PAYER`, valid until a minute after `NOW`.
fn valid() -> Parts {
    Parts::new(&local_terms(), PAYER, B256::repeat_byte(0x0e), NOW + 60)
}

impl Parts {
    /// The valid parts after `edit`.
    fn edited(edit: impl FnOnce(&mut Self)) -> Self {
        let mut parts = valid();
        edit(&mut parts);
        parts
    }

    /// What `check` answers for their handoff, for `PAYER` at `NOW`.
    fn checked(&self) -> Result<(), Refusal> {
        Bind::check(&self.handoff(), &local_terms(), PAYER, NOW).map(drop)
    }
}

#[test]
fn the_flows_handoff_for_the_payer_passes_in_either_operation_form() {
    assert_eq!(valid().checked(), Ok(()));
    let listed = Parts::edited(|parts| {
        parts.proof.operationDomain = OPERATIONS_DOMAIN;
        parts.proof.transactionData = vec![
            Operation {
                domain: keccak256("libid.test.other"),
                data: vec![0xff].into(),
            },
            Operation::bind(PAYER),
        ]
        .abi_encode()
        .into();
    })
    .checked();
    assert_eq!(listed, Ok(()));
}

#[test]
fn a_handoff_for_another_chain_is_refused() {
    let terms = local_terms();
    assert_eq!(
        Parts::edited(|parts| parts.handoff.chain_id = 1).checked(),
        Err(Refusal::Chain {
            handoff: 1,
            network: terms.chain_id
        })
    );
}

#[test]
fn a_handoff_calling_another_contract_is_refused() {
    let terms = local_terms();
    assert_eq!(
        Parts::edited(|parts| parts.handoff.to = OTHER).checked(),
        Err(Refusal::Registry {
            to: OTHER,
            registry: terms.registry
        })
    );
}

#[test]
fn data_that_is_not_one_canonical_bind_is_refused() {
    let publish: Bytes = publishCall {
        platformId: platforms::X.id(),
        handle: "alice".into(),
    }
    .abi_encode()
    .into();
    let encoded = valid().handoff().data;
    let trailing: Bytes = [encoded.as_ref(), &[0]].concat().into();
    for data in [publish, trailing] {
        assert_eq!(
            Parts::edited(|parts| parts.data = Some(data.clone())).checked(),
            Err(Refusal::NotABind)
        );
    }
}

#[test]
fn a_platform_no_notary_attests_is_refused() {
    for platform in ["google", "mastodon"] {
        assert_eq!(
            Parts::edited(|parts| parts.handoff.platform = platform.into()).checked(),
            Err(Refusal::Platform(platform.into()))
        );
    }
}

#[test]
fn a_bind_for_another_platform_than_the_handoff_names_is_refused() {
    assert_eq!(
        Parts::edited(|parts| parts.handoff.platform = platforms::GITHUB.key.into())
            .checked(),
        Err(Refusal::PlatformId {
            platform: platforms::GITHUB.key.into(),
            call: platforms::X.id()
        })
    );
}

#[test]
fn a_bind_disclosing_a_handle_or_asking_for_a_primary_name_is_refused() {
    assert_eq!(
        Parts::edited(|parts| parts.call.handle = "alice".into()).checked(),
        Err(Refusal::Disclosed {
            handle: "alice".into(),
            primary: false
        })
    );
    assert_eq!(
        Parts::edited(|parts| parts.call.primary = true).checked(),
        Err(Refusal::Disclosed {
            handle: String::new(),
            primary: true
        })
    );
}

#[test]
fn a_fee_the_network_file_does_not_price_is_refused() {
    let terms = local_terms();
    let refusal = |amount: U256, receiver: Address, data: usize| {
        Err(Refusal::Fee {
            amount,
            receiver,
            data,
            fee: terms.fee,
            splitter: terms.splitter,
        })
    };
    assert_eq!(
        Parts::edited(|parts| parts.call.feeAmount += U256::from(1)).checked(),
        refusal(terms.fee + U256::from(1), terms.splitter, 0)
    );
    assert_eq!(
        Parts::edited(|parts| parts.call.feeReceiver = OTHER).checked(),
        refusal(terms.fee, OTHER, 0)
    );
    assert_eq!(
        Parts::edited(|parts| parts.call.feeData = vec![0; 32].into()).checked(),
        refusal(terms.fee, terms.splitter, 32)
    );
}

#[test]
fn a_value_other_than_the_network_files_price_is_refused() {
    let price = local_terms().price();
    for value in [price + U256::from(1), price - U256::from(1)] {
        assert_eq!(
            Parts::edited(|parts| parts.handoff.value = value).checked(),
            Err(Refusal::Value { value, price })
        );
    }
}

#[test]
fn a_proof_whose_authorization_ended_is_refused() {
    assert_eq!(
        Parts::edited(|parts| parts.handoff.expires_at = NOW).checked(),
        Err(Refusal::Expired {
            expires_at: NOW,
            now: NOW
        })
    );
}

#[test]
fn a_payload_that_is_not_one_canonical_tls_notary_proof_is_refused() {
    let encoded = valid().proof.abi_encode();
    let trailing: Bytes = [encoded.as_slice(), &[0; 32]].concat().into();
    for payload in [vec![0x01; 7].into(), trailing] {
        assert_eq!(
            Parts::edited(|parts| parts.payload = Some(payload.clone())).checked(),
            Err(Refusal::Payload)
        );
    }
}

#[test]
fn transaction_data_naming_no_single_bind_target_is_refused() {
    let list = |entries: Vec<Operation>| -> Bytes { entries.abi_encode().into() };
    let cases: [(B256, Bytes); 6] = [
        (keccak256("libid.other"), PAYER.abi_encode().into()),
        (OPERATIONS_DOMAIN, list(vec![])),
        (
            OPERATIONS_DOMAIN,
            [list(vec![Operation::bind(PAYER)]).as_ref(), &[0]]
                .concat()
                .into(),
        ),
        (
            OPERATIONS_DOMAIN,
            list(vec![Operation::bind(PAYER), Operation::bind(PAYER)]),
        ),
        (
            BIND_DOMAIN,
            [PAYER.abi_encode().as_slice(), &[0]].concat().into(),
        ),
        (BIND_DOMAIN, {
            let mut word = PAYER.abi_encode();
            word[0] = 1;
            word.into()
        }),
    ];
    for (domain, data) in cases {
        assert_eq!(
            Parts::edited(|parts| {
                parts.proof.operationDomain = domain;
                parts.proof.transactionData = data.clone();
            })
            .checked(),
            Err(Refusal::NoTarget),
            "{domain} {data}"
        );
    }
}

#[test]
fn a_proof_binding_another_account_than_the_payer_is_refused() {
    assert_eq!(
        Parts::edited(|parts| parts.proof.transactionData = OTHER.abi_encode().into())
            .checked(),
        Err(Refusal::Target {
            target: OTHER,
            payer: PAYER
        })
    );
}
