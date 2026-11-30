//! The EntryPoint releases a network can declare, against the addresses
//! Ethereum holds them at.

use alloy::primitives::{
    address,
    keccak256,
};
use libid_deploy::entry_point::EntryPointRelease;

#[test]
fn v0_9_lands_at_ethereums_entry_point_and_sender_creator() {
    let release = EntryPointRelease::V0_9;
    assert_eq!(
        release.address(),
        address!("433709009B8330FDa32311DF1C2AFA402eD8D009")
    );
    assert_eq!(
        release.sender_creator(),
        address!("0A630a99Df908A81115A3022927Be82f9299987e")
    );
}

#[test]
fn v0_9_deploys_its_salt_then_the_init_code_it_pins() {
    let release = EntryPointRelease::V0_9;
    let init_code = release
        .init_code()
        .expect("the vendored code hashes to the pin");
    assert_eq!(init_code.len(), 24_855);
    assert_eq!(keccak256(&init_code), release.init_code_hash());
    let input = release.deploy_input().expect("deploy input");
    assert_eq!(&input[..32], release.salt().as_slice());
    assert_eq!(&input[32..], &init_code[..]);
}
