//! Desired-state deployment for the libid contract stack.
//!
//! A network file under `networks/` describes what should exist on a chain;
//! this crate compares it with what does ([`plan`]) and converges the chain
//! ([`apply`]). The file is declarative and never rewritten: every
//! canonical address is a CREATE3 function of a frozen name, so the table
//! is known before the chain has anything on it.
//!
//! Everything on-chain goes through the `libid-contracts` crate: typed
//! bindings, embedded forge artifacts (zero filesystem dependencies at
//! runtime, the ceremony circuits' Honk verifiers included), and the
//! deploy/upgrade primitives. The platform tables come from
//! `libid-identity` and `libid-profiles`, generated from the same sources
//! the contracts are. What this crate adds is WHERE things land
//! ([`names`], [`circuits`]) and the convergence that puts them there,
//! the referral splitter a bind pays its fee to ([`splitter`]), the Safe
//! multisigs a network holds beside the stack ([`safes`]), the ERC-4337
//! EntryPoint it may declare ([`entry_point`]), and the testnet addresses the
//! deployer tops up ([`funding`]), the payment of a Safe to the refund payer
//! ([`payment`]), and the fee cap every signed send is held
//! to ([`fee_cap`]).

pub mod apply;
pub mod circuits;
pub mod config;
pub mod entry_point;
pub mod fee_cap;
pub mod funding;
pub mod names;
pub mod payment;
pub mod plan;
pub mod platforms;
pub mod releases;
pub mod rpc;
pub mod safes;
pub mod signer;
pub mod splitter;
