//! `libid-pay`: sends a payer account's transactions on a libID network,
//! each checked against the network file and simulated before its key signs
//! it. `bind` takes the bind handles.link's agent-link flow hands off for the
//! payer and publishes the proved handle as the payer's primary name.

pub mod bind;
pub mod handoff;
