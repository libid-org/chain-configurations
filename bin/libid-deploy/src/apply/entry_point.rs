//! Deploying the declared ERC-4337 EntryPoint.

use alloy::contract::RawCallBuilder;
use anyhow::{
    bail,
    Result,
};
use libid_contracts::{
    factory::CREATE2_DEPLOYER,
    send_with_nonce_retry,
};

use super::Applier;
use crate::entry_point::{
    COMPONENT,
    SENDER_CREATOR_COMPONENT,
};

impl Applier<'_> {
    /// Send the declared EntryPoint's keyless CREATE2 deploy when its address
    /// holds no code. Code already there is the same contract, whoever sent
    /// it: CREATE2 binds the address to the init code.
    pub(crate) async fn entry_point(&mut self) -> Result<()> {
        let Some(erc4337) = &self.cfg.erc4337 else {
            return Ok(());
        };
        let release = erc4337.entry_point;
        let address = release.address();
        if self.code_present(address).await? {
            tracing::info!(%address, ?release, "EntryPoint present");
            return Ok(());
        }
        send_with_nonce_retry!(
            RawCallBuilder::new_raw(&self.provider, release.deploy_input()?)
                .to(CREATE2_DEPLOYER),
            format!("{COMPONENT} CREATE2 deploy"),
            &self.provider,
            self.sender
        )?;
        let sender_creator = release.sender_creator();
        for (component, at) in [
            (COMPONENT, address),
            (SENDER_CREATOR_COMPONENT, sender_creator),
        ] {
            if !self.code_present(at).await? {
                bail!(
                    "the EntryPoint {release:?} deploy on '{}' left no code at {component} \
                     {at:#x}",
                    self.cfg.network.name
                );
            }
            self.summary.deployed.push((component.into(), at));
        }
        tracing::info!(%address, %sender_creator, ?release, "EntryPoint deployed");
        Ok(())
    }
}
