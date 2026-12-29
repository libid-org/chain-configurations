//! Creating the declared Safes and handing each to its declared owners.

use alloy::providers::ext::AnvilApi;
use anyhow::{
    anyhow,
    bail,
    Result,
};
use futures_util::future::join_all;
use libid_contracts::send_once;

use super::Applier;
use crate::{
    rpc::DevChain,
    safes::{
        ISafe,
        ISafeProxyFactory,
        OwnerSet,
        Safe,
        SafeContract,
        PROXY_FACTORY,
        SAFE_CONTRACTS,
    },
};

impl Applier<'_> {
    /// Create every declared Safe the chain lacks, and set the declared
    /// owners and threshold on each one the deployer can still sign for
    /// alone. A Safe its owners have taken over is reported, never sent to.
    /// What the chain has of them is read together, ahead of the first send.
    pub(crate) async fn safes(&mut self) -> Result<()> {
        let cfg = self.cfg;
        if cfg.safes.is_empty() {
            return Ok(());
        }
        let dev_chain = self.provider.is_dev_chain().await?;
        for contract in SAFE_CONTRACTS {
            let mut codehash = contract.codehash_at(&self.provider).await?;
            if codehash.is_none() && dev_chain {
                self.install(contract).await?;
                codehash = contract.codehash_at(&self.provider).await?;
            }
            if codehash != Some(contract.codehash) {
                bail!(
                    "{:#x} on '{}' holds no Safe v1.4.1 {} (codehash {codehash:?}); every \
                     declared Safe is created and configured through it",
                    contract.address,
                    cfg.network.name,
                    contract.name
                );
            }
        }
        let applier = &*self;
        let safes = join_all(cfg.safes.iter().map(|(name, declared)| async move {
            let safe = Safe {
                name,
                deployer: applier.sender,
            };
            let current = applier.safe_owners(&safe).await;
            (safe, current, declared.owner_set())
        }))
        .await;
        for (safe, current, declared) in safes {
            self.safe(safe, current?, declared).await?;
        }
        Ok(())
    }

    /// Put a Safe v1.4.1 contract's code at its canonical address on a dev
    /// chain, which has no Safe deployment of its own.
    async fn install(&mut self, contract: SafeContract) -> Result<()> {
        self.provider
            .anvil_set_code(contract.address, contract.runtime_code()?)
            .await
            .map_err(|e| anyhow!("anvil_setCode({}) failed: {e}", contract.name))?;
        tracing::info!(
            name = contract.name,
            address = %contract.address,
            "Safe contract installed on the dev chain"
        );
        self.summary
            .deployed
            .push((format!("safe_contracts.{}", contract.key), contract.address));
        Ok(())
    }

    /// The owners of a Safe, `None` where the chain has no code at its
    /// address.
    async fn safe_owners(&self, safe: &Safe<'_>) -> Result<Option<OwnerSet>> {
        if !self.code_present(safe.address()).await? {
            return Ok(None);
        }
        safe.owner_set(&self.provider).await.map(Some)
    }

    /// One Safe: created as the deployer's 1-of-1 when it has no `current`
    /// owners, then moved onto `declared` in one Safe transaction while the
    /// deployer signs alone.
    async fn safe(
        &mut self,
        safe: Safe<'_>,
        current: Option<OwnerSet>,
        declared: OwnerSet,
    ) -> Result<()> {
        let address = safe.address();
        let component = format!("safes.{}", safe.name);
        let current = if let Some(current) = current {
            current
        } else {
            let factory = ISafeProxyFactory::new(PROXY_FACTORY, &self.provider);
            send_once!(
                factory.call_builder(&safe.create_call()),
                format!("SafeProxyFactory.createProxyWithNonce({})", safe.name),
                &self.provider,
                self.sender
            )?;
            if !self.code_present(address).await? {
                bail!(
                    "createProxyWithNonce for Safe '{}' left no code at its predicted \
                     address {address:#x}",
                    safe.name
                );
            }
            tracing::info!(name = safe.name, %address, "Safe created");
            self.summary.deployed.push((component.clone(), address));
            safe.owner_set(&self.provider).await?
        };
        if current.same_as(&declared) {
            return Ok(());
        }
        if !current.signs_alone(self.sender) {
            tracing::warn!(
                name = safe.name,
                %address,
                on_chain = %current,
                declared = %declared,
                "Safe owners differ from the file; the owners sign the change"
            );
            self.summary.configured.push(format!(
                "{component} NOT converged: {current} on-chain, file declares {declared} \
                 — the owners sign the calls `plan` prints"
            ));
            return Ok(());
        }

        let exec = safe.exec_batch(&current.calls_to(&declared));
        send_once!(
            ISafe::new(address, &self.provider).call_builder(&exec),
            format!("Safe.execTransaction({})", safe.name),
            &self.provider,
            self.sender
        )?;
        let after = safe.owner_set(&self.provider).await?;
        if !after.same_as(&declared) {
            bail!(
                "Safe '{}' at {address:#x} holds {after} after its owner change, file \
                 declares {declared}",
                safe.name
            );
        }
        tracing::info!(name = safe.name, %address, from = %current, to = %declared, "Safe owners set");
        self.summary
            .configured
            .push(format!("{component} {current} -> {declared}"));
        Ok(())
    }
}
