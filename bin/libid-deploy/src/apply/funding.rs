//! Topping up the declared `[funding.<name>]` addresses from the deployer.

use alloy::{
    contract::RawCallBuilder,
    eips::BlockId,
    primitives::Bytes,
    providers::Provider,
};
use anyhow::{
    anyhow,
    Context,
    Result,
};
use libid_contracts::deploy::Mined;

use super::Applier;
use crate::funding::TopUp;

impl Applier<'_> {
    /// Each declared address below its target: sent the shortfall under
    /// `--fund`, recorded in the summary otherwise. An address at or above
    /// its target gets nothing, so a rerun sends nothing more. The balance
    /// and the nonce are read at one block: a top-up another run sent is
    /// either in that balance, or holds the nonce this one would use.
    pub(crate) async fn funding(&mut self) -> Result<()> {
        for funding in self.cfg.funding()? {
            let block = self.newest_block().await?;
            let balance = funding.balance(&self.provider, block).await?;
            let Some(top_up) = funding.top_up(balance) else {
                continue;
            };
            if self.opts.fund {
                self.send_top_up(&top_up, block).await?;
                self.summary.funded.push(top_up);
            } else {
                tracing::info!(
                    name = %funding.name,
                    address = %funding.address,
                    %balance,
                    target = %funding.target,
                    amount = %top_up.amount(),
                    "below its funding target; apply --fund sends the amount"
                );
                self.summary.underfunded.push(top_up);
            }
        }
        Ok(())
    }

    /// The chain's latest block, or this run's newest receipt's where the
    /// backend that answers has not seen it.
    async fn newest_block(&self) -> Result<BlockId> {
        let head = self
            .provider
            .get_block(BlockId::latest())
            .await
            .map_err(|e| anyhow!("latest block read failed: {e}"))?
            .context("the chain has no latest block")?;
        let landed = self.landed.block().unwrap_or_default();
        Ok(BlockId::number(head.header.number.max(landed)))
    }

    /// Send `top_up`'s amount from the deployer, once and with its nonce at
    /// `block`, where the balance was read, and read the balance it
    /// left, in the block that mined it. A balance still below the target
    /// there means the address spent in that block, which is no error.
    async fn send_top_up(&self, top_up: &TopUp, block: BlockId) -> Result<()> {
        let funding = &top_up.funding;
        let label = format!("{} top-up", funding.component());
        let amount = top_up.amount();
        let nonce = self
            .provider
            .get_transaction_count(self.sender)
            .block_id(block)
            .await
            .map_err(|e| anyhow!("{label} nonce read failed: {e}"))?;
        let sent = async {
            RawCallBuilder::new_raw(&self.provider, Bytes::new())
                .to(funding.address)
                .value(amount)
                .nonce(nonce)
                .send()
                .await
                .map_err(|e| anyhow!("{label} send failed: {e}"))?
                .get_receipt()
                .await
                .map_err(|e| anyhow!("{label} confirmation failed: {e}"))
        };
        let receipt = self.receipt_of(&label, sent).await?.succeeded(&label)?;
        let after = funding.balance(&self.provider, receipt.block()).await?;
        if after < funding.target {
            tracing::warn!(
                name = %funding.name,
                address = %funding.address,
                %amount,
                balance = %after,
                target = %funding.target,
                tx = %receipt.transaction_hash,
                "top-up sent, but the address holds less than its target after the \
                 block that mined it"
            );
        } else {
            tracing::info!(
                name = %funding.name,
                address = %funding.address,
                %amount,
                balance = %after,
                tx = %receipt.transaction_hash,
                "address topped up"
            );
        }
        Ok(())
    }
}
