//! The plan line of the declared `[payment]`.

use alloy::providers::Provider;
use anyhow::Result;

use super::{
    Item,
    Planner,
    Status,
};
use crate::payment::{
    Payment,
    Standing,
};

impl Planner<'_> {
    /// One line for the declared payment. One that cannot be sent is a
    /// warning: only `pay` sends it, so nothing else waits for it.
    pub(crate) async fn payment(&mut self) -> Result<()> {
        let Some(payment) = self.cfg.payment()? else {
            return Ok(());
        };
        let tx = &payment.transaction;
        let sends = format!(
            "{} wei from Safe {:#x} to {:#x} at Safe nonce {}",
            tx.amount(),
            tx.safe(),
            tx.to(),
            tx.nonce()
        );
        let (status, detail) = match self.payment_standing(&payment).await {
            Ok(Standing::NonceUsed) => {
                (Status::Ok, format!("{sends}: the nonce is used"))
            }
            Ok(Standing::Due { deployer_adds }) => (
                Status::Configure,
                format!("pay sends {sends}, the deployer adds {deployer_adds} wei of it"),
            ),
            Err(e) => (Status::Warn, format!("{sends}: {e:#}")),
        };
        self.push(Item::new("payment", status, detail));
        Ok(())
    }

    async fn payment_standing(&self, payment: &Payment) -> Result<Standing> {
        let deployer = self.cfg.accounts.deployer_address()?;
        let block = self.provider.get_block_number().await?;
        let reading = payment.read(&self.provider, deployer, block).await?;
        payment.standing(deployer, &reading)
    }
}
