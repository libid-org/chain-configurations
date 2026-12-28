//! Sending the declared `[payment]`: one `execTransaction` of the Safe.

use std::fmt::Write;

use alloy::{
    primitives::{
        Address,
        U256,
    },
    providers::Provider,
    sol_types::SolEvent,
};
use anyhow::{
    anyhow,
    bail,
    Context,
    Result,
};
use libid_contracts::deploy::Mined;
use tokio::time::timeout;

use super::{
    Applier,
    RECEIPT_DEADLINE,
};
use crate::{
    payment::{
        Payment,
        Reading,
        Standing,
    },
    safes::{
        ISafe,
        ISafeCalls,
    },
};

/// The declared payment, checked against the chain; [`Pay::send`] sends it.
pub struct Pay<'a> {
    applier: Applier<'a>,
    payment: Payment,
    reading: Reading,
    /// Where it stands at that reading.
    pub standing: Standing,
}

impl<'a> Applier<'a> {
    /// Checks the declared payment and sends nothing. Refuses one the signer
    /// could not send.
    pub async fn pay(self) -> Result<Pay<'a>> {
        let payment = self.cfg.payment()?.with_context(|| {
            format!("{} declares no [payment]", self.cfg.network.name)
        })?;
        let block = self.provider.get_block_number().await?;
        let reading = payment.read(&self.provider, self.sender, block).await?;
        let standing = payment
            .standing(self.sender, &reading)
            .context("refused, nothing was sent")?;
        Ok(Pay {
            applier: self,
            payment,
            reading,
            standing,
        })
    }
}

impl Pay<'_> {
    /// Every field of the Safe transaction and what the chain holds for it,
    /// for the operator to confirm.
    pub fn render(&self) -> String {
        let (tx, at) = (&self.payment.transaction, &self.reading);
        let mut out = String::new();
        let mut line = |name: &str, value: String| {
            let _ = writeln!(out, "  {name:<15} {value}");
        };
        line("block", at.block.to_string());
        line(
            "from Safe",
            format!("{:#x}, holds {} wei", tx.safe(), at.safe),
        );
        line("to", format!("{:#x}, holds {} wei", tx.to(), at.payer));
        line("amount", format!("{} wei", tx.amount()));
        line(
            "Safe nonce",
            format!("{}, the Safe's next is {}", tx.nonce(), at.nonce),
        );
        line(
            "deployer",
            format!("{:#x}, holds {} wei", self.applier.sender, at.deployer),
        );
        let bound = self.payment.deployer_adds_up_to;
        match self.standing {
            Standing::Due { deployer_adds } => line(
                "deployer adds",
                format!(
                    "{deployer_adds} wei, at most {bound} wei; keeps {} wei less gas",
                    at.deployer.saturating_sub(deployer_adds)
                ),
            ),
            Standing::NonceUsed => line("deployer adds", format!("at most {bound} wei")),
        }
        line(
            "fixed",
            format!(
                "operation call, data empty, safeTxGas 0, baseGas 0, gasPrice 0, \
                 gasToken {zero:#x}, refundReceiver {zero:#x}",
                zero = Address::ZERO
            ),
        );
        line("Safe tx hash", format!("{:#x}", tx.hash()));
        out
    }

    /// Signs the payment and sends it once. Sends nothing where its nonce is
    /// used.
    pub async fn send(self) -> Result<()> {
        let Standing::Due { deployer_adds } = self.standing else {
            bail!("the payment's nonce is used, nothing was sent");
        };
        let tx = &self.payment.transaction;
        let (safe, hash) = (tx.safe(), tx.hash());
        let key = self
            .applier
            .key
            .as_ref()
            .context("a run without a signer sends nothing")?;
        let signature = key.sign_payment(tx).await?;
        let label = format!("Safe.execTransaction({hash:#x})");
        let sent = async {
            let receipt = ISafe::new(safe, &self.applier.provider)
                .call_builder(&tx.exec(signature))
                .from(self.applier.sender)
                .value(deployer_adds)
                .send()
                .await
                .map_err(|e| anyhow!("{label} send failed: {e}"))?
                .get_receipt()
                .await
                .map_err(|e| anyhow!("{label} confirmation failed: {e}"))?
                .succeeded(&label)?;
            anyhow::Ok(receipt)
        };
        let receipt = timeout(RECEIPT_DEADLINE, sent).await.with_context(|| {
            format!(
                "{label}: no receipt within {RECEIPT_DEADLINE:?}. It may still land; \
                 another run pays only while the Safe's nonce is {}",
                tx.nonce()
            )
        })??;
        let executed = receipt.logs().iter().any(|log| {
            log.address() == safe
                && log.topics()
                    == [ISafeCalls::ExecutionSuccess::SIGNATURE_HASH, hash].as_slice()
        });
        if !executed {
            bail!(
                "{:#x} was mined without the Safe's ExecutionSuccess for {hash:#x}",
                receipt.transaction_hash
            );
        }
        let payer: U256 = self
            .applier
            .provider
            .get_balance(tx.to())
            .block_id(receipt.block())
            .await
            .map_err(|e| anyhow!("paid, but the payer's balance read failed: {e}"))?;
        tracing::info!(
            tx = %receipt.transaction_hash,
            safe_tx = %hash,
            amount = %tx.amount(),
            %deployer_adds,
            payer_holds = %payer,
            "paid"
        );
        Ok(())
    }
}
