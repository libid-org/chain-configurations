//! The payment a network file declares under `[payment]`: one transfer of the
//! native coin from the [`PAYING_SAFE`] Safe to the network's refund payer,
//! at one nonce of the Safe.
//!
//! The deployer signs the hash of the Safe transaction, which covers the
//! chain, the Safe, the receiver, the amount and the nonce. A Safe accepts a
//! signature only at the nonce it holds and then moves past it, so a payment
//! lands at most once, whoever sends it and however often.

use alloy::{
    eips::BlockId,
    primitives::{
        address,
        Address,
        Bytes,
        B256,
        U256,
    },
    providers::Provider,
    sol,
    sol_types::{
        eip712_domain,
        SolStruct,
    },
};
use anyhow::{
    anyhow,
    bail,
    Result,
};

use crate::safes::{
    ISafe,
    ISafeCalls,
    OwnerSet,
    Safe,
};

sol! {
    /// Safe v1.4.1's EIP-712 transaction.
    struct SafeTx {
        address to;
        uint256 value;
        bytes data;
        uint8 operation;
        uint256 safeTxGas;
        uint256 baseGas;
        uint256 gasPrice;
        address gasToken;
        address refundReceiver;
        uint256 nonce;
    }
}

/// The Safe a payment leaves, by its `[safes]` name.
pub const PAYING_SAFE: &str = "registry_fees";

/// The key that sends refunds, and the chains it sends them on.
struct RefundPayer {
    address: Address,
    chains: &'static [u64],
}

/// The one address a payment may go to on each chain. Another receiver takes
/// a release.
const REFUND_PAYERS: [RefundPayer; 2] = [
    // alias/libid-mainnet-payer
    RefundPayer {
        address: address!("9f5b8e430ee8b68b4741071c740b5b983cc3aefd"),
        chains: &[1, 10, 56, 137, 143, 714, 5_042, 8_453, 42_161, 43_114],
    },
    // alias/libid-testnet-payer
    RefundPayer {
        address: address!("a3b50cbbd9ab5ddde31a8acbdfa63f45ff966c5c"),
        chains: &[31_337, 421_614, 11_155_111, 3_735_928_814],
    },
];

/// The refund payer of `chain_id`.
pub fn refund_payer(chain_id: u64) -> Result<Address> {
    REFUND_PAYERS
        .iter()
        .find(|payer| payer.chains.contains(&chain_id))
        .map(|payer| payer.address)
        .ok_or_else(|| anyhow!("chain {chain_id} has no refund payer"))
}

/// A Safe transaction that sends coins to the chain's refund payer and does
/// nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafePayment {
    chain_id: u64,
    safe: Address,
    to: Address,
    amount: U256,
    nonce: u64,
}

impl SafePayment {
    /// Refuses a receiver other than the chain's refund payer, and an amount
    /// of zero.
    pub fn new(
        chain_id: u64,
        safe: Address,
        to: Address,
        amount: U256,
        nonce: u64,
    ) -> Result<Self> {
        let payer = refund_payer(chain_id)?;
        if to != payer {
            bail!(
                "{to:#x} is not {payer:#x}, the one address a payment goes to on chain \
                 {chain_id}"
            );
        }
        if amount.is_zero() {
            bail!("a payment needs an amount above zero");
        }
        Ok(Self {
            chain_id,
            safe,
            to,
            amount,
            nonce,
        })
    }

    /// The Safe it leaves.
    pub fn safe(&self) -> Address {
        self.safe
    }

    /// Who receives it.
    pub fn to(&self) -> Address {
        self.to
    }

    /// How much it sends, in wei.
    pub fn amount(&self) -> U256 {
        self.amount
    }

    /// The Safe's nonce it uses.
    pub fn nonce(&self) -> u64 {
        self.nonce
    }

    /// A plain call without data. With `safeTxGas` and `gasPrice` zero a
    /// Safe reverts the whole transaction where the transfer fails.
    fn transaction(&self) -> SafeTx {
        SafeTx {
            to: self.to,
            value: self.amount,
            data: Bytes::new(),
            operation: 0,
            safeTxGas: U256::ZERO,
            baseGas: U256::ZERO,
            gasPrice: U256::ZERO,
            gasToken: Address::ZERO,
            refundReceiver: Address::ZERO,
            nonce: U256::from(self.nonce),
        }
    }

    /// The hash its owners sign, as the Safe's `getTransactionHash` gives it.
    pub fn hash(&self) -> B256 {
        self.transaction().eip712_signing_hash(&eip712_domain! {
            chain_id: self.chain_id,
            verifying_contract: self.safe,
        })
    }

    /// The call that executes it under `signature`.
    pub fn exec(&self, signature: Bytes) -> ISafeCalls::execTransactionCall {
        let tx = self.transaction();
        ISafeCalls::execTransactionCall {
            to: tx.to,
            value: tx.value,
            data: tx.data,
            operation: tx.operation,
            safeTxGas: tx.safeTxGas,
            baseGas: tx.baseGas,
            gasPrice: tx.gasPrice,
            gasToken: tx.gasToken,
            refundReceiver: tx.refundReceiver,
            signatures: signature,
        }
    }
}

/// A declared payment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payment {
    /// What the Safe sends.
    pub transaction: SafePayment,
    /// The most the deployer adds where the Safe holds less than the amount.
    pub deployer_adds_up_to: U256,
}

/// What the chain holds for a payment at one block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    /// The block every value is from.
    pub block: u64,
    /// The Safe's next nonce.
    pub nonce: U256,
    /// The Safe's owners and threshold.
    pub owners: OwnerSet,
    /// The Safe's balance.
    pub safe: U256,
    /// The refund payer's balance.
    pub payer: U256,
    /// The signing key's balance.
    pub deployer: U256,
}

/// Where a payment stands at a [`Reading`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// It can be sent, and the deployer adds this much.
    Due { deployer_adds: U256 },
    /// The Safe is past its nonce: this payment, or another transaction of
    /// the Safe, used it.
    NonceUsed,
}

impl Payment {
    /// Everything [`Self::standing`] decides by, `deployer` being the key
    /// that signs.
    pub async fn read<P: Provider>(
        &self,
        provider: &P,
        deployer: Address,
        block: u64,
    ) -> Result<Reading> {
        let at = BlockId::number(block);
        let address = self.transaction.safe;
        let safe = ISafe::new(address, provider);
        let balance = async |of: Address| {
            provider
                .get_balance(of)
                .block_id(at)
                .await
                .map_err(|e| anyhow!("balance of {of:#x} read failed: {e}"))
        };
        Ok(Reading {
            block,
            nonce: safe
                .nonce()
                .block(at)
                .call()
                .await
                .map_err(|e| anyhow!("Safe {address:#x} nonce read failed: {e}"))?,
            owners: Safe::owner_set_at(address, provider, at).await?,
            safe: balance(address).await?,
            payer: balance(self.transaction.to).await?,
            deployer: balance(deployer).await?,
        })
    }

    /// Whether `deployer` can send it. An error names what refuses it.
    pub fn standing(&self, deployer: Address, reading: &Reading) -> Result<Standing> {
        let SafePayment {
            safe,
            amount,
            nonce,
            ..
        } = self.transaction;
        if reading.nonce > U256::from(nonce) {
            return Ok(Standing::NonceUsed);
        }
        if reading.nonce < U256::from(nonce) {
            bail!(
                "payment.safe_nonce is {nonce}, and the next nonce of Safe {safe:#x} is {}",
                reading.nonce
            );
        }
        if !reading.owners.signs_alone(deployer) {
            bail!(
                "{deployer:#x} cannot sign alone for Safe {safe:#x}, which is {}",
                reading.owners
            );
        }
        // Zero is what a Safe that holds the amount lacks.
        let deployer_adds = amount.saturating_sub(reading.safe);
        if deployer_adds > self.deployer_adds_up_to {
            bail!(
                "Safe {safe:#x} holds {} wei and lacks {deployer_adds} wei of the \
                 {amount} wei, above payment.deployer_adds_up_to_wei, {} wei",
                reading.safe,
                self.deployer_adds_up_to
            );
        }
        if deployer_adds >= reading.deployer {
            bail!(
                "{deployer:#x} holds {} wei, which does not cover its part of \
                 {deployer_adds} wei and gas",
                reading.deployer
            );
        }
        Ok(Standing::Due { deployer_adds })
    }
}
