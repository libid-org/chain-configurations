//! A payer's bind: the handoff checked against the network file, then
//! against the chain, simulated, signed and sent, followed by the `publish`
//! that makes the proved handle the payer's primary name.
//!
//! Every check that needs no chain runs before the signing provider exists,
//! so a handoff for another account, chain, contract or price never reaches
//! an endpoint. A rerun reads what landed: a bind the payer already holds is
//! not sent again, and a primary name already set is not published again.

use std::fmt;

use alloy::{
    primitives::{
        Address,
        Bytes,
        TxHash,
        B256,
        U256,
    },
    providers::{
        DynProvider,
        Provider,
    },
    rpc::types::TransactionRequest,
    sol_types::{
        SolCall,
        SolValue,
    },
};
use anyhow::{
    bail,
    Context,
    Result,
};
use libid_contracts::{
    bind_error::BindError,
    bindings::{
        ceremony::TlsNotaryProof,
        identity::IdentityRegistry::{
            self,
            bindWithFeeCallCall,
        },
    },
    operation_list::{
        Operation,
        BIND_DOMAIN,
        OPERATIONS_DOMAIN,
    },
};
use libid_deploy::{
    config::NetworkConfig,
    platforms::{
        self,
        Platform,
    },
};
use thiserror::Error;

use crate::handoff::Handoff;

/// A TLSNotary Platform Verifier charges one Notary Fee per attestation, and
/// a ceremony notarizes two sessions: the token's and the identity's.
const ATTESTATIONS: u64 = 2;

/// What the network file fixes about a bind through the referral splitter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Terms {
    /// The chain the file describes.
    pub chain_id: u64,
    /// The identity registry the bind calls.
    pub registry: Address,
    /// The referral splitter the bind pays its fee to.
    pub splitter: Address,
    /// The splitter's fee.
    pub fee: U256,
    /// What the Platform Verifier charges for a notarized proof.
    pub proof_fee: U256,
    /// The most wei per gas a send pays.
    pub max_fee_per_gas: u128,
}

impl Terms {
    /// The terms `cfg` declares.
    pub fn of(cfg: &NetworkConfig) -> Result<Self> {
        let splitter = cfg
            .referral_splitter
            .as_ref()
            .context("the network file declares no [referral_splitter]")?
            .settings()?;
        Ok(Self {
            chain_id: cfg.network.chain_id,
            registry: cfg
                .contracts
                .identity_registry
                .required("contracts.identity_registry")?,
            splitter: cfg
                .contracts
                .referral_splitter
                .required("contracts.referral_splitter")?,
            fee: splitter.fee,
            proof_fee: cfg.notary_service.fee()? * U256::from(ATTESTATIONS),
            max_fee_per_gas: cfg.network.max_fee_per_gas,
        })
    }

    /// The whole value a bind carries: the proof's fee and the splitter's.
    pub fn price(&self) -> U256 {
        self.fee + self.proof_fee
    }
}

/// Why a handoff is not sent.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Refusal {
    /// It is for another chain.
    #[error("the handoff is for chain {handoff}, the network file for chain {network}")]
    Chain { handoff: u64, network: u64 },
    /// It calls another contract.
    #[error("the handoff calls {to}, not the identity registry {registry}")]
    Registry { to: Address, registry: Address },
    /// Its data is not one `bindWithFeeCall`, encoded as the registry decodes it.
    #[error("the handoff's data is not one canonical bindWithFeeCall")]
    NotABind,
    /// Its platform's proofs are not notarized sessions.
    #[error("{0:?} is no launch platform whose proofs a notary attests")]
    Platform(String),
    /// The call binds another platform than the handoff names.
    #[error("the bind is for platform id {call}, not {platform:?}'s")]
    PlatformId { platform: String, call: B256 },
    /// The call discloses a handle or asks for a primary name.
    #[error(
        "the bind discloses {handle:?} with primary {primary}; the agent flow hands off a \
         hidden bind"
    )]
    Disclosed { handle: String, primary: bool },
    /// The call pays another fee, receiver or fee data than the file prices.
    #[error(
        "the bind pays {amount} wei to {receiver} with {data} bytes of fee data; the \
         network file prices {fee} wei to the splitter {splitter} and no fee data"
    )]
    Fee {
        amount: U256,
        receiver: Address,
        data: usize,
        fee: U256,
        splitter: Address,
    },
    /// It carries another value than the file prices.
    #[error("the handoff carries {value} wei; the network file prices this bind at {price} wei")]
    Value { value: U256, price: U256 },
    /// The proof's authorization has ended.
    #[error("the proof's authorization ended at {expires_at}; it is {now} now")]
    Expired { expires_at: u64, now: u64 },
    /// The payload is not one TLSNotary proof, encoded as its verifier decodes it.
    #[error("the payload is not one canonical TLSNotary proof")]
    Payload,
    /// The proof's transaction data names no account to bind.
    #[error("the proof's transaction data names no bind target")]
    NoTarget,
    /// The proof binds another account than the payer's key signs for.
    #[error("the proof binds {target}, not the payer {payer}")]
    Target { target: Address, payer: Address },
    /// The proof proves another handle than the one named.
    #[error("{handle:?} is handle node {named} here, but the proof proves {proved}")]
    Handle {
        handle: String,
        named: B256,
        proved: B256,
    },
    /// The chain prices the proof otherwise than the file.
    #[error(
        "the registry quotes {quoted} wei for the proof; the network file prices it at \
         {priced} wei"
    )]
    Quote { quoted: U256, priced: U256 },
    /// The payer has a transaction in flight, which a send now could race.
    #[error(
        "the payer {payer} has {count} transaction(s) pending; run again once they land"
    )]
    Pending { payer: Address, count: u64 },
    /// The payer cannot pay for what it would send.
    #[error("the payer {payer} holds {balance} wei; this run needs up to {need} wei")]
    Funds {
        payer: Address,
        balance: U256,
        need: U256,
    },
    /// The simulation reverts.
    #[error("the {call} would revert: {reason}")]
    Reverts { call: &'static str, reason: String },
}

impl Refusal {
    /// A simulated `call` that reverted with `data`, named by its error when a
    /// contract on the bind route declares it.
    fn reverts(
        call: &'static str,
        data: Option<Bytes>,
        error: impl fmt::Display,
    ) -> Self {
        let reason = match data.as_ref().and_then(|data| BindError::decode(data)) {
            Some(decoded) => format!("{decoded:?}"),
            None => error.to_string(),
        };
        Self::Reverts { call, reason }
    }
}

/// A handoff that passed every check made without the chain.
#[derive(Debug, Clone)]
pub struct Bind {
    /// The platform the identity was proved on.
    platform: &'static Platform,
    /// The call, decoded.
    call: bindWithFeeCallCall,
    /// The proof it carries, decoded.
    proof: TlsNotaryProof,
    /// The calldata, as handed off.
    data: Bytes,
    /// The wei it carries.
    value: U256,
    /// The registry it calls.
    registry: Address,
    /// The account it binds, which signs it.
    payer: Address,
}

/// What a run sent, and the primary handle the registry then reports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sent {
    /// The bind, when this run sent it.
    pub bind: Option<TxHash>,
    /// The publish, when this run sent it.
    pub publish: Option<TxHash>,
    /// The payer's primary handle.
    pub primary: String,
}

/// Accepts a plan before its first transaction is signed, or refuses it.
pub type Confirm<'a> = &'a dyn Fn(&Plan) -> Result<()>;

/// What a run sends, shown before anything is signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// The bind, then the publish.
    Bind {
        /// The wei the bind carries.
        value: U256,
        /// The bind's gas.
        gas: u64,
        /// The most the bind costs: its value and its gas at the fee cap.
        need: U256,
    },
    /// The publish alone, the bind having landed.
    Publish {
        /// The publish's gas.
        gas: u64,
        /// The most the publish costs: its gas at the fee cap.
        need: U256,
    },
}

impl Bind {
    /// `handoff`, checked against `terms` for `payer` at unix second `now`.
    pub fn check(
        handoff: &Handoff,
        terms: &Terms,
        payer: Address,
        now: u64,
    ) -> Result<Self, Refusal> {
        if handoff.chain_id != terms.chain_id {
            return Err(Refusal::Chain {
                handoff: handoff.chain_id,
                network: terms.chain_id,
            });
        }
        if handoff.to != terms.registry {
            return Err(Refusal::Registry {
                to: handoff.to,
                registry: terms.registry,
            });
        }
        let call = bindWithFeeCallCall::abi_decode(&handoff.data)
            .ok()
            .filter(|call| call.abi_encode() == handoff.data[..])
            .ok_or(Refusal::NotABind)?;
        let platform = platforms::by_key(&handoff.platform)
            .filter(|platform| platform.verifier.notarizes())
            .ok_or_else(|| Refusal::Platform(handoff.platform.clone()))?;
        if call.platformId != platform.id() {
            return Err(Refusal::PlatformId {
                platform: handoff.platform.clone(),
                call: call.platformId,
            });
        }
        if !call.handle.is_empty() || call.primary {
            return Err(Refusal::Disclosed {
                handle: call.handle.clone(),
                primary: call.primary,
            });
        }
        if call.feeAmount != terms.fee
            || call.feeReceiver != terms.splitter
            || !call.feeData.is_empty()
        {
            return Err(Refusal::Fee {
                amount: call.feeAmount,
                receiver: call.feeReceiver,
                data: call.feeData.len(),
                fee: terms.fee,
                splitter: terms.splitter,
            });
        }
        if handoff.value != terms.price() {
            return Err(Refusal::Value {
                value: handoff.value,
                price: terms.price(),
            });
        }
        if handoff.expires_at <= now {
            return Err(Refusal::Expired {
                expires_at: handoff.expires_at,
                now,
            });
        }
        let proof = TlsNotaryProof::abi_decode(&call.payload)
            .ok()
            .filter(|proof| proof.abi_encode() == call.payload[..])
            .ok_or(Refusal::Payload)?;
        let target = Self::target(&proof).ok_or(Refusal::NoTarget)?;
        if target != payer {
            return Err(Refusal::Target { target, payer });
        }
        Ok(Self {
            platform,
            call,
            proof,
            data: handoff.data.clone(),
            value: handoff.value,
            registry: terms.registry,
            payer,
        })
    }

    /// The account `proof` binds: the identity registry's entry of its
    /// transaction data, one address word, read as the registry reads it.
    fn target(proof: &TlsNotaryProof) -> Option<Address> {
        let data = if proof.operationDomain == OPERATIONS_DOMAIN {
            let list = <Vec<Operation>>::abi_decode(&proof.transactionData).ok()?;
            if list.abi_encode() != proof.transactionData[..] {
                return None;
            }
            let mut own = list.into_iter().filter(|entry| entry.domain == BIND_DOMAIN);
            let entry = own.next()?;
            if own.next().is_some() {
                return None;
            }
            entry.data
        } else if proof.operationDomain == BIND_DOMAIN {
            proof.transactionData.clone()
        } else {
            return None;
        };
        let word = B256::try_from(data.as_ref()).ok()?;
        word[..12]
            .iter()
            .all(|byte| *byte == 0)
            .then(|| Address::from_word(word))
    }

    /// Bind `handle` to the payer through `provider`, then publish it as the
    /// payer's primary name, once `confirm` accepts the plan. Sends nothing
    /// that already landed.
    pub async fn send(
        &self,
        provider: &DynProvider,
        terms: &Terms,
        handle: &str,
        confirm: Confirm<'_>,
    ) -> Result<Sent> {
        let registry = IdentityRegistry::new(self.registry, provider);
        let node = registry
            .handleNodeOf(self.call.platformId, handle.to_owned())
            .call()
            .await
            .context("reading the handle's node")?;
        if node != self.proof.handleNode {
            return Err(Refusal::Handle {
                handle: handle.to_owned(),
                named: node,
                proved: self.proof.handleNode,
            }
            .into());
        }
        let mut sent = Sent::default();
        if !self.published(provider, node).await? {
            self.settled(provider).await?;
            let holder = registry
                .handleBinding(node)
                .call()
                .await
                .context("reading the handle's holder")?
                .holder;
            if holder == self.payer {
                sent.publish =
                    Some(self.publish(provider, terms, handle, Some(confirm)).await?);
            } else {
                let plan = self.simulate(provider, terms).await?;
                confirm(&plan)?;
                let bind = self.bind(provider).await?;
                sent.bind = Some(bind);
                let publish = self.publish(provider, terms, handle, None).await;
                sent.publish = Some(publish.with_context(|| {
                    format!(
                        "the bind landed in {bind}; run the same command again to publish alone"
                    )
                })?);
            }
        }
        sent.primary = registry
            .primaryHandleOf(self.payer)
            .call()
            .await
            .context("reading the payer's primary handle")?
            .handle;
        Ok(sent)
    }

    /// Whether `node` is the payer's primary handle on this platform.
    async fn published(&self, provider: &DynProvider, node: B256) -> Result<bool> {
        let registry = IdentityRegistry::new(self.registry, provider);
        let primary = registry
            .primaryHandleOf(self.payer)
            .call()
            .await
            .context("reading the payer's primary handle")?;
        if primary.platformId != self.call.platformId {
            return Ok(false);
        }
        let node_of_primary = registry
            .handleNodeOf(primary.platformId, primary.handle)
            .call()
            .await
            .context("reading the primary handle's node")?;
        Ok(node_of_primary == node)
    }

    /// Refuses while the payer has a transaction in flight: a send now would
    /// take the next nonce behind it.
    async fn settled(&self, provider: &DynProvider) -> Result<()> {
        let landed = provider
            .get_transaction_count(self.payer)
            .latest()
            .await
            .context("reading the payer's nonce")?;
        let pending = provider
            .get_transaction_count(self.payer)
            .pending()
            .await
            .context("reading the payer's pending nonce")?;
        if pending > landed {
            return Err(Refusal::Pending {
                payer: self.payer,
                count: pending - landed,
            }
            .into());
        }
        Ok(())
    }

    /// The bind as the payer sends it.
    fn request(&self) -> TransactionRequest {
        TransactionRequest::default()
            .from(self.payer)
            .to(self.registry)
            .value(self.value)
            .input(self.data.clone().into())
    }

    /// The bind's plan, after the chain's quote matched the file's price and
    /// the call simulated.
    async fn simulate(&self, provider: &DynProvider, terms: &Terms) -> Result<Plan> {
        let registry = IdentityRegistry::new(self.registry, provider);
        let quoted = registry
            .quoteBindFor(
                self.call.platformId,
                self.call.verifierVersion,
                self.call.payload.clone(),
            )
            .call()
            .await
            .context("reading the registry's quote")?;
        if quoted != terms.proof_fee {
            return Err(Refusal::Quote {
                quoted,
                priced: terms.proof_fee,
            }
            .into());
        }
        if let Err(error) = provider.call(self.request()).await {
            let data = error.as_error_resp().and_then(|resp| resp.as_revert_data());
            return Err(Refusal::reverts("bind", data, error).into());
        }
        let gas = provider
            .estimate_gas(self.request())
            .await
            .context("estimating the bind's gas")?;
        let need = self.value + U256::from(gas) * U256::from(terms.max_fee_per_gas);
        self.afford(provider, need).await?;
        Ok(Plan::Bind {
            value: self.value,
            gas,
            need,
        })
    }

    /// Refuses when the payer holds less than `need`.
    async fn afford(&self, provider: &DynProvider, need: U256) -> Result<()> {
        let balance = provider
            .get_balance(self.payer)
            .await
            .context("reading the payer's balance")?;
        if balance < need {
            return Err(Refusal::Funds {
                payer: self.payer,
                balance,
                need,
            }
            .into());
        }
        Ok(())
    }

    /// Sends the bind and returns its hash once it landed with status 1.
    async fn bind(&self, provider: &DynProvider) -> Result<TxHash> {
        let pending = provider
            .send_transaction(self.request())
            .await
            .context("sending the bind")?;
        let hash = *pending.tx_hash();
        tracing::info!(%hash, "bind sent");
        let receipt = pending
            .get_receipt()
            .await
            .with_context(|| format!("waiting for the bind {hash}"))?;
        if !receipt.status() {
            bail!("the bind {hash} reverted; nothing else was sent");
        }
        tracing::info!(%hash, block = receipt.block_number, "bind landed");
        Ok(hash)
    }

    /// Publishes `handle` as the payer's primary name, after `confirm`
    /// accepts the plan when one is given, and returns the hash once it
    /// landed with status 1.
    async fn publish(
        &self,
        provider: &DynProvider,
        terms: &Terms,
        handle: &str,
        confirm: Option<Confirm<'_>>,
    ) -> Result<TxHash> {
        let registry = IdentityRegistry::new(self.registry, provider);
        let publish = registry
            .publish(self.call.platformId, handle.to_owned())
            .from(self.payer);
        if let Err(error) = publish.call().await {
            return Err(Refusal::reverts("publish", error.as_revert_data(), error).into());
        }
        let gas = publish
            .estimate_gas()
            .await
            .context("estimating the publish's gas")?;
        let need = U256::from(gas) * U256::from(terms.max_fee_per_gas);
        self.afford(provider, need).await?;
        if let Some(confirm) = confirm {
            confirm(&Plan::Publish { gas, need })?;
        }
        let pending = publish.send().await.context("sending the publish")?;
        let hash = *pending.tx_hash();
        tracing::info!(%hash, "publish sent");
        let receipt = pending
            .get_receipt()
            .await
            .with_context(|| format!("waiting for the publish {hash}"))?;
        if !receipt.status() {
            bail!("the publish {hash} reverted");
        }
        tracing::info!(%hash, block = receipt.block_number, "publish landed");
        Ok(hash)
    }

    /// The platform the identity was proved on.
    pub fn platform(&self) -> &'static Platform {
        self.platform
    }
}
