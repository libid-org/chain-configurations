//! `libid-pay`: a payer account's transactions on a libID network.

use std::{
    path::PathBuf,
    time::{
        SystemTime,
        UNIX_EPOCH,
    },
};

use anyhow::{
    bail,
    Context,
    Result,
};
use clap::{
    Parser,
    Subcommand,
};
use libid_deploy::{
    config::NetworkConfig,
    rpc::RpcEndpoint,
    signer::SignerSource,
};
use libid_pay::{
    bind::{
        Bind,
        Plan,
        Terms,
    },
    handoff::Handoff,
};

#[derive(Parser)]
#[command(name = "libid-pay", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Send the bind handles.link's agent-link flow handed off for the payer,
    /// then publish the proved handle as the payer's primary name: two
    /// transactions, each simulated first. A rerun sends only what has not
    /// landed.
    Bind {
        /// Path to the network TOML file.
        #[arg(long)]
        network: PathBuf,
        /// The JSON-RPC endpoint, over the file's `rpc_url`.
        #[arg(long, value_name = "URL")]
        rpc_url: Option<String>,
        /// The payer's signer: 64 hex characters for a local private key,
        /// anything else an AWS KMS key id, alias or ARN, signing with the
        /// AWS login of whoever runs the command.
        #[arg(long)]
        signer: String,
        /// The handoff, as `GET /api/agent-link/<session>` returned it.
        #[arg(long, value_name = "FILE")]
        handoff: PathBuf,
        /// The handle the proof must prove, as the platform spells it.
        #[arg(long)]
        handle: String,
        /// Send without the confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let Command::Bind {
        network,
        rpc_url,
        signer,
        handoff,
        handle,
        yes,
    } = Cli::parse().command;
    let cfg = NetworkConfig::load(&network)?;
    let terms = Terms::of(&cfg)?;
    let handoff = Handoff::read(&handoff)?;
    let signer = SignerSource::from_spec(&signer)?;
    let (wallet, payer) = signer.build_wallet(Some(cfg.network.chain_id)).await?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("reading the clock")?
        .as_secs();
    let bind = Bind::check(&handoff, &terms, payer, now)?;
    let rpc = RpcEndpoint::resolve(&cfg, rpc_url.as_deref())?;
    let provider = rpc.signing_provider(&cfg, wallet).await?;

    let confirm = |plan: &Plan| -> Result<()> {
        println!(
            "Payer {payer} ({}) on {} (chain {}) via {}, {} handle {handle:?}, the \
             sign-in showed {:?}.",
            signer.describe(),
            cfg.network.name,
            cfg.network.chain_id,
            rpc.describe(),
            bind.platform().label,
            handoff.handle,
        );
        match plan {
            Plan::Bind { value, gas, need } => println!(
                "Sends 2 transactions: the bind, {value} wei and {gas} gas, at most \
                 {need} wei in all; then publish, its gas at up to {} wei per gas.",
                cfg.network.max_fee_per_gas
            ),
            Plan::Publish { gas, need } => println!(
                "The bind landed already. Sends 1 transaction: publish, {gas} gas, at \
                 most {need} wei."
            ),
        }
        if yes {
            return Ok(());
        }
        println!("Type 'yes' to continue:");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        if line.trim() != "yes" {
            bail!("aborted — nothing was sent");
        }
        Ok(())
    };
    let sent = bind.send(&provider, &terms, &handle, &confirm).await?;
    match sent.bind {
        Some(hash) => println!("bind: {hash}"),
        None => println!("bind: landed before this run"),
    }
    match sent.publish {
        Some(hash) => println!("publish: {hash}"),
        None => println!("publish: set before this run"),
    }
    println!("primary handle of {payer}: {}", sent.primary);
    Ok(())
}
