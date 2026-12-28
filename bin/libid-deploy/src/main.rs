//! `libid-deploy` — apply per-network desired-state configuration to
//! chains. See the repository README for the full model.

use std::{
    path::PathBuf,
    process::ExitCode,
};

use anyhow::{
    bail,
    Result,
};
use clap::{
    Args,
    Parser,
    Subcommand,
};
use libid_deploy::{
    apply::{
        self,
        Applier,
        Repointed,
    },
    config::NetworkConfig,
    names::CanonicalAddresses,
    payment::Standing,
    plan::Plan,
    rpc::RpcEndpoint,
    safes,
    signer::SignerSource,
};
use tracing_subscriber::EnvFilter;

/// The exit code of a `repoint` or a `pay` that had nothing to send.
const NOTHING_SENT: u8 = 3;

#[derive(Parser)]
#[command(name = "libid-deploy", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Where the JSON-RPC calls go — shared by every subcommand that contacts
/// a chain.
#[derive(Args)]
struct Rpc {
    /// The JSON-RPC endpoint, over the file's `rpc_url`: the RPC_URL secret
    /// in the apply workflow, a URL on a host, e.g. http://127.0.0.1:8545
    /// for a bare anvil. The file's endpoint (a public one, or local-dev's
    /// compose service) is the default this wins over. Only the
    /// transport changes: the declared chain id and every address stay the
    /// file's. An unusable value is an error, never a fallback.
    #[arg(long, value_name = "URL")]
    rpc_url: Option<String>,
}

#[derive(Subcommand)]
enum Command {
    /// Parse a network file and run sanity checks, offline unless
    /// `--check-rpc`. Sends nothing.
    Validate {
        /// Path to the network TOML file.
        #[arg(long)]
        network: PathBuf,
        /// Also connect to the RPC and check it reports the configured
        /// chain id.
        #[arg(long)]
        check_rpc: bool,
        #[command(flatten)]
        rpc: Rpc,
    },
    /// Compare desired state with the chain, read-only. Sends nothing.
    Plan {
        /// Path to the network TOML file.
        #[arg(long)]
        network: PathBuf,
        /// Emit the plan as JSON instead of the human rendering.
        #[arg(long)]
        json: bool,
        /// Print the file's deployer's canonical address table (computed
        /// offline from `accounts.deployer` — works before the chain even
        /// exists, and before `[contracts]` is filled in), with the address
        /// of every `[safes.<name>]` the file names, and exit without
        /// contacting the RPC. For config pre-fill.
        #[arg(long, conflicts_with = "rpc_url")]
        print_addresses: bool,
        #[command(flatten)]
        rpc: Rpc,
    },
    /// Converge the chain onto the network file. The file is declarative
    /// and never rewritten: everything deploys at its declared address.
    Apply {
        /// Path to the network TOML file.
        #[arg(long)]
        network: PathBuf,
        #[command(flatten)]
        rpc: Rpc,
        /// Signer spec: 64 hex chars = local private key, anything else =
        /// AWS KMS key id/alias/ARN. Defaults to `aws.kms_deployer` from
        /// the network file.
        #[arg(long)]
        signer: Option<String>,
        /// Comma-separated components to explicitly upgrade:
        /// notary-service, proof-verifier, identity-registry, handle-escrow,
        /// google-jwt-roots, telegram-jwt-roots, x-platform-verifier,
        /// github-platform-verifier, google-platform-verifier,
        /// telegram-platform-verifier, referral-splitter. Each is a
        /// UUPS proxy; the entry address, its storage and its owner all
        /// survive.
        #[arg(long, value_delimiter = ',')]
        upgrade: Vec<apply::Upgrade>,
        /// Proceed without the interactive confirmation prompt.
        #[arg(long)]
        yes: bool,
        /// Required when the LibidFactory has no code on-chain (a virgin
        /// network): that first apply publishes the entire declared stack.
        /// With the factory present, apply converges incrementally.
        #[arg(long)]
        confirm_fresh_deploy: bool,
        /// Top up each `[funding.<name>]` address to its declared balance
        /// from the deployer, after everything else converged, and pay the
        /// keyless CREATE2 deployer's install on a chain without it.
        /// Without it apply sends no top-up, reports each shortfall, and
        /// refuses a chain without the deployer. Refused when the file
        /// declares no `[funding]` and the chain has the deployer.
        #[arg(long)]
        fund: bool,
    },
    /// Point proxies to implementations that already stand on the chain, one
    /// transaction each, and deploy nothing. Each address must hold a
    /// published release's code of that very contract. All are checked before
    /// the first is sent; one that runs its implementation already is left,
    /// so a run that broke off can be started again. A run with nothing to
    /// send ends with exit code 3. One run at a time for a network.
    Repoint {
        /// Path to the network TOML file.
        #[arg(long)]
        network: PathBuf,
        #[command(flatten)]
        rpc: Rpc,
        /// Signer spec, as for `apply`: the owner of every proxy named.
        #[arg(long)]
        signer: Option<String>,
        /// Comma-separated `<component>=<address>`, in the order to send
        /// them: a component by its `apply --upgrade` name, and the address
        /// of the implementation it is to run. Name only code that the
        /// proxy ran before: neither that nor the storage layout is checked.
        #[arg(long, value_delimiter = ',', required = true)]
        to: Vec<apply::Target>,
        /// Run every check as the network file's owner, or its deployer where
        /// it declares none, print what would be sent, and end there. Needs no
        /// signer.
        #[arg(long, conflicts_with_all = ["signer", "yes"])]
        dry_run: bool,
        /// Proceed without the interactive confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Send the file's `[payment]`: the `registry_fees` Safe pays the
    /// network's refund payer, in one transaction and nothing else. The
    /// payment names the Safe's nonce, and the Safe takes each nonce once, so
    /// a run after the payment sends nothing and ends with exit code 3.
    Pay {
        /// Path to the network TOML file.
        #[arg(long)]
        network: PathBuf,
        #[command(flatten)]
        rpc: Rpc,
        /// Signer spec, as for `apply`: a key that signs for the Safe alone.
        #[arg(long)]
        signer: Option<String>,
        /// Run every check as the network file's deployer, print the payment,
        /// and end there, with the exit code the payment would end with. Needs
        /// no signer.
        #[arg(long, conflicts_with_all = ["signer", "yes"])]
        dry_run: bool,
        /// Proceed without the interactive confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
}

/// Waits for the operator's yes. Any other answer is an error.
fn confirm() -> Result<()> {
    println!("Type 'yes' to continue:");
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    if line.trim() != "yes" {
        bail!("aborted — nothing was sent");
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<ExitCode> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Command::Validate {
            network,
            check_rpc,
            rpc,
        } => {
            let cfg = NetworkConfig::load(&network)?;
            let flag = rpc.rpc_url.as_deref();
            // Offline without --check-rpc: a file that names no endpoint
            // still validates.
            let endpoint = RpcEndpoint::named(&cfg, flag)?.map_or_else(
                || "none (the file names none and no --rpc-url was given)".to_string(),
                |rpc| rpc.describe(),
            );
            println!(
                "{} parses and validates (network {}, chain {}, canonical \
                 addresses); RPC endpoint {endpoint}",
                network.display(),
                cfg.network.name,
                cfg.network.chain_id,
            );
            if check_rpc {
                let rpc = RpcEndpoint::resolve(&cfg, flag)?;
                let built = Plan::build(&cfg, &rpc).await?;
                if built.chain_id_actual != built.chain_id_expected {
                    bail!(
                        "{} reports chain {} but the file says {}",
                        rpc.describe(),
                        built.chain_id_actual,
                        built.chain_id_expected
                    );
                }
                println!(
                    "RPC {} reachable and reports chain {}",
                    rpc.describe(),
                    built.chain_id_actual
                );
            }
        }
        Command::Plan {
            network,
            json,
            print_addresses,
            rpc,
        } => {
            if print_addresses {
                let cfg = NetworkConfig::read(&network)?;
                let genesis = cfg.accounts.factory_genesis()?;
                print!("{}", genesis.render_address_table()?);
                print!(
                    "{}",
                    safes::render_address_table(genesis.admin, cfg.safes.keys())
                );
                return Ok(ExitCode::SUCCESS);
            }
            let cfg = NetworkConfig::load(&network)?;
            let rpc = RpcEndpoint::resolve(&cfg, rpc.rpc_url.as_deref())?;
            let built = Plan::build(&cfg, &rpc).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&built)?);
            } else {
                print!("{}", built.render());
            }
        }
        Command::Apply {
            network,
            rpc,
            signer,
            upgrade,
            yes,
            confirm_fresh_deploy,
            fund,
        } => {
            let cfg = NetworkConfig::load(&network)?;
            let rpc = RpcEndpoint::resolve(&cfg, rpc.rpc_url.as_deref())?;
            let spec = signer.unwrap_or_else(|| cfg.aws.kms_deployer.clone());
            let signer = SignerSource::from_spec(&spec)?;

            if !yes {
                println!(
                    "About to APPLY {} against chain {} at {} via {}.",
                    network.display(),
                    cfg.network.chain_id,
                    rpc.describe(),
                    signer.describe()
                );
                confirm()?;
            }

            let opts = apply::Options {
                upgrades: upgrade,
                confirm_fresh_deploy,
                fund,
            };
            let summary = Applier::connect(&cfg, &rpc, &signer, opts)
                .await?
                .run(&network)
                .await?;
            print!("{}", summary.render());
        }
        Command::Repoint {
            network,
            rpc,
            signer,
            to,
            dry_run,
            yes,
        } => {
            let cfg = NetworkConfig::load(&network)?;
            let rpc = RpcEndpoint::resolve(&cfg, rpc.rpc_url.as_deref())?;
            if dry_run {
                let repoint = Applier::read_only(&cfg, &rpc).await?.repoint(&to).await?;
                println!(
                    "Repoint on {}, chain {} at {}, a dry run:",
                    cfg.network.name,
                    cfg.network.chain_id,
                    rpc.describe()
                );
                print!("{}", repoint.render());
                return Ok(ExitCode::SUCCESS);
            }
            let spec = signer.unwrap_or_else(|| cfg.aws.kms_deployer.clone());
            let signer = SignerSource::from_spec(&spec)?;
            let repoint =
                Applier::connect(&cfg, &rpc, &signer, apply::Options::default())
                    .await?
                    .repoint(&to)
                    .await?;
            println!(
                "Repoint on {}, chain {} at {} via {}:",
                cfg.network.name,
                cfg.network.chain_id,
                rpc.describe(),
                signer.describe()
            );
            print!("{}", repoint.render());
            if !yes {
                confirm()?;
            }
            if let Repointed::Nothing { block } = repoint.send().await? {
                tracing::warn!(
                    block,
                    "nothing was sent: every proxy named ran its implementation at this \
                     block. After a newer upgrade the endpoint lags: run again"
                );
                return Ok(ExitCode::from(NOTHING_SENT));
            }
        }
        Command::Pay {
            network,
            rpc,
            signer,
            dry_run,
            yes,
        } => {
            let cfg = NetworkConfig::load(&network)?;
            let rpc = RpcEndpoint::resolve(&cfg, rpc.rpc_url.as_deref())?;
            let applier = if dry_run {
                Applier::read_only_deployer(&cfg, &rpc).await?
            } else {
                let spec = signer.unwrap_or_else(|| cfg.aws.kms_deployer.clone());
                let signer = SignerSource::from_spec(&spec)?;
                Applier::connect(&cfg, &rpc, &signer, apply::Options::default()).await?
            };
            let pay = applier.pay().await?;
            println!(
                "Payment on {}, chain {} at {}{}:",
                cfg.network.name,
                cfg.network.chain_id,
                rpc.describe(),
                if dry_run { ", a dry run" } else { "" }
            );
            print!("{}", pay.render());
            if pay.standing == Standing::NonceUsed {
                println!(
                    "The nonce is used, and this run paid nothing. The Safe's \
                     ExecutionSuccess with the hash above shows whether this payment \
                     used it."
                );
                return Ok(ExitCode::from(NOTHING_SENT));
            }
            if dry_run {
                return Ok(ExitCode::SUCCESS);
            }
            if !yes {
                confirm()?;
            }
            pay.send().await?;
        }
    }
    Ok(ExitCode::SUCCESS)
}
