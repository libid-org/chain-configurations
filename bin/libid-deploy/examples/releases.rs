//! Writes `releases.toml` from the published `libid-contracts` crates:
//! `cargo run --example releases -- <folder>`, where the folder holds each
//! crate unpacked as `libid-contracts-<version>`, from
//! `https://static.crates.io/crates/libid-contracts/libid-contracts-<version>.crate`.
//! It runs each implementation's creation code on an anvil and keeps the
//! hash of what that returns.

use std::{
    fs,
    path::{
        Path,
        PathBuf,
    },
};

use alloy::{
    network::TransactionBuilder,
    node_bindings::Anvil,
    primitives::{
        keccak256,
        Address,
        Bytes,
    },
    providers::{
        ext::AnvilApi,
        Provider,
        ProviderBuilder,
    },
    rpc::types::TransactionRequest,
    sol_types::SolConstructor,
};
use anyhow::{
    Context,
    Result,
};
use clap::Parser;
use libid_contracts::{
    bindings::referral::ReferralSplitterV2,
    Artifacts,
};
use libid_deploy::{
    apply::Upgrade,
    releases::{
        ReleasedCode,
        Releases,
    },
};

/// The oldest release a network's proxies run.
const OLDEST: Version = Version(0, 19, 0);

/// What stands in for the splitter's registry and escrow.
const REGISTRY: Address = Address::repeat_byte(0xa1);
const ESCROW: Address = Address::repeat_byte(0xa2);

/// Pushes the 20 bytes behind it.
const PUSH20: u8 = 0x73;
/// `PUSH0 MSTORE PUSH1 32 PUSH0 RETURN`: returns the word on the stack.
const MSTORE_AND_RETURN_WORD: [u8; 6] = [0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3];

#[derive(Parser)]
struct Cli {
    /// The folder with the unpacked crates.
    crates: PathBuf,
}

/// A release, in the order releases came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Version(u64, u64, u64);

impl Version {
    /// The version an unpacked crate's folder names, if it is such a folder.
    fn of(folder: &Path) -> Option<Self> {
        let version = folder
            .file_name()?
            .to_str()?
            .strip_prefix("libid-contracts-")?;
        let mut parts = version.split('.').map(|part| part.parse().ok());
        Some(Self(parts.next()??, parts.next()??, parts.next()??))
    }
}

/// The offsets of the 32-byte words that hold `value`, which are zeroed.
fn take_words(code: &mut [u8], value: Address) -> Vec<usize> {
    let word = value.into_word();
    let mut offsets = Vec::new();
    let mut from = 0;
    while let Some(at) = code[from..].windows(32).position(|w| w == word.as_slice()) {
        offsets.push(from + at);
        code[from + at..from + at + 32].fill(0);
        from += at + 32;
    }
    offsets
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut crates: Vec<(Version, PathBuf)> = fs::read_dir(Cli::parse().crates)?
        .map(|entry| Ok(entry?.path()))
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .filter_map(|path| Some((Version::of(&path)?, path)))
        .filter(|(version, _)| *version >= OLDEST)
        .collect();
    crates.sort();

    let anvil = Anvil::new().try_spawn()?;
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    // The splitter's constructor asks its escrow for the registry: this code
    // answers every call with it.
    let mut answers = vec![PUSH20];
    answers.extend(REGISTRY);
    answers.extend(MSTORE_AND_RETURN_WORD);
    provider.anvil_set_code(ESCROW, answers.into()).await?;
    let creator = anvil.addresses()[0];
    let created = creator.create(0);
    let mut table = Releases { code: Vec::new() };
    for value in Upgrade::VALUES {
        let contract = value.parse::<Upgrade>()?.contract();
        for (Version(major, minor, patch), path) in &crates {
            let artifacts = path.join("artifacts");
            // A release from before the contract carries none.
            if !artifacts.join(format!("{contract}.sol")).exists() {
                continue;
            }
            let mut creation =
                Artifacts::from_dir(artifacts).bytecode(contract)?.to_vec();
            if value.parse::<Upgrade>()? == Upgrade::ReferralSplitter {
                creation.extend(
                    ReferralSplitterV2::constructorCall {
                        registry: REGISTRY,
                        escrow: ESCROW,
                    }
                    .abi_encode(),
                );
            }
            let mut code = provider
                .call(
                    TransactionRequest::default()
                        .with_from(creator)
                        .with_deploy_code(Bytes::from(creation)),
                )
                .await
                .with_context(|| format!("{contract} of {}", path.display()))?
                .to_vec();
            let own = take_words(&mut code, created);
            let registry = take_words(&mut code, REGISTRY);
            let escrow = take_words(&mut code, ESCROW);
            let hash = keccak256(&code);
            let release = format!("{major}.{minor}.{patch}");
            match table
                .code
                .iter_mut()
                .find(|known| known.contract == contract && known.hash == hash)
            {
                Some(known) => known.releases.push(release),
                None => table.code.push(ReleasedCode {
                    contract: contract.to_string(),
                    releases: vec![release],
                    hash,
                    own,
                    registry,
                    escrow,
                }),
            }
        }
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("releases.toml");
    let head =
        "# Written by `cargo run --example releases`, which says how. Never by hand.\n\n";
    fs::write(path, format!("{head}{}", toml::to_string(&table)?))?;
    Ok(())
}
