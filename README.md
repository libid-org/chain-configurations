# chain-configurations

Desired-state configuration for the libid identity stack, one file per
network, plus the `libid-deploy` binary and the GitHub Actions that apply a
file to its chain with an AWS KMS signer.

The model is DECLARATIVE:

1. `networks/<name>.toml` declares what should exist on a chain — including
   **every address, pre-filled up front**. Canonical contracts live at
   CREATE3-deterministic addresses, so the file carries the full address
   table before the chain has anything on it; `validate` rejects a
   canonical key whose value is not exactly `predict_address(factory,
   name)`, naming the expected value.
2. Deployed-vs-not is determined from **chain state** (`eth_getCode` at the
   declared address / the factory's `deployedAt` record) — never from
   config emptiness.
3. `libid-deploy plan` compares the declarations with the chain, read-only:
   each component is "declared + present" (ok) or "declared + missing"
   (DEPLOY — apply would put it at exactly the declared address). A wrong
   declared address never gets that far: it fails validation at load.
   The line `network.evm` is WARN when the chain lacks an instruction or a
   precompile the contracts use, or refuses one the size or the gas that a
   proof needs, and names it: the code still deploys there, and fails at
   the first call that needs it.
4. `libid-deploy apply` deploys whatever the CHAIN lacks, re-sends the
   idempotent configuration, and performs explicitly requested upgrades.
   It **never rewrites the file** — after an apply the config is
   byte-identical, and there is no write-back PR. Integration tests can
   therefore use identical config data regardless of which chain (or how
   little of the stack) exists yet.

Contract bytecode is embedded in the binary through the
[`libID-contracts`](https://github.com/libid-org/libID-contracts) crate —
the core stack, the Platform Verifiers and the ceremony circuits' Honk
verifiers alike, compiled once upstream from the pinned sources. There is
no forge build, no bb and no artifact directory anywhere in this
repository. The platform tables come from `libid-identity` and
`libid-profiles`, generated from the same sources the contracts are, so
nothing here restates a value the chain also holds.

## The stack

Five UUPS proxies, in dependency order: the four `libid-contracts`' own
`script/Deploy.s.sol` deploys, in its order, and the handle escrow right
after the identity registry it resolves through:

1. **NotaryService** — the ONE place a notary attestation is
   authenticated. It derives the digest from the attested bytes itself and
   charges the Notary Fee. Deployed first so its proxy address can be
   wired into every consumer's `initialize`.
2. **CeremonyProofVerifier** — the Supported Version Set: which Platform
   Verifier answers for a `(platformId, verifierVersion)` pair. Without it
   the identity registry's `proofVerifier` reads zero and every resolver
   reverts.
3. **IdentityRegistry** — the identity registry, keyed by the SHA-256
   nodes the circuits prove and pointed at the Proof Verifier. Which
   platforms it knows is compiled in from the ceremony profiles.
4. **HandleEscrow** — value sent to a handle node before anyone holds it,
   claimed by the holder the registry binds the handle to. `initialize`
   takes the registry's address and refuses one whose `nodeKeyed()` is not
   true. No setter moves the escrow to another registry afterwards.
5. **GoogleJwtRoots** and **TelegramJwtRoots** — the signing keys the
   `google/v1` and `telegram/v1` Platform Verifiers trust, verified through
   the Notary Service like any other notarized session. Each deploys
   **EMPTY**: point a keeper at it, or every binding of its platform reverts
   `UntrustedModulus`.

Then two steps `Deploy.s.sol` does not have:

6. **A Honk verifier per ceremony circuit** — the bb-generated UltraHonk
   verifier each platform's proofs are checked under, deployed through the
   factory under a CREATE3 name carrying the pinned circuits release,
   unless the Platform Verifiers already use one with the same code.
7. **A Platform Verifier per platform** — `XPlatformVerifier`,
   `GitHubPlatformVerifier`, `GooglePlatformVerifier`,
   `TelegramPlatformVerifier` — deployed behind its own CREATE3 proxy,
   initialized with `(owner, notary, honkVerifier)` (Google and Telegram:
   their own JWT root list instead of a notary), and registered into the
   Supported Version Set with
   `CeremonyProofVerifier.setVerifier(platformId, 1, verifier)`. Until that
   registration lands, `acceptsBindings` is false for the platform and
   `bind` reverts `UnknownVersion`. Telegram launches only on a network
   whose file declares `telegram_platform_verifier` and
   `telegram_jwt_roots`, as every file here does: on a file without them
   apply deploys no Telegram verifier, root list or circuit verifier, and
   the registry accepts no Telegram binding.

Where a network declares one, the **referral splitter** deploys right after
the escrow. It is the fee receiver of a bind with or without a referral:
the registry's `bindWithFeeCall` pays it the service fee through
`onBindFee`. It takes exactly `fee` and reverts any other amount; with a
referral it delivers `share_bps` of the fee to the referrer's handle
through the escrow, and the rest goes to the treasury. Its owner is the
identity registry's owner when apply deploys it. A registry
implementation that predates `bindWithFeeCall` never pays it, so apply
refuses to deploy the splitter over one unless the same run upgrades the
registry (`--upgrade identity-registry`).

`contracts.referral_splitter` holds one of two splitters, told apart by
the CREATE3 name its address predicts:

| name | contract | deployed as |
|---|---|---|
| `libid.ReferralSplitter.2` | `ReferralSplitterV2`, which also takes a waived fee of one wei with no share | an `ERC1967Proxy` whose creation call runs `initialize` with the owner and `[referral_splitter]`, so no other caller can initialize it; the implementation takes the registry and the escrow as immutables. The name `plan --print-addresses` prints |
| `libid.ReferralSplitter` | `ReferralSplitter`, not a proxy | one contract whose constructor takes the registry, the escrow, the owner and `[referral_splitter]` |

A network moves to the upgradeable splitter by declaring its address:
apply deploys it beside the first one, which keeps its settings and the
shares it delivered and still takes the fee of a bind that pays it.

`apply --upgrade referral-splitter` replaces the implementation behind
`libid.ReferralSplitter.2` with one built on the declared registry and
escrow; its owner and settings survive. It is refused on a network that
declares the first splitter. The discounts its owner allows are not in
the network file: apply neither reads nor sets them.

## The ceremony contracts

### Where the bytecode comes from

Not from here. Each derivation runs once, in the repository that owns its
tool: [`libID-circuits`](https://github.com/libid-org/libID-circuits) runs
`bb` and publishes each circuit's generated verifier in its release
tarball, `libid-contracts` vendors that Solidity from the release it pins
(by sha256 literal, downloaded in its CI, never committed), compiles it
beside the Platform Verifiers under one `foundry.toml`, and embeds the
artifacts in the crate. This repository deploys them. The three `libid-*`
pins in `bin/libid-deploy/Cargo.toml` are the one place every artifact
moves from — the circuits release the Honk verifiers derive from included
— and a bump touches two other files: `Cargo.lock`, and
`bin/libid-deploy/releases.toml`, which gains the release's code hashes.

The circuits release the embedded verifiers came from is read back out of
the crate (`libid_contracts::circuits::version`) and becomes part of each
verifier's factory name below, so the name follows the pin and cannot be
restated. The crate's bindings are `sol!` over the compiled ABIs, so they
cannot drift from the artifacts.

### How the circuit verifier is wired

Each Platform Verifier implementation compiles in the runtime code hash of
its circuit's verifier (`circuitCodehash()`): `initialize`, `setTrustRoots`
and `verify` revert `WrongCircuit` for any other code. A bb verifier embeds
its verification key as code constants and exposes no getter, so the code
hash is the only handle on which circuit a deployed verifier answers for.

Apply deploys the verifier and checks its on-chain code hash against the
vendored one (`circuit_codehash_at`) before wiring it. There are three
circuits for four platforms: `oidc-google` proves the Google JWT,
`oidc-telegram` the Telegram one, and `bearer-link` ties a token exchange
to an identity for X and GitHub alike, because their statements are
byte-identical — so both TLSNotary platforms pin one deployed verifier.

A Platform Verifier whose verifier holds the vendored code keeps it,
under whatever name it was deployed, so a circuits release that rebuilds
the same verifiers deploys and rotates nothing. Otherwise the verifier
deploys through the factory under `libid.circuits.<circuit>.<version>`,
and a second run finds code at that address and sends nothing. A
circuits release with new code is a new name and a new address, and a new
Platform Verifier implementation that pins its hash: apply rotates onto it
only with `--upgrade <platform>-platform-verifier` in the same run, then
sends `setTrustRoots`. The proxy and its registration do not move.

Each verifier is bb's optimized template, one contract that links
nothing: a fresh chain pays for two verifiers, and a verifier's code hash —
the one the Platform Verifiers pin — is the same on every chain.

Both verifiers are under 17 KiB of runtime code, under the EIP-170 limit of
24576; the anvil tests run the default code-size limit, so their passing is
the proof.

## Factory-first deterministic addresses

Every top-level (entry) contract deploys THROUGH the deterministic
`LibidFactory` via CREATE3, with `salt = keccak256(name)` for a fixed
canonical name. The factory itself lives at one address on every EVM
network its deployer deploys to (via the keyless Arachnid CREATE2 deployer,
with init code whose only varying input is `accounts.deployer`, the genesis
admin), so **each entry address is a pure function of the deployer and the
name** — computable before anything is deployed:

```sh
cargo run -- plan --network networks/eden-testnet.toml --print-addresses
```

One deployer key per environment: testnet's lives in the libid-testnet AWS
account and serves eden-testnet, Sepolia and Arbitrum Sepolia, mainnet's in
libid-mainnet, so the two environments have different tables. The authoritative name table
(`bin/libid-deploy/src/names.rs`). Renaming an entry = a NEW address,
forever, on every network — names are frozen. The testnet table, deployer
`0xdaeb247f5a90c53f2d7a80a81f6cb6acb0d8b907`:

| Config key | Canonical name | Address (testnet) |
|---|---|---|
| `contracts.factory` | — (CREATE2, frozen init code) | `0x5294f6c0f1f086f70c9b510ba7990085d5976281` |
| `contracts.notary_service` | `libid.NotaryService` | `0xfcf39134654e3542b956ee6e315ca650e6ba3b8c` |
| `contracts.ceremony_proof_verifier` | `libid.CeremonyProofVerifier.2` | `0x6e4585c4f1ac48a20f49bb61163c466dc4f35004` |
| `contracts.identity_registry` | `libid.IdentityRegistry.2` | `0x58ac0cd5ec19c850a75d6183b3c3b2de692fb20d` |
| `contracts.handle_escrow` | `libid.HandleEscrow.4` | `0xe7eb0c675b757c12b1312df652242b863624bfab` |
| `contracts.google_jwt_roots` | `libid.GoogleJwtRoots` | `0x4d9c43d4cf161452b7f66415fa492f4fc42ea583` |
| `contracts.x_platform_verifier` | `libid.XPlatformVerifier.2` | `0x655be95a91a26b4ade476a8992ee25c98bb774a6` |
| `contracts.github_platform_verifier` | `libid.GitHubPlatformVerifier.2` | `0x13cdf6d5666a42e0eb586809f46ce10e469d11f7` |
| `contracts.google_platform_verifier` | `libid.GooglePlatformVerifier.2` | `0x355143c93a645ae914b1315eb1b580072207e0f2` |
| `contracts.telegram_jwt_roots` | `libid.TelegramJwtRoots` | `0x698c698779b69c686a6ad39cf6cc8e96cb4866ad` |
| `contracts.telegram_platform_verifier` | `libid.TelegramPlatformVerifier` | `0x52f9e6927254f6247c81cebcde09bd499490210a` |

The mainnet table, deployer `0x7e00d33b5c571ca2b2879309c4846ddd80f4128e`
(Ethereum, Arbitrum One, Base, BNB Smart Chain, Eden, Avalanche C-Chain, OP Mainnet,
Monad, Arc and Polygon PoS,
`networks/{ethereum,arbitrum,base,bsc,eden,avalanche,optimism,monad,arc,polygon}.toml`):

| Config key | Address (mainnet) |
|---|---|
| `contracts.factory` | `0x4ab4177683b8c3f40c487f9e765f77f0c5f5a023` |
| `contracts.notary_service` | `0x4f624a90ae152e524b12258ce6aa9df6ed70ddfb` |
| `contracts.ceremony_proof_verifier` | `0xcfee504d5a290d72c52b9ffd61d54444d727233b` |
| `contracts.identity_registry` | `0xf39343febda25caa8c3861954e33f8a0189d4fda` |
| `contracts.handle_escrow` | `0xf2731ab2c9451a9191e0ef64d7fd5352068eb1b5` |
| `contracts.google_jwt_roots` | `0xa2c959b2940bdb8f97af52401c1603000a3aa46b` |
| `contracts.x_platform_verifier` | `0xe9b6d548a070fcaa5b43344c0b495d982aaa9fc4` |
| `contracts.github_platform_verifier` | `0x4f6d4a3486a00b260a1dd91f9dde6f333de6861f` |
| `contracts.google_platform_verifier` | `0x731f3943879ccf40a21a7b84e9b7ec01776cb9cc` |
| `contracts.telegram_jwt_roots` | `0x0fb0995d80d91c7d529ccacee0e8c9b68645e714` |
| `contracts.telegram_platform_verifier` | `0xccfe178d593d8dd04920c36763ac7cc69999b9d4` |

The circuit verifiers go through the same factory but are not in that
table and not in any network file: their names carry the circuits release
`libid-contracts` vendors, so a release with new code moves them. The
verifiers in use are `libid-circuits` 0.7.1's, under its names;
`libid-circuits` 0.8.0 builds the same code, so they stay:

| Component | Name | Address (testnet) |
|---|---|---|
| `circuits.bearer-link` | `libid.circuits.bearer-link.0.7.1` | `0x90aefe0648a496183c18bef07245c5ed253bee2c` |
| `circuits.oidc-google` | `libid.circuits.oidc-google.0.7.1` | `0x787117a19f0bb1df86be05094a749c47d2bd1633` |

On mainnet they are `0xae0674895f5a8a63d2fa94a9e50f41152b9de50b` and
`0xaa3e32ccd6bb0c497bf203deb3608eb986d3b571`.

The pinned circuits release puts `circuits.oidc-telegram` under
`libid.circuits.oidc-telegram.0.9.0`: at
`0x4a66bef7ee5f0de3cb5e342342b9c2ffe6ada1fb` on testnet, where it is
deployed, and `0xd915ed9098a59dc3b1fa739733fa5f93406027e8` on mainnet,
where each network deploys it on its next apply.

`plan --print-addresses` prints the canonical table and the addresses the
pinned circuits release names, where a verifier deploys when no Platform
Verifier uses one with its code.

Implementations stay plain CREATE deploys: their addresses are referenced
by a proxy slot, not canonical, and upgrades replace them **without moving
any entry address**.

How apply gets there, in order:

1. **Onboarding gate.** The keyless CREATE2 deployer
   (`0x4e59b4…956C`) must exist or be installable via its presigned
   pre-EIP-155 transaction (apply funds the one-time signer with exactly
   0.01 native and broadcasts it, only under `--fund`: without it apply
   refuses such a chain before sending anything). There is deliberately no fallback: a
   chain that rejects the transaction (EIP-155-only) or ships different
   CREATE2 semantics **cannot host the stack** and apply hard-errors.
2. **Factory.** `FactoryGenesis::ensure` deploys the LibidFactory
   implementation and proxy at their CREATE2 addresses, the proxy's init
   code carrying `accounts.deployer` as the genesis admin (idempotent).
3. **Canary.** The factory must sit at exactly its predicted address; any
   mismatch means the chain derives CREATE2 addresses non-standardly
   (zkSync-Era-style) and apply aborts before sending anything else.
4. **Ownership.** `factory.deploy` is owner-gated (Ownable2Step) and the
   genesis owner is `accounts.deployer`, so apply refuses any signer but
   that key, on every chain, anvil included. A factory that an earlier
   apply handed to a different `owner` has to be handed back before new
   names can deploy.
5. **CREATE3 deploys.** Every entry contract goes through
   `factory.deploy(name, creationCode)` and is verified to land on
   `predict_address(factory, name)`.

## Config schema

Every value in a network file is public: addresses, accounts, the fee,
and `rpc_url`, a public endpoint with no key that a plan reads through.
An apply's endpoint is the `RPC_URL` secret of the network's GitHub
environment, or `--rpc-url` on a host. The other secret in the flow is the
KMS key, which never leaves AWS.

| Section | Kind | Contents |
|---|---|---|
| `[network]` | input | `name`, `chain_id` (apply refuses a mismatch, whichever endpoint answers); `rpc_url`, the endpoint read when no `--rpc-url` is given: a real network's file names a public one with no key, which a plan reads through, and the apply job overrides it with its environment's `RPC_URL` secret; `local-dev` names its compose service; `max_fee_per_gas`, a wei string: apply refuses to send a signed transaction whose `maxFeePerGas`, or legacy `gasPrice`, is above it, whatever the endpoint quotes, so no send pays more per gas than the cap (the CREATE2 deployer's presigned install keeps its fixed 100 gwei, paid from the fixed transfer to its keyless signer), and on OP Stack chains (base, optimism) each transaction's L1 data fee comes on top, unbounded by it ([Fee cap](#fee-cap)) |
| `[aws]` | input | `region`, `kms_deployer` (key id / `alias/...` / ARN; the default signer) |
| `[accounts]` | input | `notary` (the notary **signer** — see below), `retired_notaries` (notary signers no longer trusted; optional), `owner` (the operational owner the factory ends up with; empty = the deployer) — addresses of **keys**, not contracts |
| `[notary_service]` | input | `fee_wei` — what one attestation verification costs, as a decimal string; `fee_recipient` — where `sweep` sends the accrued fees (optional) |
| `[contracts]` | declared | `factory`, `notary_service`, `ceremony_proof_verifier`, `identity_registry`, `handle_escrow`, `google_jwt_roots`, `x_platform_verifier`, `github_platform_verifier`, `google_platform_verifier` — always present, pre-filled with the canonical table, validated against the prediction; `telegram_jwt_roots` and `telegram_platform_verifier` — both or neither, on a network that launches Telegram, validated the same way; `referral_splitter` — on a network that has one, validated the same way |
| `[referral_splitter]` | input | with `contracts.referral_splitter` and only with it: `share_bps` (0 to 10 000), `fee_wei` (a decimal string above zero, and above one for `libid.ReferralSplitter.2`, where one wei is the waived fee: what every bind through the splitter pays, referral or not; the splitter reverts any other amount, and the site reads it from the splitter) and `treasury`. The deploy sets all three; apply sends each setter whose value differs on-chain while the deployer owns the splitter, and otherwise reports the calls its owner signs |
| `[safes.<name>]` | input + declared | `owners`, `threshold` — what the Safe ends up with; `address` — pre-filled with the address the name predicts, validated against it |
| `[erc4337]` | input | `entry_point = "0.9"` — the ERC-4337 EntryPoint the network holds, at Ethereum's address. See [ERC-4337 EntryPoint](#erc-4337-entrypoint) |
| `[funding.<name>]` | input | on a chain the [funded table](#top-ups) lists: `address` — what `apply --fund` tops up from the deployer, never the deployer itself nor a contract or Safe the file declares; `top_up_to_wei` — the balance it tops up to, a decimal string above zero; the targets together stay within the chain's cap. See [Top-ups](#top-ups) |
| `[payment]` | input | what the `registry_fees` Safe pays the network's refund payer: `refund_payer` — validated to equal the one address the release names for the chain; `amount_wei` — a decimal string above zero; `safe_nonce` — the Safe's nonce the payment uses; `deployer_adds_up_to_wei` — the most the deployer adds where the Safe holds less, a decimal string, nothing when absent. Only `pay` sends it. See [Paying the refund payer](#paying-the-refund-payer) |

### Fee cap

`max_fee_per_gas` is held against the fee apply's provider fills: alloy's
estimator fills `maxFeePerGas` as 2 × the latest base fee + the priority fee
(the median of the nonzero 20th-percentile rewards over the 10 blocks before).
Each network's cap except ethereum's is at least twice that fill's peak over
30 days of blocks, read with `eth_feeHistory` or, where an endpoint serves no old history, with
hourly block headers plus the latest 1024 blocks' rewards. A run's gas fees
are at most its gas × the cap; a fresh apply of the whole stack uses about
43.0M gas. On OP Stack chains (base, optimism) each transaction also
pays an L1 data fee, set by the node from L1 and not bounded by the cap.

Ethereum's cap, 200 gwei, is below its 30-day peak fill of 212.57 gwei. So
an ethereum send is refused while the base fee is above (200 - 0.045) / 2 =
99.98 gwei, about 100. The run then exits non-zero with nothing sent for
that transaction, and is re-run when fees are lower.

| Network | 30-day peak fill (gwei) | `max_fee_per_gas` (gwei) |
|---|---|---|
| ethereum | 212.57 | 200 |
| arbitrum | 0.129 | 1 |
| base | 1.893 | 5 |
| bsc | 0.05 | 1 |
| eden | 1.0 | 2 |
| avalanche | 70.11 | 200 |
| optimism | 0.120 | 1 |
| monad | 333.26 | 1000 |
| arc | 70.0 (3.9 days kept by its endpoint) | 200 |
| polygon | 1546.58 | 5000 |
| eden-testnet | 0 | 1 |
| sepolia | 0.129 | 1 |
| arbitrum-sepolia | 0.044 | 1 |

A send above the cap fails the run with nothing sent; raise the cap in the
network file when a chain's fees move past it.

The circuit verifiers are not in the file. They are a property of the
binary's contracts pin — which carries the circuits release — not of a
network: a chain keeps the verifiers its Platform Verifiers use while their
code matches the pin, and a new one's address derives from the pin the same
way the canonical table derives from its names.

The `[accounts].owner` flow: the factory's genesis owner is
`accounts.deployer`, the apply signer. `apply` needs factory ownership only
while it has names left to `factory.deploy`; at the end of every run it
converges ownership onto `owner`. Empty `owner` = the deployer, exact. A
different `owner` makes apply INITIATE the Ownable2Step handover (that key
must `acceptOwnership` itself); on a dev chain (anvil/hardhat, detected via
`web3_clientVersion`) apply completes the handover by impersonation, so a
local stack ends fully owned by the declared operational owner.

The notary split:

- `accounts.notary` is the notary **signer** — the identity whose
  attestations the stack accepts. `contracts.notary_service` is the Notary
  Service **contract** (a UUPS proxy) that holds the trusted key set; every
  other contract takes the proxy address at initialize and verifies
  through it.
- On a fresh deploy the Notary Service deploys **first**
  (`initialize(owner = deployer, notary = accounts.notary, fee =
  notary_service.fee_wei)`) and its proxy is wired into everything else.
- `apply` takes each key of `accounts.retired_notaries` that is still trusted
  out of the set, then adds `accounts.notary` when it is missing, and reads
  each change back. On a deployed service this comes before every other
  step, except that an `--upgrade notary-service` runs first. A second run
  sends nothing.
- The retired list wins: a key in it is never added, also when it still
  stands in `accounts.notary`. The service then trusts no declared key, and
  sign-ins with X and GitHub stop until the file names a new one. Those with
  Google and Telegram stop later: when their key lists run out, within 30
  days, or when the issuer changes its keys. A key listed twice and the zero
  address are refused before anything is sent.
- A planned change has two steps, because statements the old key signed stay
  valid for an hour and fail once their key is out: put the new key in
  `accounts.notary` and apply; an hour after the new key took over, list the
  old one in `accounts.retired_notaries` and apply again. A key that must go
  is retired at once; name a new key as soon as there is one, and then have
  the key lists of Google and Telegram read anew.
- A file with `retired_notaries` needs `libid-deploy` v0.28.0 or later; an
  older one refuses the file and sends nothing.
- `plan` shows whether the declared signer is trusted and whether each
  retired one still is. The service lists no keys, so a trusted key the file
  does not name is not seen.

Declared-address semantics:

- Every canonical key is **always present and pre-filled** with the
  canonical table; `validate` errors on a value that does not equal
  `predict_address(factory, name)` (naming the expected value) and on an
  empty canonical key. Presence on-chain is checked via `eth_getCode` at
  plan/apply time; `apply` deploys whatever the CHAIN lacks and never
  touches the file.
- The **fresh-deploy guard keys on chain state**: `--confirm-fresh-deploy`
  is required exactly when the FACTORY has no code on-chain (a virgin
  network — that first apply publishes the entire declared stack). With
  the factory present, apply converges incrementally without the flag.
- After registration apply reads `acceptsBindings` for every platform and
  fails if the registry still refuses one.

## The agent link's fee bound

An agent links an X or GitHub account with one `bindWithFeeCall`, worth
the splitter's `fee_wei` plus two attestations at the Notary Service's
`fee_wei`. The handles.link agent skill names a `MAX` per chain
(https://handles.link/SKILL.md for the mainnets,
https://testnet.handles.link/SKILL.md for the testnets), and an agent that
meets a bind worth more stops and asks its human first. So on every network
the skill lists:

```text
MAX >= referral_splitter.fee_wei + 2 * notary_service.fee_wei
```

The skill rounds that sum up to two significant digits, so the room left
for a raise can be under one percent. Past `MAX`, every X and GitHub agent
link on the chain stops at its human, so the handles.link release that
raises `MAX` goes live before the apply that raises the fee. A Google or
Telegram binding carries no attestation and stays within the bound. The
bound is checked by hand against the live skill before a raise.

## Safe multisigs

Each `[safes.<name>]` table is a Safe multisig at an address that depends
only on `accounts.deployer` and the name, the same on every EVM chain that
deployer deploys to. Apply creates it through the canonical Safe v1.4.1
contracts, which `plan` checks by code hash and apply requires:

| Contract | Address |
|---|---|
| `SafeProxyFactory` | `0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67` |
| `SafeL2` (the singleton) | `0x29fcB43b46531BcA003ddC8FCB67FFE91900C762` |
| `CompatibilityFallbackHandler` | `0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99` |
| `MultiSendCallOnly` | `0x9641d764fc13c8B624c04430C7356C1C7C8102e2` |

A dev chain (anvil or hardhat) has no Safe deployment: there apply first
installs each missing contract at its address with the code Ethereum holds
(`bin/libid-deploy/safe-1.4.1/`), and `plan` shows it as DEPLOY. Anywhere
else, and wherever other code sits at one of these addresses, apply refuses
every declared Safe.

1. **Create.** `createProxyWithNonce` on the `SafeL2` singleton, with
   `setup(owners = [deployer], threshold = 1, fallback handler)` and salt
   nonce `keccak256("libid.safes.<name>")`. Renaming a table is a new
   address.
2. **Hand over.** While the deployer is an owner and the threshold is 1,
   apply sends one Safe transaction, signed by the deployer: a
   `MultiSendCallOnly` batch of `addOwnerWithThreshold`, `removeOwner` and
   `changeThreshold` that sets exactly `owners` and `threshold`. The
   deployer stays only if `owners` lists it.
3. **Owners hold it.** Once the deployer cannot sign alone, apply sends
   nothing to the Safe. `plan` reports a differing owner set and prints
   the calls, each from the Safe to itself, for its owners to sign in the
   Safe app.

`plan --print-addresses` prints each declared Safe's address.

## ERC-4337 EntryPoint

A network with `[erc4337] entry_point = "0.9"` holds EntryPoint v0.9 at
Ethereum's address, `0x433709009B8330FDa32311DF1C2AFA402eD8D009`, with its
SenderCreator at `0x0A630a99Df908A81115A3022927Be82f9299987e`. The address
follows from the keyless CREATE2 deployer, v0.9's salt and its init code
(`bin/libid-deploy/entrypoint-0.9/`), which apply refuses unless it hashes
to the pin in `src/entry_point.rs`.

`plan` shows `erc4337.entry_point` as DEPLOY while the address holds no
code. Apply then sends salt ++ init code to the CREATE2 deployer, about
5.2M gas, and requires code at both addresses. Code already there is the
same contract, whoever sent it, and apply sends nothing.

## Top-ups

Each `[funding.<name>]` table names an address the deployer keeps funded,
such as the wallet the e2e tests bind from on a testnet, or the keeper's
signer on a mainnet:

```toml
[funding.e2e]
address = "0x..."
top_up_to_wei = "740000000000000000"
```

`apply --fund` sends `top_up_to_wei` minus the address's balance when the
balance is below `top_up_to_wei`, and nothing otherwise: one run sends at
most `top_up_to_wei`, and a rerun sends nothing more. Apply checks the
receipt and reads the balance again; a balance still below the target
after the top-up is logged, not refused, since the address may spend in
the same block. When the endpoint loses the answer to a send, the run
ends with an error and the next run reads the balance anew: no
transaction is sent a second time. The balance and the deployer's nonce
are read at one block, so of two runs that both find the balance too low
only one can pay: the chain refuses the other's nonce, and that run ends
with an error. The top-ups run last, after the Safes, so a run that
fails earlier sends none.

`--fund` runs a full apply: run `plan` first and fund only when it shows
nothing but `funding.*` lines.

Without `--fund` apply sends no top-up, and its summary lists each address
below its target with the amount `--fund` would send. `--fund` also pays
the keyless CREATE2 deployer's install on a chain without it, so a fresh
apply there takes both `--confirm-fresh-deploy` and `--fund`, `[funding]`
or not. `--fund` on a file without `[funding]`, on a chain that has the
deployer, is refused before anything is sent. `plan` prints one
line per entry: `ok` at or above the target, `configure` with the amount
`apply --fund` sends below it.

`validate` refuses `[funding]` on any chain but those in the table in
`bin/libid-deploy/src/funding.rs`, and targets whose sum exceeds that
chain's cap, the most one run sends on the chain. A testnet's cap is a
week of the e2e tests' binds, and any key may be funded there. A mainnet's
cap is its keeper's target, and only the keeper's signer
`0x6965e70034491cbabddc269ffb93903999edbf3f` may be funded there, so a
larger top-up or another recipient on a mainnet takes a code change and a
release:

| Chain | Chain id | Cap | Recipient |
|---|---|---|---|
| Sepolia | 11155111 | 0.74 ETH | any |
| Arbitrum Sepolia | 421614 | 0.056 ETH | any |
| eden-testnet | 3735928814 | 0.045 TIA | any |
| local-dev's anvil | 31337 | 10 ETH | any |
| Avalanche | 43114 | 1.5 AVAX | keeper |
| OP Mainnet | 10 | 0.005 ETH | keeper |
| Monad | 143 | 1,000 MON | keeper |
| Arc | 5042 | 10 USDC (native balance, 18 decimals) | keeper |
| Polygon | 137 | 130 POL | keeper |
| Ethereum | 1 | 0.01 ETH | keeper |
| Arbitrum One | 42161 | 0.0045 ETH | keeper |
| Base | 8453 | 0.003 ETH | keeper |
| BNB Smart Chain | 56 | 0.013 BNB | keeper |
| Eden | 714 | 11.5 TIA | keeper |

Entry names are lowercase letters, digits and '_', like Safe names.

## Paying the refund payer

`[payment]` names one payment of the native coin from the `registry_fees`
Safe to the key that sends refunds:

```toml
[payment]
refund_payer = "0x9f5b8e430ee8b68b4741071c740b5b983cc3aefd"
amount_wei = "124000000000000000"
safe_nonce = 1
# deployer_adds_up_to_wei = "0"
```

```sh
cargo run -- pay --network networks/ethereum.toml --dry-run
```

`pay` sends it, in one `execTransaction` of the Safe and nothing else; `apply`
never does. `src/payment.rs` holds the one receiver of each chain, so another
takes a release.

- **Once.** The deployer signs the hash of the Safe transaction: chain, Safe,
  receiver, amount and `safe_nonce`, as a plain call without data, with no gas
  refund. The Safe takes a nonce once, so the same payment cannot land twice,
  whoever sends it. A failed transfer reverts everything, the nonce included.
- **The deployer's part.** Where the Safe holds less than `amount_wei`, the
  deployer sends what is missing with the same transaction, up to
  `deployer_adds_up_to_wei`. `pay` computes it from the Safe's balance, so
  fees that arrive before the run lower it.
- **What it refuses,** before it signs: a `safe_nonce` above the Safe's next, a
  Safe the signer cannot sign for alone, a part above its maximum, and a
  deployer that cannot cover its part.
- **After the payment** the table may stay. A run whose nonce is used sends
  nothing and ends with exit code 3, and `plan` shows the line as `ok`. The
  used nonce may be another transaction's, an owner change for one: the Safe's
  `ExecutionSuccess` with the printed hash shows the payment.
- **Another payment** names the next `safe_nonce`. Once sent, a signature is
  valid until its nonce is used, also after a run that failed. To change a
  payment that was sent and did not land, first use its nonce up.

`--dry-run` runs the same checks as the file's deployer, without a signer,
prints every field, the balances and the hash, and ends with the exit code the
payment would refuse with.

## Running locally

```sh
# parse + sanity checks (add --check-rpc to also probe the endpoint)
cargo run -- validate --network networks/eden-testnet.toml

# read-only diff against the chain; --json for machine output. The plan
# leads with the onboarding gate (CREATE2 deployer + factory) and quotes
# the predicted CREATE3 address of everything missing — even on an empty
# chain. --print-addresses prints the canonical table offline and exits.
cargo run -- plan --network networks/eden-testnet.toml

# converge; the signer defaults to aws.kms_deployer (needs ambient AWS
# credentials), or pass a local key for anvil rehearsal
cargo run -- apply --network networks/eden-testnet.toml \
  --signer <64-hex-key-or-kms-id> [--upgrade identity-registry] [--yes] \
  [--confirm-fresh-deploy] [--fund]
```

The `--signer` spec is classified by shape: 64 hex chars is a local private
key, anything else goes to AWS KMS (region/credentials from the ambient AWS
environment). An all-hex value of the wrong length is rejected as a mangled
key rather than shipped to AWS.

Every command that contacts a chain takes `--rpc-url <URL>`, which wins
outright over the file's `rpc_url`. A real network's file names a public
endpoint with no key, which a plan reads through; an apply passes a
provider's endpoint, which carries a key, as `--rpc-url`. `local-dev`
names its compose service, and a caller somewhere else passes the flag. Only the transport moves: the
declared chain id is still enforced against whatever answers, every
address is still the file's, and the file is still never rewritten. A
value that does not parse or does not answer is an error, never a
fallback; a file without an endpoint and no flag is an error naming both.
`validate` contacts the chain only under `--check-rpc`, so without it a
file needs no endpoint. `plan --print-addresses` is offline and rejects the
flag.

In the apply workflow the flag is the `RPC_URL` secret of the network's
GitHub environment, passed on every call; a network whose environment
lacks it fails before anything is read. Everything written about an
endpoint — the plan's first line, the apply log, a prompt — names it by
origin alone, scheme, host and port, so the key reaches no step summary.

Upgrade components: `notary-service`, `proof-verifier`, `identity-registry`,
`handle-escrow`, `google-jwt-roots`, `telegram-jwt-roots`,
`x-platform-verifier`, `github-platform-verifier`, `google-platform-verifier`,
`telegram-platform-verifier`, `referral-splitter`; an upgrade of a contract the network does
not declare is refused before anything is sent. Each is a UUPS
`upgradeToAndCall`: the entry address, its storage and its owner all
survive, so an upgrade never moves a canonical address and never disturbs
a registration. Each upgrade runs inside its component's own step, before
apply reads or wires that component: a proxy whose running implementation
predates a getter the wiring reads (`plan` flags it as `WARN ... read
failed`) converges in the same `apply --upgrade` run instead of aborting
at the read. A network gaining the referral splitter upgrades the identity
registry in the same run: `plan` shows `identity_registry.fee_call` as WARN
until it does, and apply refuses the splitter without `--upgrade
identity-registry`.

### Pointing a proxy to code that already stands

`apply --upgrade` deploys an implementation. `repoint` deploys nothing: it
points each named proxy to an implementation that is on the chain, in one
transaction each and in the order they are named.

```sh
cargo run -- repoint --network networks/eden-testnet.toml \
  --to handle-escrow=0x<implementation>,x-platform-verifier=0x<implementation>
```

Before the first transaction it checks every one, and refuses the whole run
for one that fails: the file declares the component, its address is a proxy
that the signer owns, the code at the new address is that contract's from a
published `libid-contracts` release from 0.19.0 on, byte for byte, built for
that address and, for the splitter, for this network's registry and escrow, and
the proxy takes the move in a simulated call. It then prints each proxy with its implementation, the new one and the releases
that carry it, and asks for a `yes`. After each transaction it reads the
implementation back and compares the proxy's settings with the block before;
at a difference, or a revert of a getter that every release has, it stops. A
proxy that runs its implementation already gets no transaction, so a run that
broke off is started again as it was.

A run with nothing to send ends with exit code 3: right after an upgrade, an
endpoint that lags still shows the old code, so check the proxy and run again.
A transaction without a receipt after five minutes ends the run and may still
land. Do one run at a time for a network: a proxy that moved since the checks
stops the run, but two runs that send at once share the signer's nonces.

It compares no storage layouts, and does not know which implementations the
proxy ran: name only one that it ran before. `--dry-run` runs the same checks
as the file's owner, or its deployer where it declares none, without a signer, prints what would be sent and ends
there.

`bin/libid-deploy/releases.toml` holds the hash of each release's code. A bump
of `libid-contracts` adds that release to it: `cargo run --example releases`
writes it from the published crates.

For anvil rehearsal the local dev config names anvil #0 as `deployer` and
`owner` alike, so the local signer owns the factory from genesis and no
handover happens. A rehearsal of a handover sets a different `owner`:
apply initiates it and, on anvil, completes it by impersonation.

## How the Apply action works

`.github/workflows/apply.yml`, manual only (`workflow_dispatch`):

1. Inputs: `network` (choice), `mode` (`plan` default / `apply`), `upgrade`
   (comma list), `repoint` (comma list of `<component>=<implementation>`:
   the run points these proxies to code that already stands, and applies
   nothing), `pay` (the run sends the file's `[payment]` and applies nothing),
   `confirm_fresh_deploy`, `fund` (passes `--fund`: tops up
   each `[funding.<name>]` address on a funded chain), `source`
   (`release` downloads the binary of the tag named in `release`; `branch`,
   for a plan alone, builds with cargo), `release` (with `release`: the tag, such as
   `v0.23.0`), `contracts_ref` (with `branch`: a commit on libid-contracts main
   whose artifacts are built and vendored in the run, patched in for the
   crates.io crate).
2. A `guard` job with no environment checks the inputs before any approval
   or AWS credential. `mode: apply` runs only from main and only a release,
   on every network, the testnets too: `.github/may-apply.sh` refuses
   `source: branch` and `contracts_ref`, here and once more in the `apply`
   job. A plan takes both on a network whose `aws.kms_deployer` is
   `alias/libid-testnet-deployer`; how a branch's apply is tried is in
   [Trying a branch](#trying-a-branch).
   In both modes it refuses a `repoint` that is no such list or comes with
   `upgrade`, `confirm_fresh_deploy` or `fund`, and a `pay` that comes with any
   of these.
   `source: release` needs a `release` tag that exists. The guard reads
   the Linux asset's sha256 from the release and shows it in the step
   summary before the approval; the apply job refuses a download with any
   other sha256, or a binary whose `--version` differs from the tag. On
   every network the guard also requires the tag's commit on main and runs
   `gh attestation verify` on the asset, refusing it unless `release.yml`
   attested it from a commit on main at the tag.
3. A `plan` job, always, with no environment, no AWS role and no secret:
   it validates the file against the chain id its public `rpc_url` reports
   and runs `plan` through that endpoint, so a dispatch from any branch can
   plan any network. With `repoint` it also runs `repoint --dry-run`, which
   shows what the apply job would send; with `pay`, `pay --dry-run`, which
   fails the run where the payment cannot go out. All render into the step
   summary.
4. With `mode: apply`, an `apply` job in the network's
   environment assumes `AWS_DEPLOYER_ROLE_ARN` via GitHub OIDC in the region
   parsed from the network file; the role trusts this workflow on main
   alone.
5. KMS preflight before any transaction: `describe-key` must report an
   enabled `ECC_SECG_P256K1`/`SIGN_VERIFY` key, the address derived from
   `get-public-key` via `cast keccak` must equal `accounts.deployer`, the
   address the plan read, and its balance must be nonzero. Then `apply`,
   `repoint` or `pay`, runs through the environment's `RPC_URL` secret and renders into the
   step summary.
6. There is **no write-back and no PR step**: the file already declares
   every canonical address, so an apply discovers nothing to record — a
   post-apply check fails the job if the working tree changed at all. The
   permissions are read-only on repo contents accordingly.

One apply per network at a time (`concurrency`, no cancel-in-progress:
a half-applied upgrade is worse than a queued one). The apply job runs in
the GitHub **environment named after the network**, so production networks
can demand reviewers.

## Local development chain

`networks/local-dev.toml` is the stack on a throwaway anvil: chain 31337,
anvil account #0 as deployer and operational owner, anvil account #1 as the
notary signer, and a **non-zero** Notary Fee — a local stack that meters at
no charge lets a client attaching the wrong value pass, and `WrongValue` is
then first seen where it costs something. The deployer spec in the file is
anvil's own published test key: `--signer` specs are classified by shape,
so 64 hex characters is a local key and no AWS call happens. It declares the
upgradeable referral splitter, paying the `registry_fees` Safe and charging
a fee of 0.0037; apply installs the Safe contracts on the anvil and creates the
Safe.

Its `rpc_url` is the compose service name, `http://anvil:8545`, which only
resolves inside that network. From anywhere else — the host, a CI job that
started `anvil --host 127.0.0.1 --port 8545` — the file is consumed as it
is and `--rpc-url` names the endpoint:

```sh
# inside the compose network
docker compose up -d anvil
libid-deploy apply --network networks/local-dev.toml --yes \
  --confirm-fresh-deploy

# from the host, or a CI runner with a bare anvil
anvil --host 127.0.0.1 --port 8545 &
libid-deploy apply --network networks/local-dev.toml \
  --rpc-url http://127.0.0.1:8545 --yes --confirm-fresh-deploy
```

Integration tests apply the committed file, unmodified, against a real
anvil through `--rpc-url`, so it cannot rot into something that only
parses, and prove the flag moves nothing but the transport: the same
addresses land, the file's chain id is enforced against the override, and
an override that does not answer fails instead of falling back to the file.

## Trying a branch

No network gets a branch's contracts, a testnet included. On a local node an
upgrade runs as it will on a network: the last release first, then the
branch.

```sh
anvil --host 127.0.0.1 --port 8545 &
# libid-deploy of the last release, with that tag's networks/local-dev.toml
./libid-deploy apply --network local-dev.toml \
  --rpc-url http://127.0.0.1:8545 --yes --confirm-fresh-deploy
# the branch
cargo run --release -- apply --network networks/local-dev.toml \
  --rpc-url http://127.0.0.1:8545 --yes --upgrade notary-service
```

An unreleased libid-contracts commit goes in as the workflow's `plan` job
puts it in: its artifacts vendored by that repository's scripts, then `cargo`
with `patch.crates-io.libid-contracts.path`.

Against a network's own state a fork answers what a run would change:
`anvil --fork-url <rpc_url>`, then `plan --network <file> --rpc-url` on the
fork. It takes no apply, which signs as `accounts.deployer` alone.

## Adding a network

Copy `networks/mainnet.toml.example`, fill the input keys (chain, AWS,
accounts, Notary Fee), regenerate `[contracts]` for the file's deployer with
`plan --network <file> --print-addresses` (the template's table is anvil
#0's), add the name to the
`network` choice list in `apply.yml`, name the chain's public endpoint
with no key as `rpc_url`, and create the GitHub environment of that name
with an `RPC_URL` secret holding the endpoint applies use. Run the workflow
with `mode: plan` first. The first apply on a
virgin network needs `confirm_fresh_deploy`.

## Release process

Publish a GitHub Release (tag `vX.Y.Z`). `release.yml` re-runs the CI
checks on the released ref, then builds `libid-deploy` for four targets —
`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`,
`aarch64-apple-darwin` and `x86_64-apple-darwin`, each natively on a runner
of its architecture — and uploads `libid-deploy-<version>-<target>.tar.gz`
for each as a release asset, with a provenance attestation of each tarball
signed for `release.yml` at the tag. The apply workflow's default `source:
release` runs the Linux x86_64 asset of the tag its `release` input names.

## Development

- The crate embeds nothing of its own: every contract artifact comes with
  the `libid-contracts` crate, so `cargo build` needs no script, no forge
  and no bb. Moving a contract, a circuit or a Platform Verifier is a bump
  of the three `libid-*` pins in `bin/libid-deploy/Cargo.toml`.
- `cargo +nightly fmt` only — stable rustfmt silently ignores the
  nightly-only options in `rustfmt.toml`.
- `cargo clippy --all-targets --all-features -- -D warnings`
- `cargo test` — the integration tests need `anvil` on PATH (the
  declarative cycle and the invariance test spawn it bare,
  `--disable-default-create2-deployer`, proving the install path under
  `--fund`) and cover
  the critical declarative cycle — pre-filled file → fresh apply on a
  virgin anvil lands everything AT the declared addresses → second apply is
  a no-op without any flag → the file is BYTE-IDENTICAL throughout — plus
  drift repair, the handle escrow bound to the IdentityRegistry beside it,
  the referral splitter — its deploy, `initialize` refused on its proxy and
  implementation, a referred and a waived fee reconciled between the
  treasury Safe and the escrow, its settings following the file, a network
  moving from the first splitter to the upgradeable one, its landing
  with the registry upgrade that pays it, and its upgrade with its
  settings kept, refused on the first splitter — the Safes on Safe
  contracts apply installs, the top-ups — to the target exactly,
  once, only under `--fund`, and after every other step —
  the Platform Verifier deploy/register/rotate path, the network-invariance
  proof: two separate bare anvils converge onto the same
  declared canonical addresses, and the `--rpc-url` contract: the committed
  local-dev file, unmodified, converges an anvil the file does not name,
  while a wrong chain id or a dead override is refused. The circuit
  verifiers those tests deploy are the real Honk verifiers: each is handed
  a wrong-length proof and must answer with its own circuit's `logN`, and
  the two must differ. A stand-in contract with unrelated code
  is used only to drift a trust root, so the pull-back is exercised on a
  pin that could never verify a proof.
- Every commit must be signed off (`git commit -s`); see CONTRIBUTING.md.
