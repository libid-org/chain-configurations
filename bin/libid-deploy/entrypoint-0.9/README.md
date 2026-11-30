# ERC-4337 EntryPoint v0.9 init code

The init code of `eth-infinitism/account-abstraction` v0.9.0's EntryPoint,
as Ethereum's deploy of `0x433709009B8330FDa32311DF1C2AFA402eD8D009` sent it
to the CREATE2 deployer `0x4e59b44847b379578588920cA78FbF26c0B4956C`. Apply
deploys it with the same salt, so it lands at the same address, and refuses
it unless it hashes to the init code hash in `src/entry_point.rs`.

Regenerate it from that deploy transaction on any Ethereum endpoint: its
input is the 32-byte salt followed by the init code.

```sh
cast tx 0x65f7c530803a9d2541996007b66f8b8ad6108de92dcbaca20dc961adac679ccc input --rpc-url <endpoint> | cut -c 67- | sed 's/^/0x/' > EntryPoint.initcode.hex
```
