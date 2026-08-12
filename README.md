# eip55-checksum

Apply EIP-55 mixed-case checksum casing to 20-byte Ethereum addresses. The
crate is a single binary with no dependencies: the Keccak-256 permutation is
implemented locally, so a build never touches the network.

## Quick start

```console
$ cargo run --quiet -- checksum 0xfb6916095ca1df60bb79ce92ce3ea74c37c5d359
0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359

$ cargo run --quiet -- checksum 5aaeb6053f3e94c9b9a09f33669435e7ef1beaed
0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed

$ cargo run --quiet -- verify 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed
$ echo $?
0
```

The `0x` prefix is optional on input and always present on output.

## Commands

| Command | Argument | Behaviour | Exit code |
| --- | --- | --- | --- |
| `checksum` | hex address | prints the mixed-case form | 0 on success, 1 on bad input |
| `verify` | hex address | silent when the casing matches | 0 match, 1 mismatch |
| `help` | none | prints the usage block | 0 |

Exit code 2 is reserved for usage errors: an unknown command, a missing
address, or a trailing argument.

## How it works

1. Strip an optional `0x` or `0X` prefix and lowercase the remaining 40 hex
   characters.
2. Hash that lowercase ASCII body with Keccak-256 (original padding `0x01`,
   rate 136 bytes).
3. Walk the 40 characters again; for hex letters, uppercase the character when
   the matching nibble of the digest is 8 or higher.

Digits are never re-cased, so inputs with no letters round-trip unchanged.

## Project layout

```
src/keccak.rs   Keccak-f[1600] permutation and the sponge wrapper
src/eip55.rs    address normalisation, checksum and verify helpers
src/main.rs     argument parsing and exit codes
```

## Development and tests

```console
$ cargo test
$ cargo build --release
```

Unit tests live next to the code they cover: `src/keccak.rs` pins two known
digests and `src/eip55.rs` replays the four reference vectors from the EIP-55
document.

## Limitations

- Only 20-byte addresses are accepted; contract addresses have the same shape,
  so the tool works for both.
- `verify` compares casing exactly. An all-lowercase address is valid hex but
  not checksummed, so it reports a mismatch.
- One address per invocation; batch input is out of scope.

## License

MIT. See `LICENSE`.
