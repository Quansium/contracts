# Quansium Contracts

Smart accounts and on-chain verifiers for [Quansium](https://github.com/Quansium), a post-quantum security project built for Elysium.

The account contracts are under development. The account, its factory and both verifiers are written. An account has been created, used and asked for recovery on Elysium testnet with the [scripts in `testnet`](testnet). Nothing is deployed on mainnet. The measurements in `benchmarks` support the choice of a verifier and are not production code.

## Contents

| Path | Description |
| --- | --- |
| [`src`](src) | Account contracts: account, factory and hybrid signatures of ML-DSA-65 and ECDSA P-256 |
| [`test`](test) | Tests of the account contracts with the test vectors of Core and the code of the EntryPoint 0.9 |
| [`scripts`](scripts) | Preparation of the test inputs |
| [`testnet`](testnet) | Deployment on Elysium testnet and an account on the command line |
| [`benchmarks/stylus`](benchmarks/stylus) | ML-DSA and SLH-DSA verifiers compiled to WebAssembly for Stylus |
| [`benchmarks/solidity`](benchmarks/solidity) | Gas meter, composite signature verifier, SHA-512 and pinned third-party Solidity verifiers |
| [`benchmarks/vectors`](benchmarks/vectors) | Preparation of NIST ACVP vectors, RFC 10073 vectors and measurement samples |
| [`benchmarks/measure`](benchmarks/measure) | Measurement through JSON-RPC |
| [`benchmarks/results`](benchmarks/results) | Recorded results |

## Account contracts

The contracts follow the [design of accounts](https://github.com/Quansium/docs/blob/main/architecture/accounts.md) and the [specifications](https://github.com/Quansium/docs/tree/main/specs).

| File | Content | Specification |
| --- | --- | --- |
| [`QuansiumAccount.sol`](src/QuansiumAccount.sol) | Account: validation, calls, keys, recovery, upgrades and message signatures | [Accounts and contracts](https://github.com/Quansium/docs/blob/main/architecture/accounts.md) |
| [`AccountFactory.sol`](src/AccountFactory.sol) | Creates accounts at addresses that commit to their initial keys | [Account keys](https://github.com/Quansium/docs/blob/main/specs/account-keys.md) |
| [`AccountProxy.sol`](src/AccountProxy.sol), [`ImplementationSlot.sol`](src/ImplementationSlot.sol) | Proxy of an account and the slot of its implementation | ERC-1967 and ERC-1822 |
| [`AccountKeys.sol`](src/AccountKeys.sol) | Commitment of the account key, identifier of the recovery key and salt of the address | [Account keys](https://github.com/Quansium/docs/blob/main/specs/account-keys.md) |
| [`AccountSignatures.sol`](src/AccountSignatures.sol) | Contexts, encoding of user operations and verification of the signature field | [Account signatures](https://github.com/Quansium/docs/blob/main/specs/account-signatures.md) |
| [`Sha512.sol`](src/Sha512.sol) | SHA-512, for RFC 10073 and for SLH-DSA | FIPS 180-4 |
| [`mldsa`](src/mldsa) | ML-DSA-65 verifier, with its origin, license and tests | FIPS 204 and FIPS 202 |
| [`slhdsa`](src/slhdsa) | SLH-DSA-SHA2-192s verifier for recovery requests, with its origin, license and tests | FIPS 205 |
| [`interfaces`](src/interfaces) | Interfaces of the two verifiers and the user operation of ERC-4337 | |

The project reviewed the contracts in an [internal security review](security-review.md). It is not an external audit.

The tests read the vectors of the released [Core 0.1.0](https://github.com/Quansium/core/releases/tag/v0.1.0) and need Foundry 1.10.1 and Python 3. `fetch-test-inputs.sh` also reads the code of the EntryPoint 0.9 from Elysium testnet and compares it with a pinned digest, so the accounts are tested with the contract that is deployed there. The tests of `AccountSignatures` and most tests of the account use a stand-in for the ML-DSA-65 verifier, and the tests of the verifiers and `AccountCore.t.sol` check signatures and recovery requests of Core with the real verifiers.

```sh
./scripts/fetch-test-inputs.sh
forge test
```

## Measurement method

Each verifier is called through a meter contract that is injected with a state override, so no transaction is needed. The recorded gas includes the cold access to the verifier and excludes calldata.

* Solidity verifiers are measured on Elysium mainnet, Elysium testnet and a local Nitro node.
* Stylus verifiers are measured on a local Nitro node with the Stylus parameters of Elysium, because activation of Stylus programs is disabled on Elysium.
* Solidity verifiers are additionally confirmed with transactions on Elysium testnet.
* Every verifier is checked against the NIST ACVP signature verification vectors for the external, pure interface.
* Composite signatures of ML-DSA-65 and ECDSA P-256 are verified as defined in RFC 10073, with the test vectors of the RFC. SHA-512 is compared with Python for every input length up to 1024 bytes.
* The cost of the RFC 10073 context is measured for lengths from 0 to 179 bytes with the signature of the RFC test vector. Only the empty context gives a valid signature. The other lengths run the same code path and are rejected at the final comparison.

## Reproduction of the measurements

Requirements: Rust through `rustup`, [cargo-stylus](https://github.com/OffchainLabs/stylus-sdk-rs) 0.10.10, [Foundry](https://getfoundry.sh) 1.10.1, Python 3.12 and Docker.

```sh
python3 benchmarks/vectors/prepare.py
cd benchmarks/stylus
./samples.sh
./test.sh
./build.sh artifacts
```

Start a local node and prepare it once with the public development account of Nitro in `BENCH_KEY`:

```sh
docker run --rm -d --name nitro -p 127.0.0.1:8547:8547 \
  offchainlabs/nitro-node:v3.12.4-960ca0a \
  --dev --http.addr 0.0.0.0 --http.api=net,web3,eth,debug
benchmarks/stylus/prepare-node.sh
```

Measure:

```sh
cd benchmarks/solidity && ./fetch.sh && forge build && ./build-third-party.sh
cd ../stylus && ./deploy.sh artifacts > deployments.txt
cd ../measure
python3 measure.py ../stylus/deployments.txt --out ../results/stylus-nitro-arbos61.json
python3 measure_solidity.py --rpc https://testnet-rpc.elysium.kinetiq.xyz \
  --out ../results/solidity-elysium-testnet.json
python3 ../vectors/composite.py
python3 measure_composite.py --rpc https://testnet-rpc.elysium.kinetiq.xyz \
  --out ../results/composite-elysium-testnet.json
python3 measure_context.py --rpc https://testnet-rpc.elysium.kinetiq.xyz \
  --out ../results/context-elysium-testnet.json
```

The full check of SHA-512 needs many calls. Run it against a local node, for example `anvil --hardfork osaka --port 8549`:

```sh
python3 measure_composite.py --rpc http://127.0.0.1:8549 --full-check
```

Confirm with transactions. The keystore, the state file and the results must stay outside the repository:

```sh
KEYSTORE=path/to/keystore KEYSTORE_PASSWORD_FILE=path/to/password \
  python3 transactions.py --rpc https://testnet-rpc.elysium.kinetiq.xyz \
  --state path/to/state.json --out path/to/results.json
```

## Disclaimer

Quansium is an independent project. It is not affiliated with, endorsed by or sponsored by Kinetiq or the Elysium network. The code in this repository has not been audited and must not be used to protect assets.

## License

Licensed under the [Apache License, Version 2.0](LICENSE), except for files that are derived from other projects and stay under the MIT License: two files in `src/mldsa` from ETHDILITHIUM ([license](src/mldsa/LICENSE)) and the verifier in `src/slhdsa` from slhdsa-solidity ([license](src/slhdsa/LICENSE)). Other third-party code is fetched from its own repositories and keeps its own license.
