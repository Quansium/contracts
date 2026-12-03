# Quansium Contracts

Smart accounts and on-chain verifiers for [Quansium](https://github.com/Quansium), a post-quantum security project built for Elysium.

The repository currently contains measurements only. They support the choice of a verifier and are not production code. Contracts for accounts follow in a later phase.

## Contents

| Path | Description |
| --- | --- |
| [`benchmarks/stylus`](benchmarks/stylus) | ML-DSA and SLH-DSA verifiers compiled to WebAssembly for Stylus |
| [`benchmarks/solidity`](benchmarks/solidity) | Gas meter, composite signature verifier, SHA-512 and pinned third-party Solidity verifiers |
| [`benchmarks/vectors`](benchmarks/vectors) | Preparation of NIST ACVP vectors, RFC 10073 vectors and measurement samples |
| [`benchmarks/measure`](benchmarks/measure) | Measurement through JSON-RPC |
| [`benchmarks/results`](benchmarks/results) | Recorded results |

## Method

Each verifier is called through a meter contract that is injected with a state override, so no transaction is needed. The recorded gas includes the cold access to the verifier and excludes calldata.

* Solidity verifiers are measured on Elysium mainnet, Elysium testnet and a local Nitro node.
* Stylus verifiers are measured on a local Nitro node with the Stylus parameters of Elysium, because activation of Stylus programs is disabled on Elysium.
* Solidity verifiers are additionally confirmed with transactions on Elysium testnet.
* Every verifier is checked against the NIST ACVP signature verification vectors for the external, pure interface.
* Composite signatures of ML-DSA-65 and ECDSA P-256 are verified as defined in RFC 10073, with the test vectors of the RFC. SHA-512 is compared with Python for every input length up to 1024 bytes.
* The cost of the RFC 10073 context is measured for lengths from 0 to 179 bytes with the signature of the RFC test vector. Only the empty context gives a valid signature. The other lengths run the same code path and are rejected at the final comparison.

## Reproduction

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

## Rights

Copyright 2026 Quansium. All rights reserved. No license is granted for the contents of this repository at this stage. Third-party code is fetched from its own repositories under its own licenses.
