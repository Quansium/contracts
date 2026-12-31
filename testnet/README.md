# Account on Elysium testnet

Scripts that deploy the account contracts on Elysium testnet and use an account from the command line. The keys and signatures come from the released package [`@quansium/core`](https://www.npmjs.com/package/@quansium/core).

The contracts have not been audited. The scripts refuse every chain except Elysium testnet, and the keys they create are for tests only.

## How an operation gets on chain

A wallet normally hands an operation to a bundler. Here, a wallet of the user sends it to the EntryPoint 0.9 in an ordinary transaction. The account pays for the operation, and the EntryPoint passes this payment to the wallet that sent the transaction.

The wallet that pays for the transactions has no rights in the account. Its key stays in a keystore of Foundry, and only `cast` uses it.

## Requirements

* Node.js 22 or later, Python 3 and [Foundry](https://getfoundry.sh) 1.10.1
* A keystore with HYPE on Elysium testnet

```sh
./scripts/fetch-test-inputs.sh
forge build
cd testnet
npm ci
```

| Variable | Content |
| --- | --- |
| `KEYSTORE`, `KEYSTORE_PASSWORD_FILE` | Keystore of the wallet that pays, and a file with its password |
| `WALLET` | File for the phrases of the account. It must be outside the repository. |
| `DEPLOYMENT` | File with the addresses of the contracts, `testnet/deployment.json` without this variable |
| `SALT` | Number that changes the addresses of the contracts, 0 without this variable |
| `RPC` | Another node of Elysium testnet |

The file of the account contains its phrases without encryption. This is acceptable only for test keys.

## Use

Without `--send`, every command only shows what it would cost.

```sh
node deploy.mjs --send
node account.mjs new
node account.mjs fund 0.01 --send
node account.mjs send 0x00000000000000000000000000000000000a11ce 0.001 --send
node account.mjs status
```

The deployment uses the [deterministic deployment proxy](https://github.com/Arachnid/deterministic-deployment-proxy). The addresses depend on the code and the salt, so a second run finds the contracts and deploys only what is missing.

| Command | Effect |
| --- | --- |
| `new` | Creates the keys and shows the address, which can receive HYPE at once |
| `status` | Shows the balance, the key and pending changes |
| `fund` | Sends HYPE from the wallet of the keystore to the account |
| `send` | Sends HYPE from the account. The first operation also creates the account. |
| `call` | Calls a contract from the account |
| `rotate` | Replaces the account key by the next one |
| `recover` | Creates new keys and requests them with the recovery phrase only |
| `cancel-recovery` | Cancels a pending request with the current key |
| `complete-recovery` | Replaces the key after the delay of 7 days |

## Test

```sh
npm test
```

The test starts a local node with the code of the EntryPoint 0.9 from Elysium testnet and runs every command, with a complete recovery. It sends nothing to a public network.

Gas of the transactions in this test, with Foundry 1.10.1:

| Transaction | Gas |
| --- | --- |
| Deployment of the four contracts | 11.6 million |
| First transfer, which creates the account | 2.4 million |
| Later transfer | 2.1 million |
| Rotation of the account key | 2.0 million |
| Recovery request | 21.4 million |
| Completion of the recovery | 44,000 |

About 1.3 million gas of each operation verifies the ML-DSA-65 signature. The rest includes the calldata with the keys and signatures.
