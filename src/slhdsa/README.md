# SLH-DSA-SHA2-192s verifier

A verifier of SLH-DSA-SHA2-192s signatures (FIPS 205) in Solidity. Accounts use it only for recovery requests. It has not been audited and is not meant for use with real funds.

| File | Content | Origin |
| --- | --- | --- |
| [`SlhDsaSha2192sVerifier.sol`](SlhDsaSha2192sVerifier.sol) | The contract that accounts call | Derived from slhdsa-solidity |
| [`Sha512.sol`](../Sha512.sol) | SHA-512, shared with the hybrid signatures | Quansium |

## Origin

The verifier is derived from [skalenetwork/slhdsa-solidity](https://github.com/skalenetwork/slhdsa-solidity) at commit `30b9d8bdeb2cf28a6fb7f8885b83f14b07049dc6`, under the [MIT License](LICENSE). The original supports six parameter sets. This version is rewritten for one:

* The parameters are constants, and the code for the other sets is removed.
* Addresses are kept in the compressed form of FIPS 205, section 11.2, so no hash has to compress them.
* The padding of SHA-512 is written once for each length instead of once for each hash.
* SHA-512 comes from the library that the hybrid signatures already use, so the repository has only one implementation.
* The signature is read from the calldata instead of a copy in memory.

As in the original, the block with `PK.seed` is hashed once, and every later hash starts from the saved state.

| Verifier | Runtime code | Gas for a recovery request |
| --- | --- | --- |
| slhdsa-solidity, all SHA2 sets | 9,001 bytes | 25.3 million |
| `SlhDsaSha2192sVerifier.sol` | 6,915 bytes | 21.1 million |

Measured with Foundry 1.10.1 and solc 0.8.37, with the two recovery requests of the test vectors of Core. Both verifiers were behind the same interface and compiled with the settings of this repository.

## Behavior

* The verifier has no owner, no storage and no way to change it.
* Malformed input returns `false`. The call reverts only if it runs out of gas.
* `verify` takes the message and the context of FIPS 205, Algorithm 24. Signatures with a prehash (HashSLH-DSA) are not supported.
* The gas differs between signatures, because the number of hashes in the chains of WOTS+ depends on the signed values.

## Tests

| Subject | Compared with |
| --- | --- |
| Complete verification | The 14 tests of NIST ACVP and the recovery requests of Core 0.1.0 |
| Recovery of an account | A recovery request signed by Core 0.1.0, in `AccountCore.t.sol` |
| Rejection | Changed bits in the key, the message, the context and in every part of the signature, wrong lengths and a context that is too long |
