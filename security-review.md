# Security review of the account contracts

This review was made inside the project on 1 January 2027, after the first trial on Elysium testnet. It is not an external audit. It covers every contract in `src` at commit `a034bc4` and the behavior of the networks that the account depends on. The scripts in `testnet` and the code in `benchmarks` are not part of it.

## Findings

| Number | Finding | Risk | Result |
| --- | --- | --- | --- |
| 1 | A rotation of the account key left pending changes in place | A party with a copy of the old key requests an upgrade to its own code. The owner rotates the key after a suspected leak, and any party can still complete the upgrade after the delay. | Fixed. The rotation cancels every pending change, [decision 0091](https://github.com/Quansium/docs/blob/main/decisions/0091-rotation-cancels-pending-changes.md). |
| 2 | Solidity 0.8.37 has two known bugs in optimizer steps that this build uses | The compiler could remove a necessary write to memory or read an outdated value. Loops in inline assembly, as in the verifiers, are the more likely place. | No effect found. The update to 0.8.39 fixes one of them, see [compiler](#compiler). |
| 3 | A recovery request that was signed but never submitted stays valid | A forgotten request could be submitted years later | Documented in the [specification](https://github.com/Quansium/docs/blob/main/specs/recovery-request.md#counter), with the way to make it invalid |
| 4 | A pending change that is ready does not expire | A forgotten upgrade can be completed by any party at a later time | Documented as a [limitation](https://github.com/Quansium/docs/blob/main/architecture/accounts.md#known-limitations). The wallet has to warn about it. |
| 5 | The implementation does not work for an externally owned account that delegates to it through EIP-7702 | Any party could set the keys of such an account | Documented as a limitation. Accounts of the factory are not affected. |

Finding 1 was reproduced with a test before the fix. Tests now cover the cancellation of each kind of pending change. Six mistakes were put into the new code one by one, and the tests found all of them.

## Account

| Question | Result |
| --- | --- |
| Who can call the protected functions | Only the EntryPoint. The account refuses calls to itself. The EntryPoint calls an account only after its validation, and a call of an account to the EntryPoint does not come back with the rights of the EntryPoint. |
| Purposes | The purpose follows from the function in the signed call data. A function that is not listed is refused, also `executeUserOp`. |
| Coverage of the signature | A fuzz test compares the signed message with the hash of the EntryPoint code from Elysium testnet. Two operations have the same message exactly when they have the same hash. |
| Paymaster signature | The EntryPoint and the account leave it out in the same way. A paymaster signature with the length 0 is treated as data. Another party could then append a signature without changing the hash, in the EntryPoint as well. The account is not affected, because the paymaster checks its own data. |
| Initialization | The factory creates and initializes an account in one call. The implementation itself counts as initialized and has no key. |
| Upgrade | The new code is checked at the request and again at the completion. An account that was upgraded cannot be initialized again. |
| Storage | The location follows ERC-7201 and the slot of the implementation ERC-1967. Both were computed again. |
| Encoding of ECDSA | Only the minimal DER encoding is accepted. For each signature with the value `s`, the one with the negative of `s` modulo the order of the curve is valid too, because neither the format nor the precompile requires the lower value. Nonces prevent the repetition of an operation. |

## Verifiers

* ML-DSA-65 was compared with Algorithms 3, 8, 21, 29 and 40 of FIPS 204: the lengths, the bound of `z`, the encoding of the hints with increasing positions and zeros at the end, the sampling of the challenge, the rounding and the comparison of all 48 bytes of the challenge.
* SLH-DSA-SHA2-192s was compared with Algorithms 8, 11, 13, 17, 20 and 24 of FIPS 205 and with the compressed addresses and hash functions of its section 11.2.
* The arithmetic of the number theoretic transform in `NttKernels.sol` and the generated code of `Shake256.sol` were not derived again by hand. Tests compare them with independent implementations.
* A call that runs out of gas reverts and never counts as a valid signature.

## Precompile for P-256

The account trusts the precompile at the address `0x100`. Its answers were read from Elysium testnet and mainnet on 1 January 2027:

* 233 signatures of the Wycheproof tests in Core that have a minimal DER encoding,
* 10 cases of the project: a valid signature with the negative of `s`, values of `r` or `s` outside the range, a key that is not on the curve, the point at infinity and inputs that are too short.

Both networks gave the expected answer in all 243 cases. The other 251 Wycheproof tests have another encoding and are rejected before the precompile is called.

## Compiler

The [list of known bugs](https://docs.soliditylang.org/en/latest/bugs.html) names six for Solidity 0.8.37. Four need features that the contracts do not use. Two are in the optimizer:

| Bug | Steps | Fixed in |
| --- | --- | --- |
| `YulOptimizerKnowledgeBaseStaleBookkeeping` | `LoadResolver`, `EqualStoreEliminator` | 0.8.38 |
| `UnusedStoreEliminatorStaleOverlap` | `UnusedStoreEliminator` | Listed for 0.9.1, not released on the day of the review |

After the review, the contracts were updated to 0.8.39:

* The instructions of both builds were compared. Apart from shifted positions of jumps and of embedded code, the only difference is the check that the call data has at least 4 bytes, which the new version writes with one instruction less. `AccountProxy` and `Shake256` did not change at all. The first bug therefore had no effect on the code of 0.8.37.
* The second bug is also present in 0.8.39. The contracts were built a second time without the three steps, with 0.8.37 and with 0.8.39. All 98 tests pass with every build, among them the signature tests of NIST and the signatures of Core. This does not prove that the compiled code is free of this bug.

## Limits of this review

* It was made by the project itself, and the contracts have had no external audit.
* The EntryPoint, the nodes of the network and the bundler were not reviewed.
* Tests and reading do not replace a formal proof, above all for the inline assembly.
* The transfer limits of the next implementation are not written yet and need their own review.
