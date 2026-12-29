"""Prints the expected value of test_every_length_up_to_300_bytes in test/Sha512.t.sol."""

import hashlib

state = bytes(32)
for length in range(301):
    message = bytes(value % 256 for value in range(length))
    state = hashlib.sha256(state + hashlib.sha512(message).digest()).digest()
print("0x" + state.hex())
