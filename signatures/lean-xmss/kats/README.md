# Known answer test vectors

## leanXMSS on Avail GRANDPA precommits

The file `lean-xmss-avail-grandpa-precommit.kat` has leanXMSS signatures on Avail GRANDPA precommits.
leanXMSS has no official test vectors, so the example `generate_vectors` of the `lean-xmss-kat` crate makes them with the `lean_xmss` crate of leanVM, at the commit that the root `Cargo.toml` pins.
Make them again with this command:

```bash
make kats-lean-xmss
```

The keys are pruned keys over the leaf indices 0 to 15, from fixed seeds.
leanXMSS signing is deterministic, so the command gives the same file.

Four validators sign one precommit at leaf index 8, and the first validator signs the precommit of the next round at leaf index 9.
The vectors that must not verify have a changed message, a wrong public key, a changed byte in each part of the signature, or a wrong length.

Lines that start with `#` are comments.
A blank line separates two records.
The fields are these:

| Field | Value |
| --- | --- |
| `test_case_id` | The number of the test case. |
| `target_hash` | The hash of the precommit target block, in hex. |
| `target_number` | The number of the precommit target block. |
| `round` | The GRANDPA round. |
| `set_id` | The GRANDPA authority set id. |
| `public_key` | The public key in hex. |
| `message` | Keccak-256 of the localized payload of the precommit, in hex. |
| `signature` | The signature in hex. |
| `test_passed` | `true` when the signature must verify, and `false` when it must not verify. |
| `reason` | Why the signature verifies or does not verify. |
