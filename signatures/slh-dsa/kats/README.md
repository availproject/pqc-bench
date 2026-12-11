# Known answer test vectors

## SLH-DSA-SHAKE-128s signature verification

The file `slh-dsa-shake-128s-sigver.kat` has the NIST ACVP signature verification vectors for SLH-DSA-SHAKE-128s.

The source file is `gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json` in the NIST ACVP-Server repository, at commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`.
Download it with this command:

```bash
curl -sSfL -o internalProjection.json https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json
```

The SHA-256 digest of the source file is `fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0`.

The conversion keeps only the test groups with the parameter set `SLH-DSA-SHAKE-128s`, in these interfaces:

1. The internal interface, which is `slh_verify_internal` in FIPS 205.
2. The external interface for pure SLH-DSA, which is `slh_verify` in FIPS 205.

The conversion does not keep the pre-hash (HashSLH-DSA) test groups, because this repository does not implement HashSLH-DSA.

Each record has one field on each line, in the form `name = value`.
A blank line separates two records.
The fields are these:

| Field | Value |
| --- | --- |
| `test_case_id` | The `tcId` of the ACVP test case. |
| `signature_interface` | `internal` or `external`. |
| `context` | The context string in hex. Only external records have this field. |
| `public_key` | The public key in hex. |
| `message` | The message in hex. |
| `signature` | The signature in hex. |
| `test_passed` | `true` when the signature must verify, and `false` when it must not verify. |
| `reason` | The ACVP text that tells why the signature verifies or does not verify. |

## SLH-DSA-TurboSHAKE-128s signature verification

The file `slh-dsa-turboshake-128s-sigver.kat` has signature verification vectors for SLH-DSA-TurboSHAKE-128s.
This is SLH-DSA-SHAKE-128s with TurboSHAKE256 of RFC 9861, with the domain separation byte `0x1F`, in place of SHAKE256.
The two differ only in the permutation: Keccak-p[1600, 12], the last 12 rounds of Keccak-f[1600].
NIST does not publish vectors for this variant, so this repository generated them.

The generator was a C program over the FIPS 205 implementation [slhdsa-c](https://github.com/slh-dsa/slhdsa-c), at commit `2b111e076a3bf0b6041651cf8746acf5ade56cc7`.
It changes one line of `sha3_f1600.c`, so that `keccak_f1600` runs the rounds 12 to 23:

```diff
-  for (i = 0; i < 24; i++)
+  for (i = 12; i < 24; i++)
```

The generator checks that its SHAKE256 then gives the TurboSHAKE256 vector of RFC 9861 for the empty message.
It makes the same records as the SHAKE-128s file: for each interface, two records for each `reason`, 28 records in all.
Each record has its own key pair, from a fixed pseudorandom seed.
Its message and context string are those of the SHAKE-128s record of the same interface and `reason`, in file order.
Thus a cost of the two parameter sets compares the same inputs.
The generator checks the verdict of each record with slhdsa-c, and this repository does not keep it.

The `known_answer_tests` of the `slh-dsa` crate check each verdict with this repository's verifier.
