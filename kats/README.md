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

## SPHINCS+-SHAKE-128s-simple

The file `sphincs-shake-128s-simple.kat` has the known answer test vectors of the SPHINCS+ round 3.1 reference implementation.
