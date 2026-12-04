# Golden hybrid (v2) certificate records

Three records in the hybrid formats of the Evidence Root chain: a root
record, the issuing certificate it signed, and a deployment certificate that
issuing certificate signed. Each carries an Ed25519 signature and an
ML-DSA-87 signature.

They were made once, on 3 December 2026, with throwaway keys that existed
only in the process that made them. **They are test data: the root here is
not an Evidence Root and no verifier pins it.**

They are committed, and not built by the tests, because an ML-DSA signature
is hedged: signing the same record again gives different bytes. A verifier
has to accept these exact bytes, whichever library made them, so the files
are the cross-implementation fixture for the Python verifier
(`artzain.audit_verify`), the engine's `security/licence_chain.py` and, when
it is built, the browser verifier.

Do not regenerate them to make a test pass. A test that stops accepting
these files has found a change to the wire format.

The root's fingerprint is the SHA-256 of this text (three lines, each ending
in a line feed), which `sha256sum` reproduces:

```
cognexus-evidence-root-v2
ed25519:79e6eef3202dce4adb4f9bde872ce9e89c97306688118816329574923c4b737e
ml-dsa-87:307b25ff9a1e85c8ddffa9a156a83d62fe72a33cb60557d291bdf35a67728fee
```

```
0e95be65526408a0f582e368eeda26835f2c22ba1ae856cde5900bb0aeedca73
```
