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

## The trial extension and the anchor

Two more records, in the hybrid formats of the two things an issuing CA
signs besides certificates:

- `trial-extension-bundle.json`: a `cognexus-trial-extension-bundle-v2`, the
  file `scripts/issue_trial_extension.py` writes under a hybrid issuing CA. It
  holds a `cognexus-trial-extension-v2`, the issuing certificate that signed
  it, and the root as `root_keys`.
- `chain-anchor.json`: a `cognexus-chain-anchor-v3`, as `scripts/issue_anchor.py`
  writes it. It names the same issuing certificate, so it is checked with
  the certificate and the `root_keys` in the bundle beside it.

They were made once, on 26 December 2026, by those two scripts. The keys of
the first three records no longer existed by then, so these two come from a
second throwaway authority, made and discarded the same way. **Its root is
not an Evidence Root either.** The extension is for the install
`inst_5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a` and can be applied until 25 January
2027, so a test that verifies it passes the time it verifies at.

The second root's fingerprint, by the same rule as the first:

```
cognexus-evidence-root-v2
ed25519:732de34a15e36fcdb65fd988beed332ed9704e1a01b38bc7537d770e274bc384
ml-dsa-87:667b71f922840d3c46962b8d420bd644751921ec74c90b884b37c06012887045
```

```
9948f26e4c002ebb56e840fe72d493b6c033b6b51c159f4c37a6b7b8d1eb1146
```

## The first root's fingerprint

The fingerprint of the first three records' root is the SHA-256 of this text (three lines, each ending
in a line feed), which `sha256sum` reproduces:

```
cognexus-evidence-root-v2
ed25519:79e6eef3202dce4adb4f9bde872ce9e89c97306688118816329574923c4b737e
ml-dsa-87:307b25ff9a1e85c8ddffa9a156a83d62fe72a33cb60557d291bdf35a67728fee
```

```
0e95be65526408a0f582e368eeda26835f2c22ba1ae856cde5900bb0aeedca73
```
