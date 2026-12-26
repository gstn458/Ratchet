# Changelog

The release workflow uses the section for a version as that release's notes.

## 0.4.0

### Finds more

- Commands such as `openssl genrsa 2048` and `ssh-keygen -t rsa`, in shell scripts,
  Dockerfiles, Makefiles and CI definitions, and where a program starts them.
- Constants defined in other files, for Python, Go, C, Java, JavaScript and Rust. Terraform
  variables and locals, and CloudFormation parameters.
- Code inside JavaScript template literals.
- Go's `crypto.SHA1` and `x509.SHA1WithRSA` constants, `crypto/elliptic`, and the `ECDH` and
  `ScalarMult` methods. RSA padding objects in Python's `cryptography`. node-forge ciphers and
  Node's one-shot `sign` and `verify`.
- SM2, SM3, SM4, SEED, ARIA, CAST5, IDEA, Salsa20, SHA-512/256, LMS, XMSS, and the GOST
  signatures, hash and ciphers.
- Passkey algorithms, by the names and numbers that WebAuthn libraries use, in every language.
- In PHP: phpseclib 2, 3 and 4 with its classes imported under any name, its ciphers, hashes and
  key sizes, cose-lib, and `openssl_pkey_new` with no settings or with settings held elsewhere.
- PHP after a heredoc that contains a quote, or a string that contains `?>`, and Scala and Kotlin
  after a raw string that ends in a quote. Ratchet used to miss the rest of such a file.
- Keys for Web Push are reported as ECDH, not ECDSA.
- Cipher keywords such as `HIGH` are listed as unresolved.
- `--include-vendored` scans `vendor`, `node_modules` and `site-packages`.

### Registry corrections

- X25519 and X448 no longer cite NIST IR 8547, which does not name them.
- 3DES is disallowed for encryption after 2023, not deprecated.
- SHA-224 notes that NIST disallows 112-bit strength in 2030.
- RSA, ECDSA, ECDH, DH and EdDSA carry the NIST IR 8547 timetable.

### Other changes

- `.ratchetignore` skips files and accepts findings, with a required reason for each rule.
- Scans run in parallel. `--jobs` sets the number of processes.
- `--baseline` warns when another version of Ratchet wrote the baseline.
- C code under `#if 0` is not reported.
- `tests/corpus/measure.py` measures recall on 20 public repositories.
- `tests/corpus/false_alarms.py` reports the false alarm rate from 300 judged findings in 24
  other public repositories.
- Ratchet no longer crashes when the terminal cannot show a character in the scanned code.

A baseline written by an earlier version should be written again.

## 0.3.0

- C, C++, C#, Rust, Ruby, PHP, Swift, Java, JavaScript, keys, certificates, configuration
  and infrastructure definitions, next to Python and Go.
- SARIF output, a GitHub Action, baselines, and accepting a finding in the source.
- `--fix` patches that offer hybrid ML-KEM, and `--triage`.
