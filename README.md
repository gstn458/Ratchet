# Ratchet

Find quantum-breakable cryptography in a codebase and get a CycloneDX CBOM out of it.

[Executive Order 14412](https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks)
gives federal agencies until 31 December 2030 to move high value assets and high impact
systems to post-quantum key establishment, and until 31 December 2031 for digital
signatures. It directs CISA, with NIST, to publish minimum elements for a Cryptographic
Bill of Materials, and the FAR Council to extend the requirement to covered contractors.
Most organizations cannot currently answer the first question that follows from any of
this, which is where their cryptography actually lives.

Ratchet answers that question for source code, for the keys and certificates checked in
next to it, and for TLS and SSH configuration.

## Install

There is nothing to install. Python 3.9 or newer, standard library only.

```
python3 ratchet.py /path/to/repo
python3 ratchet.py /path/to/repo --cbom cbom.json
python3 ratchet.py /path/to/repo --json > cbom.json
python3 ratchet.py /path/to/repo --exclude tests --exclude '*_test.go'
```

`pip install .` works too, and gives you a `ratchet` command.

## What it reads

| | |
|---|---|
| Python | `cryptography`, PyCryptodome, `hashlib`, `hmac`, `ssl`, `rsa`, `ecdsa`, PyNaCl, paramiko keys |
| Go | the standard `crypto` packages, `x/crypto`, `crypto/tls` settings, golang-jwt, circl |
| Java, Kotlin | JCA `getInstance` calls, BouncyCastle, java-jwt, jjwt, Guava and commons-codec hashes |
| JavaScript, TypeScript | Node `crypto`, WebCrypto, node-rsa, elliptic, noble, forge, crypto-js, tweetnacl |
| Keys and certificates | PEM, DER and OpenSSH, with key sizes and certificate dates |
| Configuration | nginx, Apache, HAProxy, OpenSSL and OpenSSH |

JOSE algorithm names such as `RS256`, and TLS cipher suite names, are recognized in every
language.

## What it found on real repositories

paramiko, the Python SSH library, at `e930732` without its tests, 46 files scanned. The
full CBOM is in [paramiko-cbom.json](paramiko-cbom.json). Curves are folded together here:

```
QUANTUM VULNERABLE
  ECDSA     8 occurrences
  ECDH      8 occurrences
  X25519    7 occurrences
  RSA       6 occurrences
  Ed25519   4 occurrences
ALREADY BROKEN
  SHA-1     7 occurrences
  MD5       5 occurrences
  3DES      4 occurrences
POST-QUANTUM
  ML-KEM-768  3 occurrences

33 quantum-vulnerable findings across 7 files: 27 uses, 6 bare imports.
```

It also lists eight modular exponentiations in `kex_gex.py` and `kex_group14.py`, which is
paramiko's hand-written Diffie-Hellman.

golang-jwt/jwt at `fbcecfe` without its tests, 28 files scanned: 21 quantum-vulnerable
findings across 8 files, next to the ML-DSA support it already has.

Neither of these is a criticism of either library. Both are doing exactly what every
library does today. That is the point.

## In continuous integration

Failing on everything is only useful once you have nothing left. Until then, stop the
number going up:

```
python3 ratchet.py . --cbom baseline.json                       # once, then commit it
python3 ratchet.py . --baseline baseline.json --fail-on-new     # exit 1 if any was added
python3 ratchet.py . --fail-on-vulnerable                       # exit 1 if there is any
```

Comparison is by algorithm and file, so moving code within a file is not a change.
`--markdown FILE` writes a summary with the difference in it.

As a GitHub Action, no baseline file is needed. It scans the base commit of the pull
request and shows the change as a check:

```yaml
on: pull_request
permissions:
  contents: read
jobs:
  ratchet:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: gstn458/Ratchet@main
        with:
          fail-on: new        # or any, or never
          exclude: |
            tests
```

Exit codes: 0 is clean, 1 means a gate failed, 2 means Ratchet could not do what was asked.

## Remediation

`--fix` prints a patch that puts a hybrid ML-KEM group ahead of the classical ones in
configuration that already lists its groups: nginx, Apache, HAProxy, OpenSSL and OpenSSH
files, and Go's `CurvePreferences`. Nothing is removed, so a peer without ML-KEM still
negotiates what it negotiates today.

```
python3 ratchet.py . --fix                                   # preview
python3 ratchet.py . --fix --write --test 'make test'        # apply, undo if tests fail
```

Check the version each patch says it needs. OpenSSH before 9.9 and OpenSSL before 3.5 do
not know the new names, and the service will refuse to start. Go files are only patched
when `go.mod` declares 1.24 or newer.

That is as far as mechanical changes safely go. Replacing a signature algorithm or a direct
RSA call changes wire formats, stored data and the other end of the connection. Ratchet
points at those and names the replacement.

## Triage

Static analysis cannot name an algorithm that arrives in a variable. Those are listed as
unresolved. `--triage` asks Claude what the surrounding code suggests:

```
pip install anthropic
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
python3 ratchet.py . --triage
```

This is the only feature that uses the network. It sends up to 25 lines of source around
each unresolved finding to the Claude API, and never key or configuration files. If your
source cannot leave the building, do not use it. It uses `claude-opus-5-6`, which requires
30-day data retention, so it does not work for organizations with zero data retention.

Answers are attached as notes. They do not change what a finding is and no gate reads them.

## How it works

Python goes through the standard library `ast` module. Names are resolved through imports
and aliases, so `from cryptography.hazmat.primitives.asymmetric import ec` followed by
`ec.generate_private_key(...)` is found, and an unrelated object with an `md5()` method is
not. Key sizes and curves are read from arguments and from constants in the same file.

The other languages have no parser here. A small lexer separates code from comments and
strings, imports decide which rules apply, and argument lists are split properly, so calls
can span lines.

An import on its own is reported only when no use of it turned up in the same file. It goes
in the inventory but does not trip a gate, because a type annotation is not a key exchange.

Every finding is classified. Quantum broken means Shor's algorithm defeats it outright and
it has to be migrated. Already broken means it is weak today and quantum has nothing to do
with it, which is usually the more urgent finding. Reduced means Grover halves the
effective security margin, which at AES-256 and SHA-256 is acceptable and is recorded
rather than flagged. HMAC is its own entry, because SHA-1 collisions do not break
HMAC-SHA-1. Unresolved means there is cryptography here and Ratchet cannot say which.

## Output

CycloneDX 1.6, checked against the official schema in CI. Algorithms and certificates are
`cryptographic-asset` components, and certificates refer to their algorithms.
`nistQuantumSecurityLevel` is 0 for anything Shor breaks or that is already broken, the NIST
category where the parameter set has one, and absent otherwise. Every occurrence carries a
file and line. Rationale, primary source and recommended replacement are attached as
properties, and files that could not be scanned are listed in the metadata.

Key material is never copied into the output.

## Limitations, stated plainly

Because they will come up in the first conversation with anyone technical.

Dynamically constructed cryptography is reported as unresolved when the call is one Ratchet
knows, such as `MessageDigest.getInstance(name)`. When the call is a wrapper it does not
know, it is missed.

Hand-rolled cryptography is only caught by its modular exponentiation: three-argument `pow`
in Python, `big.Int.Exp` in Go, `modPow` in Java. It is listed as unresolved, and it can be
something harmless. Hand-rolled elliptic curves, ciphers and hashes are invisible, and so is
all of it in JavaScript.

An EC key by itself does not say whether it signs or agrees. Ratchet guesses from the rest
of the file and falls back to ECDSA. Both are quantum broken, but the replacements differ.
The same goes for EC keys and certificates on disk.

C, C#, Rust, Ruby, PHP and Terraform are not covered. Neither are Vue and Svelte files, or
code inside JavaScript template literals.

Names are resolved within one file. A constant imported from another file is unresolved, and
a key size set elsewhere is not found.

Algorithms outside the registry are not reported, among them BLAKE2, RIPEMD-160, Blowfish,
Camellia and ElGamal. In configuration, keyword groups such as `HIGH`, and software defaults
that are never written down, are not expanded.

`vendor`, `node_modules`, `testdata`, `build`, `dist`, virtual environments and hidden
directories are skipped, along with symbolic links. Vendored code is still code you ship,
so scan it separately if it matters to you.

Password-protected keystores and encrypted keys are listed but not opened. Hardware security
modules, cloud key services and anything on the network are out of scope. A complete
cryptographic inventory needs all of those, which is why the incumbent tools use network
probes.

RSA and RSA-2048 are reported as separate components when key size is known for some call
sites and not others. Correct per the spec, since they are different parameter sets, and
noisy in the report.

## Development

```
python3 -m unittest discover -s tests -t .
```

See [CONTRIBUTING.md](CONTRIBUTING.md) before touching the registry.

## License

Apache 2.0. See [LICENSE](LICENSE).
