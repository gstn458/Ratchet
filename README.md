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
next to it, for TLS and SSH configuration, for infrastructure definitions, and for the
commands in build scripts that generate keys.

## Install

There is nothing to install. Python 3.9 or newer, standard library only.

```
python3 ratchet.py /path/to/repo
python3 ratchet.py /path/to/repo --cbom cbom.json
python3 ratchet.py /path/to/repo --json > cbom.json
python3 ratchet.py /path/to/repo --exclude tests --exclude '*_test.go'
```

Large repositories are scanned with one process per CPU. `--jobs N` changes that, and the
result is the same either way.

`pip install .` works too, and gives you a `ratchet` command.

## What it reads

| | |
|---|---|
| Python | `cryptography`, PyCryptodome, `hashlib`, `hmac`, `ssl`, `rsa`, `ecdsa`, PyNaCl, paramiko keys |
| Go | the standard `crypto` packages, `x/crypto`, `crypto/tls` settings, golang-jwt, circl |
| C, C++, Objective-C | OpenSSL, libsodium, mbed TLS, wolfSSL, Windows CNG, CommonCrypto |
| Rust | RustCrypto and dalek crates, ring, aws-lc-rs, openssl, jsonwebtoken |
| C# | `System.Security.Cryptography`, `SslProtocols`, `SecurityAlgorithms`, BouncyCastle |
| Java, Kotlin, Scala, Groovy | JCA `getInstance` calls, BouncyCastle, java-jwt, jjwt, Guava and commons-codec hashes |
| JavaScript, TypeScript, Vue, Svelte | Node `crypto`, WebCrypto, node-rsa, elliptic, noble, forge, crypto-js, tweetnacl |
| PHP | `hash`, `openssl_*`, `sodium_*`, phpseclib, cose-lib |
| Ruby | `OpenSSL`, `Digest`, RbNaCl, ed25519 |
| Swift | CryptoKit, CommonCrypto, Security framework key types |
| Keys and certificates | PEM, DER, OpenSSH and JKS, with key sizes and certificate dates |
| Configuration | nginx, Apache, HAProxy, OpenSSL and OpenSSH |
| Infrastructure | Terraform, CloudFormation, cert-manager: key specs and minimum TLS versions |
| Scripts | `openssl`, `ssh-keygen`, `keytool`, `certbot` and checksum commands in shell scripts, Dockerfiles, Makefiles and CI definitions |

JOSE algorithm names such as `RS256`, and TLS cipher suite names, are recognized in every
language. So are the names that passkey libraries use, such as `COSEAlgorithmIdentifier.ES256`.
So are their numbers, as in `{ type: "public-key", alg: -7 }`.

## What it found on real repositories

paramiko, the Python SSH library, at `e930732` without its tests, 47 files scanned. The
full CBOM is in [paramiko-cbom.json](paramiko-cbom.json). Curves are folded together here:

```
QUANTUM VULNERABLE
  RSA       8 occurrences
  ECDSA     8 occurrences
  ECDH      8 occurrences
  X25519    7 occurrences
  Ed25519   4 occurrences
ALREADY BROKEN
  SHA-1     7 occurrences
  MD5       5 occurrences
  3DES      4 occurrences
POST-QUANTUM
  ML-KEM-768  3 occurrences

35 quantum-vulnerable findings across 7 files: 29 uses, 6 bare imports.
```

It also lists eight modular exponentiations in `kex_gex.py` and `kex_group14.py`, which is
paramiko's hand-written Diffie-Hellman.

golang-jwt/jwt at `fbcecfe` without its tests, 28 files scanned: 21 quantum-vulnerable
findings across 8 files, next to the ML-DSA support it already has.

Neither of these is a criticism of either library. Both are doing exactly what every
library does today. That is the point.

## How much it finds

The corpus in `tests/corpus` is 1,262 places in 20 public repositories where an algorithm is
in use. The labels were made with a different scanner and a language model reading the code,
and have been checked by sampling, not one by one. Ratchet reports 98% of them. Most of what it misses is a
project's own wrapper around a hash, such as Ansible's `module.sha1(path)`, where it reports
the wrapper's definition and not each call to it.

```
python3 tests/corpus/measure.py --misses
```

That is recall on code the rules have been tuned against, so expect less on code nobody has
looked at. Reading Nextcloud by hand, before any rule had been tuned on it, turned up 17 lines
that Ratchet had missed. It now finds 15 of them. The other two are a default and a menu that
offer a key size of 1,024 bits, and it reports that size where the key is made.

## How often it is wrong

In 24 public repositories that were not used to write or tune the rules, 1 of 214 sampled
findings that would fail a build was wrong: 0.5%, with a 95% interval of 0.1% to 2.6%. It named
ECDSA for a P-256 key that is used for ECDH. None of 86 sampled findings of MD5, SHA-1 and
other broken algorithms was wrong. A language model judged them by reading the code, so treat
the rate as an estimate.

The sample was drawn before the rules for passkeys, phpseclib and `openssl_pkey_new` were
added, and the wrong finding has since been fixed. Those rules were checked on 18 other
repositories. They added 1,164 findings there, mostly in passkey libraries, and none was wrong:
a script compared 1,063 with the name or number on the line, and the other 101 were read.

Right is not the same as worth fixing. Of the 214, 68% were in tests, examples or development
tools, 6% only defined or converted an algorithm's name, and 7% were in bundled lists of
public certificate authorities. Use `--exclude` or `.ratchetignore` to leave those out.

```
python3 tests/corpus/false_alarms.py
```

## In continuous integration

Failing on everything is only useful once you have nothing left. Until then, stop the
number going up:

```
python3 ratchet.py . --cbom baseline.json                       # once, then commit it
python3 ratchet.py . --baseline baseline.json --fail-on-new     # exit 1 if any was added
python3 ratchet.py . --fail-on-vulnerable                       # exit 1 if there is any
```

Comparison is by algorithm and file, so moving code within a file is not a change.
Write the baseline again after upgrading Ratchet, because a newer version finds more.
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

For findings in GitHub code scanning, `--sarif FILE`, or `sarif: FILE` in the Action, writes
SARIF 2.1.0 for `github/codeql-action/upload-sarif`.

A finding that has been looked at and is staying can be marked where it is, on the same
line or in a comment on the line above. A reason is required:

```python
key = rsa.newkeys(1024)  # ratchet: accept test vectors, never deployed
```

For whole files, put a `.ratchetignore` in the directory being scanned. Every rule needs a
reason after ` -- `, and a line that Ratchet does not understand stops the scan:

```
skip docs/examples/ -- samples shown in the documentation, not shipped
accept MD5 src/cache/** -- cache keys, never compared against secrets
```

Accepted findings do not fail a gate. They stay in the CBOM, and the reason is printed in
the report and in the pull request summary, where a reviewer will see it. So is every rule in
`.ratchetignore`, with the number of files or findings it covered. Globs are the same as for
`--exclude`, and `*` matches across directories.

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

Each kind of patch has been run against a live service: nginx 1.31, Apache 2.4.66, HAProxy
3.2, OpenSSH 10.6, an OpenSSL 3.5 server reading a patched `openssl.cnf`, and a Go 1.27
server. A current client moved to the hybrid group, and a client limited to the classical
ones still connected.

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
not. Key sizes and curves are read from arguments and from constants.

The other languages have no parser here. A small lexer separates code from comments and
strings, imports decide which rules apply, and argument lists are split properly, so calls
can span lines.

Constants are followed into other files of the scanned tree where the language says which file
that is: Python, JavaScript, Java and Rust imports, C `#include "..."`, and Go packages.
Terraform variables take their value from `terraform.tfvars`, `*.auto.tfvars` or their
default, and CloudFormation parameters from their default.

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
properties, and files that could not be scanned are listed in the metadata. So is NIST's
timetable from [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), for the algorithms it
names: deprecated after 2030, disallowed after 2035. It does not name X25519, which
therefore carries no date. X25519 is quantum broken all the same.

Key material is never copied into the output.

## Limitations, stated plainly

Because they will come up in the first conversation with anyone technical.

Dynamically constructed cryptography is reported as unresolved when the call is one Ratchet
knows, such as `MessageDigest.getInstance(name)`. When the call is a wrapper it does not
know, it is missed.

Hand-rolled cryptography is only caught by its modular exponentiation: three-argument `pow`
in Python, and the usual big-integer call in the other languages, JavaScript and Swift
excepted. It is listed as unresolved, and it can be something harmless. Hand-rolled elliptic
curves, ciphers and hashes are invisible.

An EC key by itself does not say whether it signs or agrees. Ratchet guesses from the rest
of the file and falls back to ECDSA. Both are quantum broken, but the replacements differ.
The same goes for EC keys and certificates on disk.

Only Python is really parsed. In C, a `#define` that is a plain number or string is
followed and other macros are not. `#if 0` is honored and every other condition is taken as
true. In Rust, a call that needs type inference to understand is missed. In Terraform, module
inputs, other `.tfvars` files and provider defaults are not read, so a default is reported
even where a deployment overrides it. The same goes for CloudFormation parameters.

Commands are found where a shell would run them, and where a program starts one with
something like `subprocess.run(["openssl", ...])`. A command built up in a variable is not. A
checksum such as `sha1sum` is reported even when it only checks a download.

PHP's `openssl_sign` takes any kind of key, so it is listed as unresolved.

In Ruby, PHP and Swift, a constant defined in another file is not followed, so an algorithm it
names is unresolved and a key size it holds is not found. In C# it is followed only from a
class in the same directory. A value that is computed, or passed in by a caller, is not
found in any language.

Algorithms outside the registry, such as Whirlpool, are unresolved when a known call names
them and not reported otherwise. HQC is not there because NIST has not published its standard yet. In
configuration, keyword groups such as `HIGH` are listed as unresolved, because the installed
OpenSSL decides what they mean. Software defaults that are never written down are not found.

`vendor`, `node_modules`, `testdata`, `build`, `dist`, virtual environments and hidden
directories are skipped, along with symbolic links. Vendored code is still code you ship:
`--include-vendored` scans `vendor`, `node_modules` and `site-packages` too.

Encrypted keys and PKCS #12 keystores are listed but not opened. JKS keystores give up their
certificates without a password, and secret keys inside them stay unread. Hardware security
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
