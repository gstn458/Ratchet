# Contributing to Ratchet

## Changing the algorithm registry

The registry is the part of Ratchet that makes a claim about cryptography. Everything
else is plumbing. A wrong entry does not produce a crash, it produces a confident,
plausible, wrong answer in a document somebody files for compliance. That is the worst
failure mode this project has, so registry changes are held to a different standard
than code changes.

Any pull request touching the registry must state, for each entry it adds or changes:

- The algorithm, and the exact parameter set where that matters.
- The claim being made. Which of the three buckets it lands in, and why.
- A citation to a NIST publication, an RFC, or equivalent primary source. Not a blog
  post, not a vendor page, not an AI-generated summary.
- The migration target, with the standard it comes from.

The three buckets are not interchangeable and a PR that blurs them will be rejected:

**Quantum broken.** Shor's algorithm defeats it outright. RSA, ECDSA, ECDH, Ed25519,
X25519, finite-field Diffie-Hellman, DSA, ElGamal, SM2, GOST R 34.10.

**Already broken.** Weak today, independent of quantum. MD2, MD4, MD5, SHA-1, DES,
3DES, RC2, RC4, Blowfish, CAST5, IDEA, Magma.
These are usually the more urgent finding, and conflating them with the first bucket
is the most common mistake people make in this space.

**Reduced.** Grover gives a quadratic speedup only. AES-256, SHA-256. Recorded, not
flagged. Reporting these as vulnerabilities destroys the tool's credibility with
exactly the people whose opinion matters.

If you are not sure which bucket something belongs in, open an issue rather than a PR.
Being unsure is useful information and I would rather discuss it than review a guess.

## Changing detection rules

Every detection change needs a fixture in `tests/fixtures` that would have caught the
bug, committed in the same PR. A rule without a fixture will be asked for one.

Fixtures are ordinary source files. A trailing comment says what a line must produce:

```python
hashlib.new("SHA-1")  # expect: SHA-1
record.md5()
```

The comparison is exact, so a line with no marker that produces a finding is a failure too.
Add the near miss next to the hit. A new pattern must also stay fast on hostile input,
because Ratchet runs on other people's pull requests. Never commit a private key, even a throwaway one. The
tests generate those with `openssl`.

Precision matters more than recall for anything that gates CI or generates a pull
request. Recall matters more for the inventory. These are separate code paths with
separate thresholds, and a change that improves one at the cost of the other should
say so explicitly. In the code that line is `Finding.gates`: imports, unresolved
findings, accepted findings and model suggestions go in the inventory and never fail a build.

## Measuring

`python3 tests/corpus/measure.py --misses` scans 20 pinned public repositories and compares
the result with 1,262 labelled call sites. CI fails when recall drops below 97%. If a
label is wrong, correct it in `tests/corpus/labels.json` and say why in the commit message.

`python3 tests/corpus/false_alarms.py` prints the false alarm rate from the judgements in
`tests/corpus/judged.json`. They describe commit `16b8bcd` and do not update themselves. Later
rules have been tuned on some of those repositories, so to measure again, draw a new sample from repositories the rules have not been tuned on.

## Releasing

1. Set `VERSION` in `ratchet.py` and add a section for it to `CHANGELOG.md`.
2. Merge, then tag that commit on `main`: `git tag v0.4.0 && git push origin v0.4.0`.
3. The release workflow checks the tag, runs the tests, builds the packages and drafts a
   GitHub release. Read the draft and publish it. Listing the Action on the Marketplace is a
   checkbox on that page.

## Known limitations

The limitations section of the README is load-bearing, not boilerplate. If your change
removes a limitation, delete it from that list. If your change adds one, add it. A
security tool that overstates its coverage is worse than one that admits a gap.

## Reporting a false positive or false negative

Open an issue with the smallest source snippet that reproduces it, the language, and
what you expected. False negatives are more valuable to me than false positives, and
hand-rolled cryptography that Ratchet walks straight past is the most valuable of all.
