"""Every fixture line says what it expects. Anything else on any line is a failure.

A marker is a trailing comment: `expect: RSA-2048, SHA-1`. Lines with no marker must
produce nothing, which is what keeps false positives out.
"""

import os
import re
import shutil
import subprocess
import tempfile
import unittest

import ratchet

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
MARKER = re.compile(r"(?:#|//)\s*expect:\s*(.+?)\s*$")


def expected(path):
    with open(path, encoding="utf-8") as fh:
        return {(n, label.strip()) for n, line in enumerate(fh, 1)
                for m in [MARKER.search(line)] if m for label in m.group(1).split(",")}


def scan_text(name, text):
    with tempfile.TemporaryDirectory() as root:
        with open(os.path.join(root, name), "w", encoding="utf-8") as fh:
            fh.write(text)
        return ratchet.walk(root)


class Fixtures(unittest.TestCase):
    maxDiff = None

    def test_every_line(self):
        checked = 0
        for kind in ("python", "go", "java", "js", "config", "c", "csharp", "rust", "ruby", "php", "swift",
                     "infra"):
            root = os.path.join(FIXTURES, kind)
            scan = ratchet.walk(root)
            self.assertEqual(scan.skipped, [])
            for name in sorted(os.listdir(root)):
                with self.subTest(fixture=f"{kind}/{name}"):
                    found = {(f.line, f.label) for f in scan.findings if f.path == name}
                    self.assertEqual(found, expected(os.path.join(root, name)))
                    checked += 1
        self.assertGreater(checked, 29)

    def test_keys_and_certificates(self):
        scan = ratchet.walk(os.path.join(FIXTURES, "keys"))
        found = {}
        for f in scan.findings:
            found.setdefault(f.path, set()).add(f.label)
        self.assertEqual(found, {
            "rsa.crt": {"RSA-2048"},
            "rsa-sha1.pem": {"RSA-2048", "SHA-1"},
            "ec.der": {"ECDSA-P-384"},
            "mldsa.pem": {"ML-DSA-65"},
            "x25519.pub": {"X25519"},
            "authorized_keys": {"RSA-3072", "Ed25519"},
            "store.p12": {"UNRESOLVED"},
            "trust.jks": {"RSA-2048", "ECDSA-P-384"},
        })
        certs = {c.path: c for c in scan.certificates}
        self.assertEqual(certs["rsa.crt"].fields["subjectName"], "C=US, O=Ratchet, CN=rsa.fixture")
        self.assertEqual(certs["mldsa.pem"].fields["notValidAfter"], "2036-01-01T00:00:00+00:00")

    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_private_keys(self):
        """Generated here so that no private key is ever committed."""
        cases = {
            "rsa.pem": (["genrsa", "2048"], "RSA-2048"),
            "ec.pem": (["ecparam", "-name", "prime256v1", "-genkey", "-noout"], "ECDSA-P-256"),
            "ed.pem": (["genpkey", "-algorithm", "ed25519"], "Ed25519"),
            "enc.pem": (["genpkey", "-algorithm", "ed25519", "-aes256", "-pass", "pass:fixture"], "UNRESOLVED"),
        }
        with tempfile.TemporaryDirectory() as root:
            for name, (command, _) in cases.items():
                subprocess.run(["openssl", command[0], "-out", os.path.join(root, name), *command[1:]],
                               check=True, capture_output=True)
            scan = ratchet.walk(root)
            self.assertEqual({f.path: f.label for f in scan.findings},
                             {name: label for name, (_, label) in cases.items()})
            for f in scan.findings:
                self.assertRegex(f.snippet, r"^-----BEGIN [A-Z ]+-----$")

    def test_corrupt_keys_are_reported_and_do_not_crash(self):
        body = "MIIBCgKCAQEA" + "A" * 20
        scan = scan_text("a.pem", f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n")
        self.assertEqual([f.label for f in scan.findings], ["UNRESOLVED"])
        with open(os.path.join(FIXTURES, "keys", "ec.der"), "rb") as fh:
            whole = fh.read()
        for n in range(len(whole)):
            ratchet.scan_key_file("x.der", whole[:n])
            ratchet.scan_key_file("x.der", whole[:n] + bytes([whole[n] ^ 0xFF]) + whole[n + 1:])


class Regressions(unittest.TestCase):
    def labels(self, name, text):
        return sorted(f.label for f in scan_text(name, text).findings)

    def test_import_is_reported_only_without_a_call(self):
        kinds = [f.kind for f in scan_text("a.go", 'import "crypto/rsa"\n\nvar k *rsa.PublicKey\n').findings]
        self.assertEqual(kinds, ["import"])

    def test_constant_rebound_is_not_trusted(self):
        text = 'import hashlib\nA = "md5"\nA = pick()\nhashlib.new(A)\n'
        self.assertEqual(self.labels("a.py", text), ["UNRESOLVED"])
        text = 'import hashlib\nA = "md5"\ndef f(A):\n    hashlib.new(A)\n'
        self.assertEqual(self.labels("a.py", text), ["UNRESOLVED"])

    def test_local_module_named_rsa(self):
        with tempfile.TemporaryDirectory() as root:
            for name, text in (("rsa.py", ""), ("a.py", "import rsa\nrsa.newkeys(512)\n")):
                with open(os.path.join(root, name), "w") as fh:
                    fh.write(text)
            self.assertEqual(ratchet.walk(root).findings, [])

    def test_line_numbers_survive_form_feeds_and_crlf(self):
        scan = scan_text("a.js", "const c = require('crypto');\r\n\x0c\r\nc.createHash('md5');\r\n")
        self.assertEqual([(f.line, f.label) for f in scan.findings], [(3, "MD5")])

    def test_files_that_do_not_parse_are_listed(self):
        scan = scan_text("old.py", "print 'python 2'\n")
        self.assertEqual(scan.files, 0)
        self.assertEqual(scan.skipped[0][0], "old.py")

    def test_truncated_keystores_do_not_crash(self):
        with open(os.path.join(FIXTURES, "keys", "trust.jks"), "rb") as fh:
            whole = fh.read()
        for n in range(0, len(whole), 7):
            ratchet.scan_keystore("x.jks", whole[:n])
            ratchet.scan_keystore("x.jks", whole[:n] + b"\xff" + whole[n + 1:])

    def test_rust_module_shadows_crate(self):
        self.assertEqual(self.labels("a.rs", "mod rsa;\nfn f() { rsa::sign(k); }\n"), [])
        self.assertEqual(self.labels("a.rs", "fn f() { rsa::PrivateKey::new(&mut r, 1024); }\n"), ["RSA-1024"])

    def test_c_declarations_are_not_calls(self):
        for text in ("RSA *RSA_generate_key(int bits);", "int\nRSA_sign(int t);", "extern int ECDSA_sign(void);"):
            self.assertEqual(self.labels("a.c", text + "\n"), [], text)
        for text in ("x = RSA_sign(1);", "return RSA_sign(1);", "#endif\nRSA_sign(1);",
                     "if (!RSA_sign(1)) f();", "(void)RSA_sign(1);"):
            self.assertEqual(self.labels("a.c", text + "\n"), ["RSA"], text)

    def test_unrelated_yaml_and_json_are_not_counted(self):
        self.assertEqual(scan_text("package.json", '{"KeySpec": "RSA_2048"}').files, 0)
        self.assertEqual(scan_text("a.json", '{"Type": "AWS::KMS::Key", "KeySpec": "RSA_2048"}').files, 1)

    def test_exclude(self):
        scan = ratchet.walk(FIXTURES, ["keys", "js/*", "*.java"])
        self.assertFalse([f.path for f in scan.findings
                          if f.path.startswith(("keys/", "js/")) or f.path.endswith(".java")])
        self.assertTrue([f for f in scan.findings if f.path.startswith("python/")])


class Registry(unittest.TestCase):
    def test_entries_are_complete(self):
        for name, spec in ratchet.ALGORITHMS.items():
            with self.subTest(algorithm=name):
                self.assertTrue(spec["source"])
                self.assertIn(spec["quantum"], ("broken", "reduced", "safe", "unknown", "n/a"))
                self.assertIn(spec["classical"], ("ok", "broken", "unknown"))

    def test_buckets_from_contributing(self):
        by = {s: {k for k, v in ratchet.ALGORITHMS.items() if v["quantum"] == s} for s in ("broken", "safe")}
        self.assertEqual(by["broken"], {"RSA", "ECDSA", "ECDH", "Ed25519", "Ed448", "X25519", "X448", "DH", "DSA", "ElGamal"})
        self.assertEqual(by["safe"], {"ML-KEM", "ML-DSA", "SLH-DSA"})
        weak = {k for k, v in ratchet.ALGORITHMS.items() if v["classical"] == "broken" and "protocol" not in v}
        self.assertEqual(weak, {"MD5", "SHA-1", "DES", "3DES", "RC4", "MD2", "MD4", "Blowfish", "RC2"})


if __name__ == "__main__":
    unittest.main()
