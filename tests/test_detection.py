"""Every fixture line says what it expects. Anything else on any line is a failure.

A marker is a trailing comment: `expect: RSA-2048, SHA-1`. Lines with no marker must
produce nothing, which is what keeps false positives out.
"""

import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest import mock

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
                     "infra", "shell"):
            root = os.path.join(FIXTURES, kind)
            scan = ratchet.walk(root)
            self.assertEqual(scan.skipped, [])
            for name in sorted(os.listdir(root)):
                with self.subTest(fixture=f"{kind}/{name}"):
                    found = {(f.line, f.label) for f in scan.findings if f.path == name}
                    self.assertEqual(found, expected(os.path.join(root, name)))
                    checked += 1
        self.assertGreater(checked, 38)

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

    def test_hostile_files_stay_quick(self):
        php = "<?php\nuse phpseclib3\\Crypt\\RSA;\n"
        cases = [(ratchet.scan_php, php + "<<<A\n" * 20000),
                 (ratchet.scan_php, php + "".join(f"use phpseclib3\\Crypt\\RSA as R{i};\n" for i in range(5000)) + "new R1();" * 3000),
                 (ratchet.scan_php, php + "function f(){" + "$b=1024;RSA::createKey($b);openssl_pkey_new($b);" * 2000),
                 (ratchet.scan_java, "cose" * 40000)]
        for scan, text in cases:
            with self.subTest(text[:60]):
                start = time.perf_counter()
                scan("/nowhere/a", text)
                self.assertLess(time.perf_counter() - start, 10)      # well under a second, unless it is quadratic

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

    def test_python_constants_from_other_files(self):
        files = {
            "app/settings.py": "ALG = 'md5'\nBITS = 3072\nTWICE = 1024\nTWICE = 2048\ndef f():\n    INNER = 512\n",
            "app/sub/a.py": "import rsa\nfrom ..settings import BITS\nrsa.newkeys(BITS)\n",
            "app/b.py": "import hashlib\nfrom app import settings\nhashlib.new(settings.ALG)\n",
            "app/c.py": "import rsa\nimport app.settings as s\nrsa.newkeys(s.TWICE)\nrsa.newkeys(s.INNER)\n",
            "app/d.py": "import rsa\nfrom app.settings import BITS\ndef f(BITS):\n    rsa.newkeys(BITS)\n",
            "app/e.py": "import rsa\nfrom ....settings import BITS\nrsa.newkeys(BITS)\n",
        }
        with tempfile.TemporaryDirectory() as root:
            for name, text in files.items():
                os.makedirs(os.path.dirname(os.path.join(root, name)), exist_ok=True)
                with open(os.path.join(root, name), "w") as fh:
                    fh.write(text)
            found = {f.path: f.label for f in ratchet.walk(root).findings}
        self.assertEqual(found, {"app/sub/a.py": "RSA-3072", "app/b.py": "MD5", "app/c.py": "RSA",
                                 "app/d.py": "RSA", "app/e.py": "RSA"})

    def test_constants_outside_the_scanned_tree_are_not_read(self):
        with tempfile.TemporaryDirectory() as root:
            os.mkdir(os.path.join(root, "scan"))
            for name, text in (("settings.py", "BITS = 512\n"),
                               ("scan/a.py", "import rsa\nfrom settings import BITS\nrsa.newkeys(BITS)\n"),
                               ("scan/b.py", "import rsa\nfrom ..settings import BITS\nrsa.newkeys(BITS)\n")):
                with open(os.path.join(root, name), "w") as fh:
                    fh.write(text)
            os.mkdir(os.path.join(root, "outside"))
            with open(os.path.join(root, "outside", "conf.py"), "w") as fh:
                fh.write("BITS = 512\n")
            os.symlink(os.path.join(root, "outside"), os.path.join(root, "scan", "linked"))
            with open(os.path.join(root, "scan", "c.py"), "w") as fh:
                fh.write("import rsa\nfrom linked.conf import BITS\nrsa.newkeys(BITS)\n")
            labels = {f.label for f in ratchet.walk(os.path.join(root, "scan")).findings}
        self.assertEqual(labels, {"RSA"})

    def test_shell_command_over_several_lines(self):
        found = scan_text("a.sh", "true\nopenssl req \\\n  -newkey rsa:4096 \\\n  -sha1\n").findings
        self.assertEqual([(f.line, f.label) for f in found], [(2, "RSA-4096"), (2, "SHA-1")])

    def test_shell_variable_set_twice_is_not_trusted(self):
        for other in ("for BITS in 1 2; do", "  b) BITS=$OPTARG ;;", "read -r BITS", "BITS=1024"):
            self.assertEqual(self.labels("a.sh", f"BITS=2048\n{other}\nopenssl genrsa $BITS\n"), ["RSA"], other)
        self.assertEqual(self.labels("a.sh", "shasum=$(cat f)\n"), [])

    def test_one_hostile_file_does_not_stop_the_scan(self):
        with tempfile.TemporaryDirectory() as root:
            for name, text in (("a.py", "f(" * 100000), ("b.py", "import rsa\nrsa.newkeys(2048)\n")):
                with open(os.path.join(root, name), "w") as fh:
                    fh.write(text)
            scan = ratchet.walk(root)
        self.assertEqual([f.label for f in scan.findings], ["RSA-2048"])
        self.assertEqual([path for path, _ in scan.skipped], ["a.py"])

    def scan_tree(self, files, **options):
        """{path: labels} for a directory holding these files."""
        with tempfile.TemporaryDirectory() as root:
            for name, text in files.items():
                os.makedirs(os.path.dirname(os.path.join(root, name)), exist_ok=True)
                with open(os.path.join(root, name), "w") as fh:
                    fh.write(text)
            found = {}
            for f in ratchet.walk(root, **options).findings:
                found.setdefault(f.path, []).append(f.label)
            return found

    def test_go_constants_from_other_files(self):
        use = 'package a\nimport (\n"crypto/rsa"\n"example.com/m/conf"\n"other.org/x/conf2"\n)\n'
        self.assertEqual(self.scan_tree({
            "go.mod": "module example.com/m\n",
            "conf/conf.go": "package conf\nconst Bits = 4096\n",
            "a/const.go": "package a\nconst (\n\tsize = 3072\n)\nvar loose = 1024\n",
            "a/same.go": use + "func f() { rsa.GenerateKey(r, size) }\n",
            "a/package.go": use + "func f() { rsa.GenerateKey(r, conf.Bits) }\n",
            "a/param.go": use + "func f(size int) { rsa.GenerateKey(r, size) }\n",
            "a/local.go": use + "func f() { size, err := g(); rsa.GenerateKey(r, size) }\n",
            "a/var.go": use + "func f() { rsa.GenerateKey(r, loose) }\n",
            "a/foreign.go": use + "func f() { rsa.GenerateKey(r, conf2.Bits) }\n",
        }), {"a/same.go": ["RSA-3072"], "a/package.go": ["RSA-4096"], "a/param.go": ["RSA"],
             "a/local.go": ["RSA"], "a/var.go": ["RSA"], "a/foreign.go": ["RSA"]})

    def test_c_macros_from_included_headers(self):
        call = "void f(void) { RSA_generate_key_ex(r, BITS, e, 0); }\n"
        self.assertEqual(self.scan_tree({
            "include/conf.h": "#define BITS 3072\nstatic int LOOSE = 1024;\n",
            "src/a.c": '#include "conf.h"\n' + call,
            "src/b.c": call,
            "src/c.c": '#include "conf.h"\n' + call.replace("BITS", "LOOSE"),
        }), {"src/a.c": ["RSA-3072"], "src/b.c": ["RSA"], "src/c.c": ["RSA"]})

    def test_java_constants_from_other_classes(self):
        def use(imports, value, alg='"RSA"'):
            return (f"package com.x.app;\n{imports}\nclass A {{ void f() {{ KeyPairGenerator g = "
                    f"KeyPairGenerator.getInstance({alg}); g.initialize({value}); }} }}\n")
        self.assertEqual(self.scan_tree({
            "src/com/x/conf/Keys.java": 'package com.x.conf;\nclass Keys { static final int BITS = 3072; '
                                        'static final String ALG = "DSA"; static int loose = 1; }\n',
            "src/com/x/app/Near.java": "class Near { public static final int BITS = 4096; }\n",
            "src/com/x/app/A.java": use("import com.x.conf.Keys;", "Keys.BITS"),
            "src/com/x/app/B.java": use("", "Near.BITS"),
            "src/com/x/app/C.java": use("import static com.x.conf.Keys.BITS;", "BITS"),
            "src/com/x/app/D.java": use("import com.x.conf.Keys;", "Keys.BITS", "Keys.ALG"),
            "src/com/x/app/E.java": use("", "Keys.BITS"),
        }), {"src/com/x/app/A.java": ["RSA-3072"], "src/com/x/app/B.java": ["RSA-4096"],
             "src/com/x/app/C.java": ["RSA-3072"], "src/com/x/app/D.java": ["DSA-3072"],
             "src/com/x/app/E.java": ["RSA"]})

    def test_js_constants_from_other_modules(self):
        crypto = "const crypto = require('crypto');\n"
        self.assertEqual(self.scan_tree({
            "lib/conf.js": "const ALG = 'md5';\nlet other = 'sha1';\nother = x;\nmodule.exports = { ALG };\n",
            "lib/conf2/index.ts": "export const ALG = 'sha1';\n",
            "lib/a.js": crypto + "const { ALG } = require('./conf');\ncrypto.createHash(ALG);\n",
            "lib/b.js": crypto + "const conf = require('./conf.js');\ncrypto.createHash(conf.ALG);\n",
            "lib/c.ts": "import crypto from 'crypto';\nimport { ALG } from './conf2';\ncrypto.createHash(ALG);\n",
            "lib/d.js": crypto + "const { ALG } = require('conf');\ncrypto.createHash(ALG);\n",
        }), {"lib/a.js": ["MD5"], "lib/b.js": ["MD5"], "lib/c.ts": ["SHA-1"], "lib/d.js": ["UNRESOLVED"]})

    def test_rust_constants_from_other_modules(self):
        self.assertEqual(self.scan_tree({
            "src/lib.rs": "mod conf;\n",
            "src/conf.rs": "pub const BITS: usize = 3072;\n",
            "src/net/a.rs": "use rsa::RsaPrivateKey;\nuse crate::conf::BITS;\nfn f() { RsaPrivateKey::new(&mut r, BITS); }\n",
            "src/net/b.rs": "use rsa::RsaPrivateKey;\nfn f() { RsaPrivateKey::new(&mut r, crate::conf::BITS); }\n",
            "src/net/c.rs": "use rsa::RsaPrivateKey;\nfn f() { RsaPrivateKey::new(&mut r, BITS); }\n",
        }), {"src/net/a.rs": ["RSA-3072"], "src/net/b.rs": ["RSA-3072"], "src/net/c.rs": ["RSA"]})

    def test_tfvars_override_defaults(self):
        main = ('variable "bits" {\n  default = 2048\n}\nresource "tls_private_key" "k" {\n'
                '  algorithm = "RSA"\n  rsa_bits = var.bits\n}\n')
        self.assertEqual(self.scan_tree({
            "a/main.tf": main, "a/terraform.tfvars": "bits = 3072\n",
            "b/main.tf": main, "b/terraform.tfvars": "bits = 3072\n", "b/x.auto.tfvars": "bits = 4096\n",
            "c/main.tf": main, "c/prod.tfvars": "bits = 4096\n",
        }), {"a/main.tf": ["RSA-3072"], "b/main.tf": ["RSA-4096"], "c/main.tf": ["RSA-2048"]})

    def test_parallel_scan_is_the_same(self):
        files = {f"d{n % 7}/f{n}.py": f"import hashlib, rsa\nrsa.newkeys({1024 + n})\n" for n in range(60)}
        files["bad.py"] = "def ("
        serial = self.scan_tree(files)
        with mock.patch.object(ratchet, "PARALLEL_FROM", 1):
            self.assertEqual(list(self.scan_tree(files, jobs=3).items()), list(serial.items()))
        with mock.patch.object(ratchet, "PARALLEL_FROM", 1), \
                mock.patch("concurrent.futures.ProcessPoolExecutor", side_effect=OSError):
            self.assertEqual(self.scan_tree(files, jobs=3), serial)
        self.assertEqual(len(serial), 60)

    def test_vendored_code_is_opt_in(self):
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "vendor"))
            with open(os.path.join(root, "vendor", "a.py"), "w") as fh:
                fh.write("import rsa\nrsa.newkeys(2048)\n")
            self.assertEqual(ratchet.walk(root).findings, [])
            self.assertEqual([f.label for f in ratchet.walk(root, vendored=True).findings], ["RSA-2048"])

    def test_stray_backtick_does_not_hide_the_file(self):
        text = "const c = require('crypto');\nconst s = `${a}`;\n// fine\nconst j = <p>it`s</p>;\nc.createHash('md5');\n"
        self.assertEqual(self.labels("a.jsx", text), ["MD5"])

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
        self.assertEqual(by["broken"], {"RSA", "ECDSA", "ECDH", "Ed25519", "Ed448", "X25519", "X448", "DH", "DSA", "ElGamal",
                                        "SM2", "GOST-34.10"})
        self.assertEqual(by["safe"], {"ML-KEM", "ML-DSA", "SLH-DSA", "LMS", "XMSS"})
        weak = {k for k, v in ratchet.ALGORITHMS.items() if v["classical"] == "broken" and "protocol" not in v}
        self.assertEqual(weak, {"MD5", "SHA-1", "DES", "3DES", "RC4", "MD2", "MD4", "Blowfish", "RC2", "CAST5", "IDEA", "Magma"})


if __name__ == "__main__":
    unittest.main()
