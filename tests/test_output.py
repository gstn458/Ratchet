"""CBOM, baseline, gates, patches, triage and the command line."""

import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

import ratchet

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = ratchet.main(list(argv))
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


class TempRepo(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)

    def write(self, name, text):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        return path

    def read(self, name):
        with open(os.path.join(self.root, name), encoding="utf-8", newline="") as fh:
            return fh.read()


class Cbom(unittest.TestCase):
    def setUp(self):
        self.bom = ratchet.build_cbom(ratchet.walk(FIXTURES), FIXTURES)

    def test_references_resolve_and_are_unique(self):
        refs = [c["bom-ref"] for c in self.bom["components"]]
        self.assertEqual(len(refs), len(set(refs)))
        certs = [c["cryptoProperties"]["certificateProperties"] for c in self.bom["components"]
                 if c["cryptoProperties"]["assetType"] == "certificate"]
        self.assertEqual(len(certs), 6)
        for props in certs:
            self.assertIn(props["signatureAlgorithmRef"], refs)
            self.assertIn(props["subjectPublicKeyRef"], refs)

    def test_security_levels(self):
        levels = {c["name"]: c["cryptoProperties"].get("algorithmProperties", {}).get("nistQuantumSecurityLevel")
                  for c in self.bom["components"]}
        for name, level in (("RSA-2048", 0), ("MD5", 0), ("AES-128", 1), ("AES-256", 5), ("SHA-256", 2),
                            ("ML-KEM-768", 3), ("AES", None), ("UNRESOLVED", None)):
            self.assertEqual(levels[name], level, name)

    def test_every_occurrence_is_listed(self):
        for c in self.bom["components"]:
            for p in c.get("properties", []):
                if p["name"] == "ratchet:occurrence_count":
                    self.assertEqual(int(p["value"]), len(c["evidence"]["occurrences"]))


class CommandLine(TempRepo):
    def test_gate_ignores_imports_and_unresolved(self):
        self.write("a.go", 'import "crypto/rsa"\n\nvar k *rsa.PublicKey\n')
        self.write("a.py", "pow(g, x, p)\n")
        self.assertEqual(run(self.root, "--fail-on-vulnerable")[0], 0)
        self.write("b.py", "import rsa\nrsa.newkeys(2048)\n")
        self.assertEqual(run(self.root, "--fail-on-vulnerable")[0], 1)
        self.assertEqual(run(self.root)[0], 0)

    def test_baseline(self):
        self.write("a.py", "import rsa\nrsa.newkeys(2048)\n")
        base = os.path.join(self.root, "base.json")
        self.assertEqual(run(self.root, "--cbom", base)[0], 0)
        # Moving a line is not a change. Neither is adding a hash.
        self.write("a.py", "import rsa\nimport hashlib\n\n\nrsa.newkeys(2048)\nhashlib.md5()\n")
        code, out, _ = run(self.root, "--baseline", base, "--fail-on-new")
        self.assertEqual(code, 0)
        self.assertIn("No change", out)
        self.write("b.py", "import rsa\nrsa.newkeys(2048)\n")
        summary = os.path.join(self.root, "summary.md")
        code, out, _ = run(self.root, "--baseline", base, "--fail-on-new", "--markdown", summary)
        self.assertEqual(code, 1)
        self.assertRegex(out, r"\+1\s+RSA-2048\s+b\.py")
        self.assertIn("| RSA-2048 | `b.py` | 1 |", self.read("summary.md"))
        os.remove(os.path.join(self.root, "a.py"))
        os.remove(os.path.join(self.root, "b.py"))
        code, out, _ = run(self.root, "--baseline", base, "--fail-on-new")
        self.assertEqual(code, 0)
        self.assertIn("REMOVED", out)

    def test_json_is_only_json(self):
        self.write("a.py", "import rsa\nrsa.newkeys(2048)\n")
        _, out, _ = run(self.root, "--json", "--cbom", os.path.join(self.root, "x.json"))
        self.assertEqual(json.loads(out)["bomFormat"], "CycloneDX")

    def test_accepted_findings_stay_in_the_inventory_and_do_not_gate(self):
        self.write("a.py", "import rsa\nrsa.newkeys(2048)  # ratchet: accept test vectors only\n")
        self.write("b.go", 'import "crypto/rsa"\n\n// ratchet: accept legacy peer, ticket 12\n'
                           "var k, _ = rsa.GenerateKey(r, 2048)\n")
        cbom, summary = os.path.join(self.root, "c.json"), os.path.join(self.root, "s.md")
        code, out, _ = run(self.root, "--fail-on-vulnerable", "--cbom", cbom, "--markdown", summary)
        self.assertEqual(code, 0)
        self.assertRegex(out, r"RSA-2048\s+a\.py:2\s+test vectors only")
        self.assertIn("legacy peer, ticket 12", self.read("s.md"))
        self.assertIn("2 accepted", out)
        bom = json.loads(self.read("c.json"))
        rsa = next(c for c in bom["components"] if c["name"] == "RSA-2048")
        self.assertEqual(len(rsa["evidence"]["occurrences"]), 2)
        self.assertEqual(sum(p["name"] == "ratchet:accepted" for p in rsa["properties"]), 2)
        self.assertEqual(ratchet.cbom_counts(bom), {})

    def test_acceptance_needs_a_reason_and_covers_one_line(self):
        for text in ("rsa.newkeys(2048)  # ratchet: accept\n",
                     "rsa.newkeys(1024)  # ratchet: accept old\nrsa.newkeys(2048)\n",
                     "s = 'ratchet: accept x'; rsa.newkeys(2048)\n"):
            self.write("a.py", "import rsa\n" + text)
            self.assertEqual(run(self.root, "--fail-on-vulnerable")[0], 1, text)

    def test_sarif(self):
        self.write("dir with space/a.py", "import rsa\nimport hashlib\nrsa.newkeys(2048)\nhashlib.sha256()\n"
                                          "hashlib.md5()  # ratchet: accept cache key\npow(a, b, c)\n")
        run(self.root, "--sarif", os.path.join(self.root, "o.sarif"))
        sarif = json.loads(self.read("o.sarif"))["runs"][0]
        got = {r["ruleId"]: r for r in sarif["results"]}
        self.assertEqual(set(got), {"RSA", "MD5", "UNRESOLVED"})
        self.assertEqual({r["id"] for r in sarif["tool"]["driver"]["rules"]}, set(got))
        where = got["RSA"]["locations"][0]["physicalLocation"]
        self.assertTrue(where["artifactLocation"]["uri"].endswith("dir%20with%20space/a.py"))
        self.assertEqual(where["region"]["startLine"], 3)
        self.assertEqual(got["MD5"]["suppressions"][0]["justification"], "cache key")
        self.assertNotIn("suppressions", got["RSA"])

    def test_usage_errors(self):
        bad = self.write("bad.json", "[]")
        for argv in (["/no/such/dir"], [self.root, "--fail-on-new"], [self.root, "--write"],
                     [self.root, "--fix", "--test", "true"], [self.root, "--fix", "--json"],
                     [self.root, "--baseline", bad], [self.root, "--baseline", "/no/such/file"]):
            with self.subTest(argv=argv):
                self.assertEqual(run(*argv)[0], 2)


class Patches(TempRepo):
    def setUp(self):
        super().setUp()
        self.write("sshd_config", "KexAlgorithms curve25519-sha256\r\n")
        self.write("nginx.conf", "ssl_ecdh_curve X25519:prime256v1;\n")
        self.write("go.mod", "module x\n\ngo 1.24\n")
        self.write("cmd/main.go", 'import "crypto/tls"\n\nvar c = tls.Config{\n'
                                  "\tCurvePreferences: []tls.CurveID{\n\t\ttls.X25519,\n\t},\n}\n")

    def test_preview_changes_nothing(self):
        code, out, err = run(self.root, "--fix")
        self.assertEqual(code, 0)
        self.assertIn("+ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;", out)
        self.assertIn("requires OpenSSL 3.5", err)
        self.assertEqual(self.read("nginx.conf"), "ssl_ecdh_curve X25519:prime256v1;\n")

    def test_write_is_idempotent_and_keeps_classical_groups(self):
        self.assertEqual(run(self.root, "--fix", "--write")[0], 0)
        self.assertEqual(self.read("sshd_config"), "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\r\n")
        self.assertIn("tls.X25519MLKEM768, tls.X25519", self.read("cmd/main.go"))
        self.assertIn("Nothing to patch", run(self.root, "--fix", "--write")[2])

    def test_failed_test_command_restores_everything(self):
        before = [self.read(n) for n in ("sshd_config", "nginx.conf", "cmd/main.go")]
        self.assertEqual(run(self.root, "--fix", "--write", "--test", "grep -q MLKEM nginx.conf && exit 3")[0], 1)
        self.assertEqual([self.read(n) for n in ("sshd_config", "nginx.conf", "cmd/main.go")], before)
        self.assertEqual(run(self.root, "--fix", "--write", "--test", "grep -q MLKEM nginx.conf")[0], 0)

    def test_old_go_is_left_alone(self):
        self.write("go.mod", "module x\n\ngo 1.23\n")
        self.assertNotIn("main.go", run(self.root, "--fix")[1])

    def test_list_edits_and_defaults_are_left_alone(self):
        self.write("sshd_config", "KexAlgorithms +curve25519-sha256\n")
        self.write("nginx.conf", "ssl_ecdh_curve auto;\nssl_protocols TLSv1;\n")
        self.write("go.mod", "module x\n")
        self.assertIn("Nothing to patch", run(self.root, "--fix")[2])


class FakeClient:
    def __init__(self, reply, stop_reason="end_turn"):
        self.requests = []
        self.reply = reply
        self.stop_reason = stop_reason
        self.beta = types.SimpleNamespace(messages=types.SimpleNamespace(create=self.create))

    def create(self, **request):
        self.requests.append(request)
        text = self.reply if isinstance(self.reply, str) else json.dumps(self.reply)
        return types.SimpleNamespace(stop_reason=self.stop_reason, content=[
            types.SimpleNamespace(type="thinking", thinking=""), types.SimpleNamespace(type="text", text=text)])


def fake_sdk():
    sdk = types.ModuleType("anthropic")
    sdk.AnthropicError = type("AnthropicError", (Exception,), {})
    for name in ("AuthenticationError", "RateLimitError", "APIStatusError", "APIConnectionError"):
        setattr(sdk, name, type(name, (sdk.AnthropicError,), {}))
    return sdk


class Triage(TempRepo):
    REPLY = {"results": [{"id": 0, "algorithms": ["RSA"], "confidence": "medium", "reason": "Named above."}]}

    def setUp(self):
        super().setUp()
        self.write("a.py", "import hashlib\nhashlib.new(x)\n")
        self.write("secret.pem", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nc2VjcmV0\n-----END ENCRYPTED PRIVATE KEY-----\n")
        patcher = mock.patch.dict(sys.modules, anthropic=fake_sdk())
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_suggestion_is_a_note_and_never_gates(self):
        scan = ratchet.walk(self.root)
        client = FakeClient(self.REPLY)
        self.assertEqual(ratchet.run_triage(scan, self.root, client), 1)
        self.assertNotIn("secret.pem", json.dumps(client.requests))
        self.assertEqual({f.label for f in scan.findings}, {"UNRESOLVED"})
        self.assertFalse(any(f.gates for f in scan.findings))
        bom = json.dumps(ratchet.build_cbom(scan, self.root))
        self.assertIn("a.py:2 model suggests RSA (medium confidence): Named above.", bom)

    def test_bad_answers_are_errors(self):
        for client in (FakeClient("not json"), FakeClient(self.REPLY, "refusal"),
                       FakeClient(self.REPLY, "max_tokens"), FakeClient({"results": [{}]})):
            with self.assertRaises(ratchet.TriageError):
                ratchet.run_triage(ratchet.walk(self.root), self.root, client)

    def test_out_of_range_id_is_dropped(self):
        reply = {"results": [dict(self.REPLY["results"][0], id=7)]}
        self.assertEqual(ratchet.run_triage(ratchet.walk(self.root), self.root, FakeClient(reply)), 0)

    def test_nothing_is_sent_without_the_flag(self):
        with mock.patch.object(ratchet, "run_triage") as called:
            run(self.root)
            called.assert_not_called()

    def test_missing_sdk_is_explained(self):
        with mock.patch.dict(sys.modules, anthropic=None):
            code, _, err = run(self.root, "--triage")
        self.assertEqual(code, 2)
        self.assertIn("pip install anthropic", err)


class IgnoreFile(unittest.TestCase):
    FILES = {"a.py": "import rsa, hashlib\nrsa.newkeys(2048)\nhashlib.md5()\n",
             "docs/b.py": "import rsa\nrsa.newkeys(1024)\n",
             "old/c.py": "import rsa\nrsa.newkeys(1024)  # ratchet: accept in source\nrsa.newkeys(512)\n"}

    def scan(self, rules, *options):
        with tempfile.TemporaryDirectory() as root:
            for name, text in {**self.FILES, ".ratchetignore": rules}.items():
                os.makedirs(os.path.dirname(os.path.join(root, name)), exist_ok=True)
                with open(os.path.join(root, name), "w") as fh:
                    fh.write(text)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = ratchet.main([root, "--sarif", os.path.join(root, "s"), "--cbom", os.path.join(root, "c"),
                                     "--markdown", os.path.join(root, "m"), *options])
            text = {}
            for name in "scm":
                if os.path.exists(os.path.join(root, name)):
                    with open(os.path.join(root, name)) as fh:
                        text[name] = fh.read()
            return code, out.getvalue(), err.getvalue(), text

    def test_rules(self):
        rules = ("# comment\n\nskip docs/ -- samples | not shipped\naccept rsa old/** -- being removed\n"
                 "accept MD5 nowhere/* -- typo\n")
        code, out, _, text = self.scan(rules, "--fail-on-vulnerable")
        self.assertEqual(code, 1)       # a.py is not covered
        self.assertNotIn("docs/b.py", out)
        self.assertIn("skip docs/   1 file skipped   samples | not shipped", out)
        self.assertIn("accept RSA old/**   1 finding accepted   being removed", out)
        self.assertIn("accept MD5 nowhere/*   matched nothing", out)
        self.assertIn("samples \\| not shipped", text["m"])
        kinds = sorted(s["kind"] for r in json.loads(text["s"])["runs"][0]["results"] for s in r.get("suppressions", []))
        self.assertEqual(kinds, ["external", "inSource"])
        rules_in_bom = [p["value"] for p in json.loads(text["c"])["metadata"]["properties"]
                        if p["name"] == "ratchet:ignore_rule"]
        self.assertEqual(len(rules_in_bom), 3)

    def test_gate_passes_once_everything_is_accepted(self):
        self.assertEqual(self.scan("accept RSA * -- lab only\n", "--fail-on-vulnerable")[0], 0)

    def test_a_bad_rule_stops_the_scan(self):
        for rule in ("skip docs", "skip docs -- ", "docs/ -- why", "accept RSAA * -- why", "accept RSA -- why",
                     "skip a b -- why"):
            code, _, err, text = self.scan("# first\n" + rule + "\n")
            self.assertEqual(code, 2, rule)
            self.assertIn(".ratchetignore line 2", err)
            self.assertEqual(text, {})


class Baseline(unittest.TestCase):
    def test_warns_when_another_version_wrote_it(self):
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "b.json")
            for version, warned in (("0.1.0", True), (ratchet.VERSION, False)):
                with open(path, "w") as fh:
                    json.dump({"bomFormat": "CycloneDX", "components": [], "metadata": {
                        "tools": {"components": [{"name": "ratchet", "version": version}]}}}, fh)
                err = io.StringIO()
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                    ratchet.main([root, "--baseline", path])
                self.assertEqual("warning" in err.getvalue(), warned)


class Terminal(unittest.TestCase):
    def test_characters_the_terminal_cannot_show(self):
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "a.py"), "w", encoding="utf-8") as fh:
                fh.write("import hashlib\nhashlib.md5('\u4e2d'.encode())\n")
            run = subprocess.run([sys.executable, os.path.abspath(ratchet.__file__), root], capture_output=True,
                                 env={**os.environ, "PYTHONIOENCODING": "cp1252"})
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn(b"\\u4e2d", run.stdout)


class Docs(unittest.TestCase):
    def test_changelog_covers_this_version(self):
        root = os.path.dirname(os.path.abspath(ratchet.__file__))
        run = subprocess.run([sys.executable, os.path.join(root, "tools", "release_notes.py"), "v" + ratchet.VERSION],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertNotIn("## 0.3.0", run.stdout)

    def test_readme_covers_every_option(self):
        with open(os.path.join(FIXTURES, "..", "..", "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        with open(ratchet.__file__, encoding="utf-8") as fh:
            options = set(re.findall(r'add_argument\("(--[\w-]+)"', fh.read())) - {"--version"}
        self.assertEqual({o for o in options if o not in readme}, set())


if __name__ == "__main__":
    unittest.main()
