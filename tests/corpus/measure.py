"""Measure recall against labelled call sites in public repositories.

    python3 tests/corpus/measure.py [--min PERCENT] [--misses] [DIRECTORY]

labels.json lists places where an algorithm is in use. The labels were drafted by simple rules
and by a language model reading the code, and checked by sampling.
Each repository is pinned to a commit and fetched into DIRECTORY, a temporary one by
default. A site counts as found when Ratchet reports the algorithm within three lines,
because the two sides may anchor a call that spans lines differently. ECDSA, ECDH and the
other elliptic curve algorithms count as each other here: a key's use is often not visible.
A site labelled UNRESOLVED is cryptography whose algorithm is chosen at run time.

This measures what Ratchet misses. It says nothing about false positives, because Ratchet
reports kinds of finding that were never labelled. For those, see false_alarms.py.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
import ratchet  # noqa: E402

CURVES = {"EC", "ECDSA", "ECDH", "EdDSA", "XDH", "Ed25519", "Ed448", "X25519", "X448"}


def fetch(repository, directory):
    path = os.path.join(directory, repository["name"])
    os.makedirs(path, exist_ok=True)

    def git(*args):
        return subprocess.run(["git", "-C", path, *args], check=True, capture_output=True, text=True).stdout.strip()

    if not os.path.isdir(os.path.join(path, ".git")):
        git("init", "-q")
    try:
        if git("rev-parse", "HEAD") == repository["commit"]:
            return path
    except subprocess.CalledProcessError:
        pass        # nothing checked out yet
    git("fetch", "-q", "--depth", "1", repository["url"], repository["commit"])
    git("checkout", "-q", "FETCH_HEAD")
    return path


def family(algorithm):
    return "EC" if algorithm in CURVES else algorithm


def measure(repository, path, jobs):
    """(sites, found, unresolved, missed)"""
    seen = defaultdict(set)
    for f in ratchet.walk(path, jobs=jobs).findings:
        seen[f.path, f.line].add(family(f.algorithm))
        if f.algorithm == "HMAC" and f.params:      # HMAC-MD5 is labelled as a use of MD5
            seen[f.path, f.line].add(f.params)
    found, unresolved, missed = 0, 0, []
    for site in repository["sites"]:
        where, algorithm = site.rsplit(" ", 1)
        file, line = where.rsplit(":", 1)
        near = set().union(*(seen.get((file, int(line) + d), ()) for d in range(-3, 4)))
        if family(algorithm) in near:
            found += 1
        elif "UNRESOLVED" in near:
            unresolved += 1
        else:
            missed.append(site)
    return len(repository["sites"]), found, unresolved, missed


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("directory", nargs="?")
    p.add_argument("--min", type=float, default=0, metavar="PERCENT", help="exit 1 when recall is lower")
    p.add_argument("--misses", action="store_true", help="list the sites that were missed")
    args = p.parse_args()
    with open(os.path.join(HERE, "labels.json"), encoding="utf-8") as fh:
        repositories = json.load(fh)["repositories"]
    with tempfile.TemporaryDirectory() as temporary:
        directory = args.directory or temporary
        with ThreadPoolExecutor(8) as pool:
            paths = list(pool.map(lambda r: fetch(r, directory), repositories))
        total = found = unresolved = 0
        print(f"{'repository':20}{'sites':>7}{'found':>7}{'unresolved':>12}{'missed':>8}")
        for repository, path in zip(repositories, paths):
            n, f, u, missed = measure(repository, path, os.cpu_count() or 1)
            print(f"{repository['name']:20}{n:7}{f:7}{u:12}{len(missed):8}")
            for site in missed if args.misses else []:
                print(f"    {site}")
            total, found, unresolved = total + n, found + f, unresolved + u
    recall = 100 * found / total
    print(f"{'total':20}{total:7}{found:7}{unresolved:12}{total - found - unresolved:8}   recall {recall:.1f}%")
    return int(recall < args.min)


if __name__ == "__main__":
    sys.exit(main())
