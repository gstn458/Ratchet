"""Report how often Ratchet was wrong, from findings that were judged by reading the code.

    python3 tests/corpus/false_alarms.py

judged.json holds a random sample of Ratchet's findings in 24 public repositories that were
not used to write or tune its rules, each pinned to a commit. "V" lines are findings that would
fail a build, up to 10 for each repository. "B" lines are algorithms that are already broken,
such as MD5, up to 5 for each. The rules for judging were written down before the sample was
drawn, and no detection rule was changed until every finding had been judged. Rules added later
are not covered.

RIGHT       the algorithm is used, accepted, configured, stored as a key, or named as a choice
WRONG-ALGO  it is cryptography, but not that algorithm
WRONG       it is not cryptography, or it is text that no program acts on

PROD  code or configuration that ships or runs
TEST  tests, fixtures, examples, benchmarks and development tools
DEF   defines, lists or converts the name of an algorithm without choosing it
CA    a certificate in a bundled list of public authorities

A language model judged them, knowing what Ratchet had reported, so treat the rate as an
estimate. This does not scan anything. It says nothing about what Ratchet misses, which is
what measure.py is for.
"""

import json
import math
import os
from collections import Counter


def interval(wrong, total, z=1.96):
    """95% Wilson score interval. Findings in one repository resemble each other, so the
    true uncertainty is somewhat wider."""
    rate, scale = wrong / total, 1 + z * z / total
    centre = rate + z * z / (2 * total)
    half = z * math.sqrt(rate * (1 - rate) / total + z * z / (4 * total * total))
    return max(0.0, (centre - half) / scale), (centre + half) / scale


def main():
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "judged.json"), encoding="utf-8") as f:
        repositories = json.load(f)["repositories"]
    for sample, title in (("V", "Would fail a build"), ("B", "Already broken")):
        verdicts, relevance, authorities, rates = Counter(), Counter(), 0, []
        for repository in repositories:
            # The path may hold spaces, so read the fields from the right.
            judged = [line[:-3] if line.endswith(" CA") else line
                      for line in repository["judged"] if line.startswith(sample + " ")]
            authorities += sum(line.endswith(" CA") and line.startswith(sample + " ")
                               for line in repository["judged"])
            fields = [line.rsplit(" ", 2)[1:] for line in judged]
            verdicts.update(verdict for verdict, _ in fields)
            relevance.update(kind for _, kind in fields)
            if fields:
                rates.append(sum(verdict != "RIGHT" for verdict, _ in fields) / len(fields))
        total = sum(verdicts.values())
        wrong = total - verdicts["RIGHT"]
        low, high = interval(wrong, total)
        print(f"{title}: {total} judged in {len(rates)} repositories")
        print(f"  false alarms  {wrong} ({wrong / total:.1%}, 95% interval {low:.1%} to {high:.1%}; "
              f"{sum(rates) / len(rates):.1%} averaged over repositories)")
        print(f"  in tests      {relevance['TEST']} ({relevance['TEST'] / total:.0%})")
        print(f"  names only    {relevance['DEF']} ({relevance['DEF'] / total:.0%})")
        print(f"  shipped code  {relevance['PROD']} ({relevance['PROD'] / total:.0%}), "
              f"of which {authorities} are public certificate authorities")


if __name__ == "__main__":
    main()
