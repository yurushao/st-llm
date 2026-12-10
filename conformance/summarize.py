"""Summarize a pytest JUnit XML into a per-suite markdown table (stdlib only)."""
from __future__ import annotations

import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict


def suite_of(classname: str, file: str | None) -> str:
    parts = (file or classname.replace(".", "/")).split("/")
    if parts[0] == "quota_management" and len(parts) > 2:
        return "/".join(parts[:2])
    return parts[0]


def main() -> int:
    # deselected: the deselection file that was in effect for the run (run.sh writes it per mode).
    junit, deselected = sys.argv[1], sys.argv[2]
    if len(sys.argv) > 3 and sys.argv[3]:
        print(f"Mode: {sys.argv[3]}\n")
    counts: dict[str, Counter[str]] = defaultdict(Counter)
    failures: list[tuple[str, str]] = []
    for case in ET.parse(junit).getroot().iter("testcase"):
        suite = suite_of(case.get("classname", ""), case.get("file"))
        outcome = "passed"
        for child in case:
            if child.tag in ("failure", "error"):
                outcome = "failed"
                failures.append((f"{case.get('classname')}::{case.get('name')}", (child.get("message") or "")[:160]))
                break
            if child.tag == "skipped":
                outcome = "skipped"
        counts[suite][outcome] += 1
    total: Counter[str] = Counter()
    print("| suite | passed | failed | skipped | total |")
    print("|---|---:|---:|---:|---:|")
    for suite in sorted(counts):
        c = counts[suite]
        total.update(c)
        print(f"| {suite} | {c['passed']} | {c['failed']} | {c['skipped']} | {sum(c.values())} |")
    print(f"| **all selected** | {total['passed']} | {total['failed']} | {total['skipped']} | {sum(total.values())} |")
    by_category: Counter[str] = Counter()
    with open(deselected) as handle:
        for line in handle:
            if line.strip() and not line.lstrip().startswith("#"):
                fields = [f.strip() for f in line.split("|")]
                by_category[fields[1] if len(fields) > 1 else "uncategorized"] += 1
    if by_category:
        print("\nDeselected cases inside the selected suites, by category:\n")
        for category, n in by_category.most_common():
            print(f"- {category}: {n}")
    if failures:
        print(f"\nFailures ({len(failures)}):\n")
        for name, message in failures:
            print(f"- `{name}`: {message}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
