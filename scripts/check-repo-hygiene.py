#!/usr/bin/env python3
"""Enforce public-repo hygiene rules for segue-core in CI."""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys

LOCAL_USER_PATH_RE = re.compile(r"/Users/(?!example[0-9]*\b)[A-Za-z0-9._-]+/")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")
FORBIDDEN_REF_RE = re.compile(r"/Volumes/dev/(?:ref/apps/)?tono\b|\btono-next\b")
SCRIPT_DOC_REF_RE = re.compile(r"(?<![A-Za-z0-9_./-])(docs/[A-Za-z0-9_./-]+\.(?:md|json|txt))")


def scan_text(rel_path: str, text: str) -> list[str]:
    errs: list[str] = []
    if rel_path == "scripts/check-repo-hygiene.py" or rel_path.startswith("vendor/") or rel_path.startswith("scripts/tests/"):
        return errs
    if not (rel_path.startswith(("crates/", "scripts/", "lab/")) or rel_path in ("AGENTS.md",)):
        return errs

    for i, line in enumerate(text.splitlines(), 1):
        if LOCAL_USER_PATH_RE.search(line):
            errs.append(f"{rel_path}:{i}: local developer home path leaked")
        if FORBIDDEN_REF_RE.search(line):
            errs.append(f"{rel_path}:{i}: private reference path leaked")
        if PRIVATE_KEY_RE.search(line) and "/tests/" not in rel_path and not rel_path.endswith("_tests.rs"):
            errs.append(f"{rel_path}:{i}: PEM private key material present")
    return errs


def check_agents_contract(repo_root: pathlib.Path, tracked: list[str], text: str) -> list[str]:
    errs: list[str] = []
    if ".bees/rules.md" in tracked:
        errs.append(".bees/rules.md: must not be tracked in git (use compact AGENTS.md)")
    if len(text.encode("utf-8")) > 2048:
        errs.append(f"AGENTS.md: exceeds 2048-byte bloat cap ({len(text.encode('utf-8'))} bytes)")
    for ref in re.findall(r"`((?:docs/|README\.md|services/|apps/|crates/)[^`\s]+)`", text):
        if "<" in ref or "*" in ref or not ref.endswith((".md", ".json")):
            continue
        if not (repo_root / ref).exists():
            errs.append(f"AGENTS.md: broken referenced doc path `{ref}`")
    return errs


def check_script_doc_refs(repo_root: pathlib.Path, rel_path: str, text: str) -> list[str]:
    if rel_path == "scripts/check-repo-hygiene.py" or rel_path.startswith("scripts/tests/"):
        return []
    if not rel_path.startswith((".github/", "scripts/")):
        return []
    errs: list[str] = []
    for i, line in enumerate(text.splitlines(), 1):
        for ref in SCRIPT_DOC_REF_RE.findall(line):
            if not (repo_root / ref).exists():
                errs.append(f"{rel_path}:{i}: broken doc reference `{ref}`")
    return errs


def run_self_test() -> None:
    assert scan_text("lab/e2e/run.sh", "/Users/rw/work/tono-next/server.json")
    assert scan_text("crates/segue-kernel/src/main.rs", 'let _ = "/Volumes/dev/tono";')
    assert not scan_text("crates/segue-kernel/src/main.rs", 'let _ = "/Users/example/state";')
    tmp_root = pathlib.Path(__file__).resolve().parents[1]
    assert any("2048-byte bloat cap" in e for e in check_agents_contract(tmp_root, [], "x" * 2049))
    assert any("broken referenced doc path" in e for e in check_agents_contract(tmp_root, [], "see `docs/does-not-exist-xyz.md`"))
    assert any("must not be tracked" in e for e in check_agents_contract(tmp_root, [".bees/rules.md"], "# ok"))
    assert any("broken doc reference" in e for e in check_script_doc_refs(tmp_root, "scripts/foo.py", 'open("docs/does-not-exist-xyz.md")'))
    assert not check_script_doc_refs(tmp_root, "scripts/tests/foo.py", 'open("docs/does-not-exist-xyz.md")')


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        run_self_test()
        print("check-repo-hygiene self-test: OK")
        return 0

    repo_root = pathlib.Path(__file__).resolve().parents[1]
    tracked = subprocess.check_output(["git", "-C", str(repo_root), "ls-files"], text=True).splitlines()
    errs: list[str] = []
    for rel in tracked:
        p = repo_root / rel
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        errs.extend(scan_text(rel, text))
        errs.extend(check_script_doc_refs(repo_root, rel, text))
        if rel == "AGENTS.md":
            errs.extend(check_agents_contract(repo_root, tracked, text))

    if errs:
        print("\n".join(errs), file=sys.stderr)
        return 1
    print("check-repo-hygiene: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
