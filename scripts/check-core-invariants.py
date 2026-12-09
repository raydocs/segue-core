#!/usr/bin/env python3
"""Mechanically verify segue-core structural invariants previously in prose rules."""

from __future__ import annotations

import pathlib
import re
import sys

XRAY_CRATE_DEP_RE = re.compile(r"^\s*xray[-_][a-z0-9_-]+\s*=", re.MULTILINE)


def check_texts(
    root_cargo: str,
    kernel_cargo: str,
    crate_cargos: dict[str, str],
    patch_docs_exist: dict[str, bool],
) -> list[str]:
    errs: list[str] = []
    if 'edition = "2021"' not in root_cargo:
        errs.append('Cargo.toml: must keep workspace edition = "2021"')
    if 'rust-version = "1.96"' not in root_cargo:
        errs.append('Cargo.toml: must keep workspace rust-version = "1.96"')

    if "segue-engine" not in kernel_cargo or "default-features = false" not in kernel_cargo or '"carrier-minimal"' not in kernel_cargo:
        errs.append("crates/segue-kernel/Cargo.toml: must depend on segue-engine with default-features = false and carrier-minimal")

    for rel, content in crate_cargos.items():
        if XRAY_CRATE_DEP_RE.search(content):
            errs.append(f"{rel}: depends on legacy xray-* crate identifier instead of segue-*")

    for patch_path, exists in patch_docs_exist.items():
        if not exists:
            errs.append(f"{patch_path}: required vendor patch ledger missing")

    return errs


def run_self_test() -> None:
    good = check_texts(
        'edition = "2021"\nrust-version = "1.96"\n',
        'segue-engine = { path = "../segue-engine", default-features = false, features = ["carrier-minimal"] }\n',
        {"crates/segue-kernel/Cargo.toml": 'segue-proxy = { path = "../segue-proxy" }\n'},
        {"vendor/quinn-proto/XRAY-PATCH.md": True, "vendor/smoltcp/XRAY-PATCH.md": True},
    )
    assert good == [], f"expected no errors: {good}"
    bad = check_texts(
        'edition = "2024"\n',
        'segue-engine = { path = "../segue-engine" }\n',
        {"crates/segue-kernel/Cargo.toml": 'xray-proxy = { path = "../segue-proxy" }\n'},
        {"vendor/quinn-proto/XRAY-PATCH.md": False},
    )
    assert len(bad) == 5, f"expected 5 errors, got {bad}"


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        run_self_test()
        print("check-core-invariants self-test: OK")
        return 0

    repo_root = pathlib.Path(__file__).resolve().parents[1]
    root_cargo = (repo_root / "Cargo.toml").read_text(encoding="utf-8")
    kernel_cargo = (repo_root / "crates" / "segue-kernel" / "Cargo.toml").read_text(encoding="utf-8")
    crate_cargos = {
        str(p.relative_to(repo_root)): p.read_text(encoding="utf-8")
        for p in sorted((repo_root / "crates").glob("segue-*/Cargo.toml"))
    }
    patch_docs = {
        "vendor/quinn-proto/XRAY-PATCH.md": (repo_root / "vendor" / "quinn-proto" / "XRAY-PATCH.md").is_file(),
        "vendor/smoltcp/XRAY-PATCH.md": (repo_root / "vendor" / "smoltcp" / "XRAY-PATCH.md").is_file(),
    }
    errs = check_texts(root_cargo, kernel_cargo, crate_cargos, patch_docs)
    if errs:
        print("\n".join(errs), file=sys.stderr)
        return 1
    print("check-core-invariants: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
