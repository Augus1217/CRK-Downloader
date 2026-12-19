"""Architecture guards: enforce the CRK-specific layered dependency rules via AST.

Rules:
  1. domain/ depends on nothing inside the package and only on a small pure-stdlib whitelist.
  2. infrastructure/ must not import application/ or cli/.
  3. cli.py must not import infrastructure/ directly (it goes through application/ or domain/).
  4. application/ modules must not import private (underscore-prefixed) names from sibling modules.
  5. Canonical ZipCrypto passwords live only in domain/eras.py.
"""
from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "src" / "ck_downloader"
PKG = "ck_downloader"

DOMAIN_STDLIB_ALLOWED = {"__future__", "dataclasses", "hashlib", "json", "pathlib", "typing", "collections.abc"}


def _module_name(path: Path) -> str:
    rel = path.relative_to(ROOT.parent).with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _abs_imports(path: Path) -> list[tuple[str, list[str]]]:
    """Return (absolute target module, imported names) for every import statement."""
    mod = _module_name(path)
    is_pkg = path.name == "__init__.py"
    pkg_parts = mod.split(".") if is_pkg else mod.split(".")[:-1]
    tree = ast.parse(path.read_text(encoding="utf-8"))
    out: list[tuple[str, list[str]]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                out.append((alias.name, []))
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base_parts = pkg_parts[: len(pkg_parts) - (node.level - 1)]
                target = ".".join(base_parts + ([node.module] if node.module else []))
            else:
                target = node.module or ""
            out.append((target, [a.name for a in node.names]))
    return out


def _py_files(sub: str) -> list[Path]:
    return sorted(p for p in (ROOT / sub).rglob("*.py"))


def test_domain_is_pure():
    for path in _py_files("domain"):
        for target, _names in _abs_imports(path):
            if target.startswith(PKG + "."):
                assert target.startswith(PKG + ".domain"), f"{path.name} imports {target}"
            else:
                assert target.split(".")[0] in DOMAIN_STDLIB_ALLOWED or target in DOMAIN_STDLIB_ALLOWED, (
                    f"{path.name} imports non-domain/non-stdlib module {target}"
                )


def test_infrastructure_does_not_import_application_or_cli():
    for path in _py_files("infrastructure"):
        for target, _names in _abs_imports(path):
            assert not target.startswith((PKG + ".application", PKG + ".cli")), (
                f"{path.name} imports {target}"
            )


def test_cli_does_not_import_infrastructure_directly():
    cli = ROOT / "cli.py"
    for target, _names in _abs_imports(cli):
        assert not target.startswith(PKG + ".infrastructure"), f"cli.py imports {target}"


def test_application_has_no_private_cross_imports():
    for path in _py_files("application"):
        own = _module_name(path)
        for target, names in _abs_imports(path):
            if target == own or not target.startswith(PKG + ".application"):
                continue
            bad = [n for n in names if n.startswith("_")]
            assert not bad, f"{path.name} imports private names {bad} from {target}"


def test_canonical_zip_passwords_live_only_in_domain():
    domain_eras = (ROOT / "domain" / "eras.py").read_text(encoding="utf-8")
    assert "Kookie0551" in domain_eras
    assert "6yC&Gq#HgmbQ6JQ6CktijiJK9?SjM!K8!zrd$trDc4" in domain_eras
    repo_root = ROOT.parents[1]
    paths = sorted(ROOT.rglob("*.py")) + sorted((repo_root / "scripts").glob("*.py"))
    for path in paths:
        if path == ROOT / "domain" / "eras.py":
            continue
        text = path.read_text(encoding="utf-8")
        assert "Kookie0551" not in text, f"hardcoded classic password in {path}"
        assert "6yC&Gq#HgmbQ6JQ6CktijiJK9?SjM!K8!zrd$trDc4" not in text, f"hardcoded default password in {path}"
