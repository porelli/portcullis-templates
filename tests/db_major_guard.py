#!/usr/bin/env python3
"""db-major-guard (contracts §13.19, design 2026-12-08 §1.2): a change that
moves a database server's image to another major must say how the Hub
upgrades instances' data.

    python tests/db_major_guard.py <base-ref>

For every database server (an official postgres, mariadb or mysql image
with a data volume) whose image major (MariaDB and MySQL: release series)
differs between <base-ref> and the working
tree, the template's databases: entry must name the new major, and the old
major should be in upgrade_from (without it the new version refuses old
data: the Hub then keeps the previous version for instances that have it
— a warning). The template's database upgrade test (tests/dbupgrade.sh)
must then pass: Test Apps runs it for every such template (the list is
printed, one per line, after "upgrade-tests:").

Exit 1 on an error; the GitHub step summary says what to do.
"""
from __future__ import annotations

import os
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import validate as v  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _show(ref: str, path: str) -> Optional[str]:
    try:
        return subprocess.run(["git", "-C", ROOT, "show", f"{ref}:{path}"], check=True, capture_output=True, text=True).stdout
    except subprocess.CalledProcessError:
        return None


def servers(compose_text: Optional[str]) -> Dict[str, Tuple[Any, str]]:
    """service → (major, image) of every database server with a data volume."""
    if not compose_text:
        return {}
    try:
        doc = v.yaml.safe_load(compose_text) or {}
    except v.yaml.YAMLError:
        return {}
    out: Dict[str, Tuple[Any, str]] = {}
    for n, s in (doc.get("services") or {}).items():
        e = v.image_engine(s.get("image")) if isinstance(s, dict) else ""
        if not e:
            continue
        if any(v._named_volume(src) and v._clean(t) in v.engine_data_paths(e) for src, t in v._mounts(s.get("volumes"))):
            out[n] = (v.image_major(e, s.get("image")), s.get("image"))
    return out


def _major(x: Any) -> Any:
    """A major as validate.Major (an int or a series string read too)."""
    if isinstance(x, v.Major):
        return x
    return v.parse_major(x)


def judge(app: str, base: Dict[str, Tuple[Any, str]], head: Dict[str, Tuple[Any, str]], manifest: Dict[str, Any]) -> Tuple[List[str], List[str], bool]:
    """(errors, warnings, needs the upgrade test) for one template."""
    errors: List[str] = []
    warnings: List[str] = []
    moved = False
    for svc, (major_raw, img) in sorted(head.items()):
        major = _major(major_raw)
        if svc not in base or _major(base[svc][0]) == major:
            continue
        old = _major(base[svc][0])
        name = v.DB_ENGINE_NAMES.get(v.image_engine(img), "the database")
        moved = True
        entry = next((d for d in manifest.get("databases") or [] if isinstance(d, dict) and d.get("service") == svc), None)
        if entry is None:
            errors.append(f"{app}: {svc} moves {name} {old} → {major} but has no databases: entry")
            continue
        want = f'"{major}"' if major[2] else str(major)
        if _major(entry.get("major")) != major:
            errors.append(f"{app}: {svc} moves {name} {old} → {major}: set its databases: major to {want}")
        if old > major:
            errors.append(f"{app}: {svc} moves {name} {old} → {major}: a major is never lowered")
        elif old not in [_major(x) for x in (entry.get("upgrade_from") or [])]:
            warnings.append(f"{app}: {svc} moves {name} {old} → {major} without {old} in upgrade_from: instances on {old} keep the previous template version (the Hub can't upgrade them with this one)")
    return errors, warnings, moved


def main(argv: List[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    base_ref = argv[1]
    errors: List[str] = []
    warnings: List[str] = []
    tests: List[str] = []
    for app in sorted(os.listdir(ROOT)):
        if not os.path.isfile(os.path.join(ROOT, app, "manifest.yaml")):
            continue
        with open(os.path.join(ROOT, app, "compose.yml"), encoding="utf-8") as f:
            head = servers(f.read())
        base = servers(_show(base_ref, f"{app}/compose.yml"))
        with open(os.path.join(ROOT, app, "manifest.yaml"), encoding="utf-8") as f:
            manifest = v.yaml.safe_load(f) or {}
        e, w, moved = judge(app, base, head, manifest)
        errors += e
        warnings += w
        if moved:
            tests.append(app)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    lines = []
    for w in warnings:
        print(f"WARNING {w}")
        lines.append(f"- warning: {w}")
    for e in errors:
        print(f"ERROR {e}")
        lines.append(f"- **error:** {e}")
    if errors:
        lines.append("\nTo support the new major: set `major`, add the old one to `upgrade_from`, keep `runs_with` honest, move the mount to the new major's `data_path`, and let the database upgrade test run (manifest reference: databases). Otherwise close the PR.")
    if summary and lines:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("### db-major-guard\n" + "\n".join(lines) + "\n")
    print("upgrade-tests:")
    for t in tests:
        print(t)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
