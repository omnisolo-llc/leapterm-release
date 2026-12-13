#!/usr/bin/env bash
# Zero-mock lite-bootstrap and public-boundary contract checks (staged Batch 1).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BOOTSTRAP_SH="$REPO_ROOT/scripts/bootstrap-release.sh"
BOOTSTRAP_PS1="$REPO_ROOT/scripts/bootstrap-release.ps1"

echo "[bootstrap-contracts] 1/4 Checking bash syntax of scripts/bootstrap-release.sh"
bash -n "$BOOTSTRAP_SH"
test -f "$BOOTSTRAP_PS1"

echo "[bootstrap-contracts] 2/4 Checking --dry-run with synthetic coordinates"
RELEASE_LIB_REPO="git@github.com:example-org/release-lib.git" \
RELEASE_LIB_REF="v0.1.0" \
RELEASE_LIB_SHA="0123456789abcdef0123456789abcdef01234567" \
SOURCE_REPO="git@github.com:example-org/app-source.git" \
  bash "$BOOTSTRAP_SH" --dry-run

echo "[bootstrap-contracts] 3/4 Checking fail-closed behavior on missing vars and debug mode"
if env -i PATH="$PATH" bash "$BOOTSTRAP_SH" -- manifest validate >/dev/null 2>&1; then
  echo "[bootstrap-contracts] ERROR: Expected bootstrap-release.sh to fail closed when vars are missing." >&2
  exit 1
fi
if RUNNER_DEBUG=1 bash "$BOOTSTRAP_SH" --dry-run >/dev/null 2>&1; then
  echo "[bootstrap-contracts] ERROR: Expected bootstrap-release.sh to refuse RUNNER_DEBUG=1." >&2
  exit 1
fi

echo "[bootstrap-contracts] 4/4 Checking public-repo safety invariants on bootstrap scripts & Batch 1 tag-flow.yml"
python3 -B - "$REPO_ROOT" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
targets = [
    root / "scripts" / "bootstrap-release.sh",
    root / "scripts" / "bootstrap-release.ps1",
    root / ".github" / "workflows" / "tag-flow.yml",
]
forbidden = [
    ("private org repository slug", re.compile(r"\b(?:omnisolo-llc/(?!leapterm-release\b|vibe-space\b)[a-z0-9._-]+|glintair/[a-z0-9._-]+)\b", re.I)),
    ("hardcoded SSH git URL", re.compile(r"(?:git@|ssh://git@)[A-Za-z0-9._-]+[:/](?!example-org/)", re.I)),
    ("local home path", re.compile(r"(?:/home/(?!runner\b|ubuntu\b)|/Users/(?!runner\b))")),
    ("private key literal", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
]
errors = []
for fp in targets:
    txt = fp.read_text(encoding="utf-8")
    for label, pat in forbidden:
        if pat.search(txt):
            errors.append(f"Forbidden {label} in {fp.relative_to(root)}")

tag_yml = (root / ".github" / "workflows" / "tag-flow.yml").read_text(encoding="utf-8")
for m in re.finditer(r"^\s*-?\s*uses:\s*([^\s#]+)", tag_yml, re.MULTILINE):
    ref = m.group(1).strip("'\"")
    if not ref.startswith("./") and not re.fullmatch(r"[^@]+@[0-9a-f]{40}", ref):
        errors.append(f"Unpinned action in tag-flow.yml: {ref}")

# Ensure zero `${{` interpolation inside run: blocks of tag-flow.yml.
in_run = False
run_indent = 0
for idx, line in enumerate(tag_yml.splitlines(), 1):
    stripped = line.lstrip()
    indent = len(line) - len(stripped)
    if stripped.startswith("run:"):
        rest = stripped[4:].strip()
        if "${{" in rest:
            errors.append(f"tag-flow.yml:{idx}: expression interpolated inside run:")
        in_run = rest in ("|", ">", "|-", ">-")
        run_indent = indent
        continue
    if in_run:
        if stripped and indent <= run_indent:
            in_run = False
        elif "${{" in line:
            errors.append(f"tag-flow.yml:{idx}: expression interpolated inside run:")

if errors:
    for e in errors:
        print(f"[bootstrap-contracts] ERROR: {e}", file=sys.stderr)
    sys.exit(1)
PY

echo "[bootstrap-contracts] All Batch 1 bootstrap & public-boundary contracts passed."
