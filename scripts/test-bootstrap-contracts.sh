#!/usr/bin/env bash
# Zero-mock lite-bootstrap and public-boundary contract checks (staged Batches 1–3).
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

echo "[bootstrap-contracts] 4/4 Checking public-repo safety invariants on bootstrap scripts & migrated workflows"
python3 -B - "$REPO_ROOT" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
migrated_workflows = [
    root / ".github" / "workflows" / "tag-flow.yml",
    root / ".github" / "workflows" / "nightly-qa-longevity.yml",
    root / ".github" / "workflows" / "nightly-testflight.yml",
]
targets = [
    root / "scripts" / "bootstrap-release.sh",
    root / "scripts" / "bootstrap-release.ps1",
    *migrated_workflows,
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

for wf in migrated_workflows:
    yml = wf.read_text(encoding="utf-8")
    for m in re.finditer(r"^\s*-?\s*uses:\s*([^\s#]+)", yml, re.MULTILINE):
        ref = m.group(1).strip("'\"")
        if not ref.startswith("./") and not re.fullmatch(r"[^@]+@[0-9a-f]{40}", ref):
            errors.append(f"Unpinned action in {wf.name}: {ref}")

    in_run = False
    run_indent = 0
    for idx, line in enumerate(yml.splitlines(), 1):
        stripped = line.lstrip()
        indent = len(line) - len(stripped)
        if stripped.startswith("run:"):
            rest = stripped[4:].strip()
            if "${{" in rest:
                errors.append(f"{wf.name}:{idx}: expression interpolated inside run:")
            in_run = rest in ("|", ">", "|-", ">-")
            run_indent = indent
            continue
        if in_run:
            if stripped and indent <= run_indent:
                in_run = False
            elif "${{" in line:
                errors.append(f"{wf.name}:{idx}: expression interpolated inside run:")

# Batch 2 nightly-qa-longevity.yml parity & off-peak schedule checks
qa_yml = (root / ".github" / "workflows" / "nightly-qa-longevity.yml").read_text(encoding="utf-8")
cron_m = re.search(r"cron:\s*'(\d+)\s+([0-9,*/-]+)\s+\*\s+\*\s+\*'", qa_yml)
if not cron_m:
    errors.append("Expected 5-field cron expression in nightly-qa-longevity.yml")
else:
    minute = int(cron_m.group(1))
    if not (0 < minute < 60 and minute not in (15, 30)):
        errors.append(f"Expected off-peak cron minute in nightly-qa-longevity.yml, got {minute}")
for needle in (
    "runs-on: ubuntu-24.04",
    "environment: release-source-approval",
    "audit-runners --workflows .github/workflows --policy ci/standard-runner-policy.json",
    "scripts/bootstrap-release.sh -- checkout",
    "unset SOURCE_DEPLOY_KEY SOURCE_KNOWN_HOSTS SOURCE_REPO",
    "--target nightly-qa-dispatch",
):
    if needle not in qa_yml:
        errors.append(f"nightly-qa-longevity.yml missing expected parity directive: {needle}")
for retired in (
    "ci/tag-flow-dispatch.mjs",
    "ci/nightly-qa-dispatch.mjs",
    "ci/test_nightly_qa_dispatch.mjs",
    "ci/nightly-testflight-dispatch.mjs",
    "ci/test_nightly_testflight_dispatch.mjs",
    "ci/dispatch-common.mjs",
):
    if (root / retired).exists():
        errors.append(f"Retired Batch 1-3 script must not remain in public repo: {retired}")

# Batch 3 nightly-testflight.yml parity & off-peak schedule checks
tf_yml = (root / ".github" / "workflows" / "nightly-testflight.yml").read_text(encoding="utf-8")
tf_cron = re.search(r"cron:\s*'(\d+)\s+([0-9,*/-]+)\s+\*\s+\*\s+\*'", tf_yml)
if not tf_cron:
    errors.append("Expected 5-field cron expression in nightly-testflight.yml")
else:
    minute = int(tf_cron.group(1))
    if not (0 < minute < 60):
        errors.append(f"Expected off-hour cron minute in nightly-testflight.yml, got {minute}")
for needle in (
    "environment: downloads",
    "environment: release-source-approval",
    "REQUIRE_SOURCE_CI_GATE: 'true'",
    "scripts/bootstrap-release.sh -- checkout",
    "unset SOURCE_DEPLOY_KEY SOURCE_KNOWN_HOSTS SOURCE_REPO",
    "--target nightly-testflight-preflight",
    "--target nightly-testflight-dispatch",
):
    if needle not in tf_yml:
        errors.append(f"nightly-testflight.yml missing expected parity directive: {needle}")

if errors:
    for e in errors:
        print(f"[bootstrap-contracts] ERROR: {e}", file=sys.stderr)
    sys.exit(1)
PY

echo "[bootstrap-contracts] All Batches 1-3 bootstrap & public-boundary contracts passed."
