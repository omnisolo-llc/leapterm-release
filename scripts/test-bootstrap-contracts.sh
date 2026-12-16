#!/usr/bin/env bash
# Zero-mock lite-bootstrap and public-boundary contract checks (staged Batches 1–5).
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

echo "[bootstrap-contracts] 3/4 Checking fail-closed behavior on missing vars, debug mode, and prebuilt/rust validation"
if env -i PATH="$PATH" bash "$BOOTSTRAP_SH" -- manifest validate >/dev/null 2>&1; then
  echo "[bootstrap-contracts] ERROR: Expected bootstrap-release.sh to fail closed when vars are missing." >&2
  exit 1
fi
if RUNNER_DEBUG=1 bash "$BOOTSTRAP_SH" --dry-run >/dev/null 2>&1; then
  echo "[bootstrap-contracts] ERROR: Expected bootstrap-release.sh to refuse RUNNER_DEBUG=1." >&2
  exit 1
fi
if env -i PATH="$PATH" \
  RELEASE_LIB_REPO="git@github.com:example-org/release-lib.git" \
  RELEASE_LIB_REF="v0.1.0" \
  RELEASE_LIB_SHA="0123456789abcdef0123456789abcdef01234567" \
  RELEASE_LIB_RUST_VERSION="1.95.0;id" \
  bash "$BOOTSTRAP_SH" --dry-run --no-source >/dev/null 2>&1; then
  echo "[bootstrap-contracts] ERROR: Expected bootstrap-release.sh to refuse invalid RELEASE_LIB_RUST_VERSION." >&2
  exit 1
fi
if env -i PATH="$PATH" \
  RELEASE_LIB_BIN_URL="https://example.com/omni-release.tar.gz" \
  bash "$BOOTSTRAP_SH" --no-source -- --version >/dev/null 2>&1; then
  echo "[bootstrap-contracts] ERROR: Expected bootstrap-release.sh to refuse RELEASE_LIB_BIN_URL without RELEASE_LIB_BIN_SHA256." >&2
  exit 1
fi

echo "[bootstrap-contracts] 4/4 Checking public-repo safety invariants, v0.1.1 wiring, and RED mutation contracts"
# Resolve the active Git Bash / POSIX bash binary explicitly so Windows CreateProcessW
# does not intercept bare "bash" with C:\Windows\System32\bash.exe (WSL stub).
BASH_BIN="${BASH:-bash}"
if command -v cygpath >/dev/null 2>&1; then
  if [[ "$BASH_BIN" != *.exe && "$BASH_BIN" != *.EXE && -f "${BASH_BIN}.exe" ]]; then
    BASH_BIN="${BASH_BIN}.exe"
  fi
  BASH_BIN="$(cygpath -w "$BASH_BIN")"
fi
export BASH_BIN
python3 -B - "$REPO_ROOT" <<'PY'
import hashlib, os, pathlib, re, shutil, subprocess, sys, tempfile, textwrap

root = pathlib.Path(sys.argv[1])
forbidden = [
    ("private org repository slug", re.compile(r"\b(?:omnisolo-llc/(?!leapterm-release\b|vibe-space\b)[a-z0-9._-]+|glintair/[a-z0-9._-]+|omni" + r"solo/[a-z0-9._-]+)\b", re.I)),
    ("hardcoded SSH git URL", re.compile(r"(?:git@|ssh://git@)[A-Za-z0-9._-]+[:/](?!example-org/)", re.I)),
    ("local home path", re.compile(r"(?:/home/(?!runner\b|ubuntu\b)|/Users/(?!runner\b))")),
    ("private key literal", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("private release script path", re.compile(r"\bscripts" + r"/release/", re.I)),
]
oci_env_keys = (
    "RELEASE_LIB_OCI_IMAGE",
    "RELEASE_LIB_OCI_TAG",
    "RELEASE_LIB_OCI_USERNAME",
    "RELEASE_LIB_OCI_TOKEN",
    "RELEASE_LIB_BIN_SHA256",
    "RELEASE_LIB_BIN_REQUIRED",
    "RELEASE_LIB_BIN_TOKEN",
)


def audit_tree(tree_root: pathlib.Path) -> list[str]:
    errs: list[str] = []
    migrated_workflows = [
        tree_root / ".github" / "workflows" / "tag-flow.yml",
        tree_root / ".github" / "workflows" / "nightly-qa-longevity.yml",
        tree_root / ".github" / "workflows" / "nightly-testflight.yml",
        tree_root / ".github" / "workflows" / "promote-release.yml",
        tree_root / ".github" / "workflows" / "publish-agent-repo.yml",
        tree_root / ".github" / "workflows" / "build-release-cli.yml",
    ]
    targets = [
        tree_root / "scripts" / "bootstrap-release.sh",
        tree_root / "scripts" / "bootstrap-release.ps1",
        *migrated_workflows,
    ]
    for fp in targets:
        if not fp.exists():
            errs.append(f"Missing required contract file: {fp.relative_to(tree_root)}")
            continue
        txt = fp.read_text(encoding="utf-8")
        for label, pat in forbidden:
            if pat.search(txt):
                errs.append(f"Forbidden {label} in {fp.relative_to(tree_root)}")

    for wf in migrated_workflows:
        if not wf.exists():
            continue
        yml = wf.read_text(encoding="utf-8")
        if re.search(r"\bpull_request_target\b", yml):
            errs.append(f"Disallowed pull_request_target in {wf.name}")
        for m in re.finditer(r"^\s*-?\s*uses:\s*([^\s#]+)", yml, re.MULTILINE):
            ref = m.group(1).strip("'\"")
            if not ref.startswith("./") and not re.fullmatch(r"[^@]+@[0-9a-f]{40}", ref):
                errs.append(f"Unpinned action in {wf.name}: {ref}")

        in_run = False
        run_indent = 0
        for idx, line in enumerate(yml.splitlines(), 1):
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if stripped.startswith("run:"):
                rest = stripped[4:].strip()
                if "${{" in rest:
                    errs.append(f"{wf.name}:{idx}: expression interpolated inside run:")
                in_run = rest in ("|", ">", "|-", ">-")
                run_indent = indent
                continue
            if in_run:
                if stripped and indent <= run_indent:
                    in_run = False
                elif "${{" in line:
                    errs.append(f"{wf.name}:{idx}: expression interpolated inside run:")

    # Submodule + OCI/prebuilt env parity across all 4 migrated bootstrap checkouts
    checkout_expectations = [
        ("tag-flow.yml", 1, 25),
        ("nightly-qa-longevity.yml", 1, 25),
        ("nightly-testflight.yml", 2, 25),
    ]
    for wf_name, expected_calls, min_timeout in checkout_expectations:
        txt = (tree_root / ".github" / "workflows" / wf_name).read_text(encoding="utf-8")
        calls = re.findall(r"bash scripts/bootstrap-release\.sh -- checkout \\\n\s+--allow-submodules true\b", txt)
        if len(calls) != expected_calls:
            errs.append(f"{wf_name} expected {expected_calls} '--allow-submodules true' checkout calls, found {len(calls)}")
        for k in oci_env_keys:
            if txt.count(f"{k}:") < expected_calls:
                errs.append(f"{wf_name} missing {k} env forwarding on all {expected_calls} bootstrap steps")
        tm_m = re.search(r"(?ms)^  dispatch_[a-z_]+:.*?\btimeout-minutes:\s*(\d+)", txt)
        if not tm_m or int(tm_m.group(1)) < min_timeout:
            errs.append(f"{wf_name} dispatch job timeout-minutes must be >= {min_timeout}")

    # build-release-cli.yml strict zero-storage, workflow_dispatch-only, CRLF, scrub + is_private gate contracts
    bcli_path = tree_root / ".github" / "workflows" / "build-release-cli.yml"
    if bcli_path.exists():
        bcli = bcli_path.read_text(encoding="utf-8")
        if re.search(r"\bpull_request\b", bcli) or re.search(r"^\s*(?:push|schedule)\s*:", bcli, re.MULTILINE):
            errs.append("build-release-cli.yml must remain workflow_dispatch-only (no pull_request, push, or schedule)")
        if "actions/cache" in bcli or "actions/upload-artifact" in bcli or "actions/download-artifact" in bcli:
            errs.append("build-release-cli.yml must never use actions/cache or artifact actions")
        for req in (
            "RUNNER_DEBUG",
            "ACTIONS_STEP_DEBUG",
            "ACTIONS_RUNNER_DEBUG",
            "set +x",
            "core.autocrlf false",
            "core.symlinks false",
            "tr -d '\\r' < \"$SRC_DIR/Cargo.lock\"",
            "IdentityAgent=none",
            "SSH_AUTH_SOCK SSH_AGENT_PID",
            "if: always()",
            "shopt -s nullglob",
            "bs=65536",
            "omnisolo-cli-stage-",
            "cli-bld-",
            "v2/repositories/${image}/",
            "is_private !== true",
            "release-source-approval",
            "github.repository == 'omnisolo-llc/leapterm-release'",
            "rustup run 1.95.0 cargo build --locked --release --bin omni-release",
            "OCI_LAYER_SHA256",
        ):
            if req not in bcli:
                errs.append(f"build-release-cli.yml missing required guard: {req}")
        if bcli.find("is_private !== true") > bcli.find("uploadBlob"):
            errs.append("build-release-cli.yml must enforce is_private gate strictly before uploadBlob")
        if '[ -e "$d" ] && scrub_dir_files' in bcli:
            errs.append("build-release-cli.yml scrub loop must not use short-circuit && under set -e")

        platforms = re.findall(r"^\s*-\s+platform:\s*(\S+)", bcli, re.MULTILINE)
        if sorted(platforms) != ["darwin-arm64", "linux-aarch64", "linux-x86_64", "windows-x86_64"]:
            errs.append(f"build-release-cli.yml unexpected matrix platforms: {platforms}")
        plat_cond_m = re.search(r"if\s*\(([^\n;]+)\)\s*fail\('invalid_platform'\)", bcli)
        if not plat_cond_m:
            errs.append("build-release-cli.yml missing invalid_platform guard")
        else:
            cond_js = plat_cond_m.group(1)
            probe = (
                "const platforms = "
                + repr(platforms)
                + ";\nconst bad = ['../bad', 'Linux-x86_64', 'a b', ''];\n"
                + "for (const osArch of platforms) { if ("
                + cond_js
                + ") process.exit(2); }\n"
                + "for (const osArch of bad) { if (!("
                + cond_js
                + ")) process.exit(3); }\n"
            )
            res = subprocess.run(["node", "--input-type=module", "-e", probe], capture_output=True, text=True)
            if res.returncode != 0:
                errs.append(f"build-release-cli.yml invalid_platform predicate rejected matrix or accepted bad input (rc={res.returncode})")

    qa_yml = (tree_root / ".github" / "workflows" / "nightly-qa-longevity.yml").read_text(encoding="utf-8")
    if not re.search(r"^\s*schedule\s*:", qa_yml, re.MULTILINE):
        errs.append("nightly-qa-longevity.yml must declare an automatic schedule trigger")
    cron_m = re.search(r"cron:\s*'(\d+)\s+([0-9,*/-]+)\s+\*\s+\*\s+\*'", qa_yml)
    if not cron_m:
        errs.append("Expected 5-field cron expression in nightly-qa-longevity.yml")
    else:
        minute = int(cron_m.group(1))
        if not (0 < minute < 60 and minute not in (15, 30)):
            errs.append(f"Expected off-peak cron minute in nightly-qa-longevity.yml, got {minute}")
    if "&& github.event_name == 'workflow_dispatch'" in qa_yml:
        errs.append("nightly-qa-longevity.yml jobs must allow scheduled runs (not restrict to workflow_dispatch only)")
    for needle in (
        "runs-on: ubuntu-24.04",
        "environment: release-source-approval",
        "audit-runners --workflows .github/workflows --policy ci/standard-runner-policy.json",
        "scripts/bootstrap-release.sh -- checkout",
        "unset SOURCE_DEPLOY_KEY SOURCE_KNOWN_HOSTS SOURCE_REPO",
        "--target nightly-qa-dispatch",
    ):
        if needle not in qa_yml:
            errs.append(f"nightly-qa-longevity.yml missing expected parity directive: {needle}")
    for retired in (
        "ci/tag-flow-dispatch.mjs",
        "ci/nightly-qa-dispatch.mjs",
        "ci/test_nightly_qa_dispatch.mjs",
        "ci/nightly-testflight-dispatch.mjs",
        "ci/test_nightly_testflight_dispatch.mjs",
        "ci/dispatch-common.mjs",
        "ci/promote-release.mjs",
        "ci/test_promote_release.mjs",
        "ci/publish-agent-repo.mjs",
        "ci/agent-repo-backends.mjs",
        "ci/test_publish_agent_repo.mjs",
    ):
        if (tree_root / retired).exists():
            errs.append(f"Retired Batch 1-5 script must not remain in public repo: {retired}")

    tf_yml = (tree_root / ".github" / "workflows" / "nightly-testflight.yml").read_text(encoding="utf-8")
    if not re.search(r"^\s*schedule\s*:", tf_yml, re.MULTILINE):
        errs.append("nightly-testflight.yml must declare an automatic schedule trigger")
    tf_cron = re.search(r"cron:\s*'(\d+)\s+([0-9,*/-]+)\s+\*\s+\*\s+\*'", tf_yml)
    if not tf_cron:
        errs.append("Expected 5-field cron expression in nightly-testflight.yml")
    else:
        minute = int(tf_cron.group(1))
        if not (0 < minute < 60):
            errs.append(f"Expected off-hour cron minute in nightly-testflight.yml, got {minute}")
    if "&& github.event_name == 'workflow_dispatch'" in tf_yml:
        errs.append("nightly-testflight.yml jobs must allow scheduled runs (not restrict to workflow_dispatch only)")
    for needle in (
        "vars.NIGHTLY_SCHEDULE_DISABLED != 'true'",
        "environment: downloads",
        "environment: release-source-approval",
        "REQUIRE_SOURCE_CI_GATE: 'true'",
        "scripts/bootstrap-release.sh -- checkout",
        "unset SOURCE_DEPLOY_KEY SOURCE_KNOWN_HOSTS SOURCE_REPO",
        "--target nightly-testflight-preflight",
        "--target nightly-testflight-dispatch",
    ):
        if needle not in tf_yml:
            errs.append(f"nightly-testflight.yml missing expected parity directive: {needle}")

    # Batch 4 promote-release.yml parity, OCI bootstrap, and isolation checks
    pr_yml = (tree_root / ".github" / "workflows" / "promote-release.yml").read_text(encoding="utf-8")
    pr_calls = re.findall(r"bash scripts/bootstrap-release\.sh -- checkout \\\n\s+--allow-submodules true\b", pr_yml)
    if len(pr_calls) != 3:
        errs.append(f"promote-release.yml expected 3 '--allow-submodules true' checkout calls, found {len(pr_calls)}")
    for k in oci_env_keys:
        if pr_yml.count(f"{k}:") < 3:
            errs.append(f"promote-release.yml missing {k} env forwarding on all 3 checkout jobs")
    for needle in (
        "environment: package-signing",
        "environment: app-store",
        "scripts/bootstrap-release.sh -- checkout",
        "unset SOURCE_DEPLOY_KEY SOURCE_KNOWN_HOSTS SOURCE_REPO",
        "--target promote-contracts",
        "--target promote-resolve-rollout",
        "--target promote-release",
        "--target promote-apple",
        "--target promote-deploy-web-cdn",
        "--target promote-prune-public-releases",
        "--target promote-prune-staging-releases",
        "ci/test_verify_agent_install_e2e.mjs",
        "ci/verify-agent-install-e2e.mjs",
    ):
        if needle not in pr_yml:
            errs.append(f"promote-release.yml missing expected parity directive: {needle}")
    for forbidden_pr in ("ci/promote-release.mjs", "ci/test_promote_release.mjs"):
        if forbidden_pr in pr_yml:
            errs.append(f"promote-release.yml must not reference retired script: {forbidden_pr}")

    # Batch 5 publish-agent-repo.yml parity, OCI bootstrap (with arm64 SHA guard), and isolation checks
    par_yml = (tree_root / ".github" / "workflows" / "publish-agent-repo.yml").read_text(encoding="utf-8")
    if not re.search(r"^\s*schedule\s*:", par_yml, re.MULTILINE) or not re.search(r"cron:\s*'(\d+)\s+([0-9,*/-]+)\s+\*\s+\*\s+\*'", par_yml):
        errs.append("publish-agent-repo.yml must declare an automatic nightly schedule/cron trigger")
    if "&& github.event_name == 'workflow_dispatch'" in par_yml:
        errs.append("publish-agent-repo.yml resolve job must allow scheduled runs (not restrict to workflow_dispatch only)")
    par_calls = re.findall(r"bash scripts/bootstrap-release\.sh -- checkout \\\n\s+--allow-submodules true\b", par_yml)
    if len(par_calls) != 3:
        errs.append(f"publish-agent-repo.yml expected 3 '--allow-submodules true' checkout calls, found {len(par_calls)}")
    for k in oci_env_keys:
        if par_yml.count(f"{k}:") < 5:
            errs.append(f"publish-agent-repo.yml missing {k} env forwarding across all 5 bootstrap steps")
    for needle in (
        "environment: downloads",
        "environment: package-signing",
        "scripts/bootstrap-release.sh -- checkout",
        "unset SOURCE_DEPLOY_KEY SOURCE_KNOWN_HOSTS SOURCE_REPO",
        "--expected-sha \"${INPUT_SOURCE_REF}\"",
        "--expected-sha \"${SOURCE_SHA}\"",
        "vars.RELEASE_LIB_BIN_SHA256_ARM64",
        "--target agent-repo-stage-candidate",
        "--target agent-repo-contracts",
        "--target agent-repo-publish",
        "resolve-agent-version --expected \"$INPUT_VERSION\"",
        "bash \"$DISPATCH_BIN\" prepare-agent-build --freerdp-prefix \"$FREERDP_PREFIX\"",
    ):
        if needle not in par_yml:
            errs.append(f"publish-agent-repo.yml missing expected parity directive: {needle}")
    for forbidden_par in ("ci/publish-agent-repo.mjs", "ci/agent-repo-backends.mjs", "ci/test_publish_agent_repo.mjs"):
        if forbidden_par in par_yml:
            errs.append(f"publish-agent-repo.yml must not reference retired script: {forbidden_par}")

    sd_path = tree_root / ".github" / "workflows" / "source-discovery.yml"
    if sd_path.exists():
        sd_yml = sd_path.read_text(encoding="utf-8")
        if not re.search(r"^\s*schedule\s*:", sd_yml, re.MULTILINE) or not re.search(r"cron:\s*'(\d+)\s+\*\s+\*\s+\*\s+\*'", sd_yml):
            errs.append("source-discovery.yml must declare an automatic schedule/cron trigger")
        if "&& github.event_name == 'workflow_dispatch'" in sd_yml:
            errs.append("source-discovery.yml jobs must allow scheduled runs (not restrict to workflow_dispatch only)")

    # --no-source / -NoSource must scrub SSH credentials and SOURCE_REPO while preserving
    # SOURCE_REPOSITORY (gated downstream by release.toml target pass_env allowlists).
    boot_sh_fp = tree_root / "scripts" / "bootstrap-release.sh"
    if boot_sh_fp.exists():
        boot_sh = boot_sh_fp.read_text(encoding="utf-8")
        sh_scrub = re.search(r'if \[ "\$REQUIRE_SOURCE" -eq 0 \]; then\n\s+unset ([^\n]+)\nfi', boot_sh)
        if not sh_scrub:
            errs.append("bootstrap-release.sh missing --no-source unset block")
        else:
            sh_unset_vars = sh_scrub.group(1).split()
            for req_var in ("SOURCE_DEPLOY_KEY", "SOURCE_KNOWN_HOSTS", "SOURCE_REPO"):
                if req_var not in sh_unset_vars:
                    errs.append(f"bootstrap-release.sh --no-source must unset {req_var}")
            if "SOURCE_REPOSITORY" in sh_unset_vars:
                errs.append("bootstrap-release.sh --no-source must preserve SOURCE_REPOSITORY")

    boot_ps1_fp = tree_root / "scripts" / "bootstrap-release.ps1"
    if boot_ps1_fp.exists():
        boot_ps1 = boot_ps1_fp.read_text(encoding="utf-8")
        ps1_scrub = re.search(
            r"if \(\$NoSource\) \{\r?\n\s+Remove-Item ([^\r\n]+?)\s+-ErrorAction SilentlyContinue\r?\n\s+\}",
            boot_ps1,
        )
        if not ps1_scrub:
            errs.append("bootstrap-release.ps1 missing -NoSource Remove-Item block")
        else:
            ps1_unset_vars = [tok.strip().rstrip(",") for tok in ps1_scrub.group(1).split(",") if tok.strip()]
            for req_var in ("Env:SOURCE_DEPLOY_KEY", "Env:SOURCE_KNOWN_HOSTS", "Env:SOURCE_REPO"):
                if req_var not in ps1_unset_vars:
                    errs.append(f"bootstrap-release.ps1 -NoSource must remove {req_var}")
            if "Env:SOURCE_REPOSITORY" in ps1_unset_vars:
                errs.append("bootstrap-release.ps1 -NoSource must preserve Env:SOURCE_REPOSITORY")
    return errs


errors = audit_tree(root)
if errors:
    for e in errors:
        print(f"[bootstrap-contracts] ERROR: {e}", file=sys.stderr)
    sys.exit(1)

# Live runtime checks on embedded build-release-cli.yml Node scripts & scrub step
bcli_txt = (root / ".github" / "workflows" / "build-release-cli.yml").read_text(encoding="utf-8")
node_blocks = re.findall(r"node --input-type=module <<'NODE'\n(.*?)\n\s*NODE", bcli_txt, re.DOTALL)
if len(node_blocks) != 2:
    print(f"[bootstrap-contracts] ERROR: Expected 2 embedded Node scripts in build-release-cli.yml, found {len(node_blocks)}", file=sys.stderr)
    sys.exit(1)
with tempfile.TemporaryDirectory() as tmp:
    for idx, raw_js in enumerate(node_blocks):
        js_file = pathlib.Path(tmp) / f"embedded_{idx}.mjs"
        js_file.write_text(textwrap.dedent(raw_js), encoding="utf-8")
        chk = subprocess.run(["node", "--check", str(js_file)], capture_output=True, text=True)
        if chk.returncode != 0:
            print(f"[bootstrap-contracts] ERROR: Embedded JS block {idx} failed node --check: {chk.stderr}", file=sys.stderr)
            sys.exit(1)

scrub_m = re.search(r"- name: Scrub temporary build and stage files\n.*?run: \|\n(.*?)(?=\n  [a-z_-]+:|\Z)", bcli_txt, re.DOTALL)
if not scrub_m:
    print("[bootstrap-contracts] ERROR: Could not extract scrub step script from build-release-cli.yml", file=sys.stderr)
    sys.exit(1)
scrub_script = textwrap.dedent(scrub_m.group(1))
bash_bin = os.environ.get("BASH_BIN") or shutil.which("bash") or "bash"
with tempfile.TemporaryDirectory() as tmp:
    empty_tmp = pathlib.Path(tmp) / "empty"
    empty_tmp.mkdir()
    r_empty = subprocess.run(
        [bash_bin, "-c", scrub_script],
        env={**os.environ, "RUNNER_TEMP": str(empty_tmp), "MATRIX_PLATFORM": "linux-x86_64"},
        capture_output=True,
        text=True,
    )
    if r_empty.returncode != 0:
        print(
            f"[bootstrap-contracts] ERROR: Scrub step failed on empty RUNNER_TEMP (rc={r_empty.returncode}, bash={bash_bin!r}): stderr={r_empty.stderr!r} stdout={r_empty.stdout!r}",
            file=sys.stderr,
        )
        sys.exit(1)

    pop_tmp = pathlib.Path(tmp) / "pop"
    (pop_tmp / "cli-bld-test123").mkdir(parents=True)
    (pop_tmp / "cli-bld-test123" / "secret.bin").write_bytes(b"secret-material" * 64)
    (pop_tmp / "omnisolo-cli-stage-linux-x86_64").mkdir(parents=True)
    (pop_tmp / "omnisolo-cli-stage-linux-x86_64" / "omni-release").write_bytes(b"binary-bytes")
    r_pop = subprocess.run(
        [bash_bin, "-c", scrub_script],
        env={**os.environ, "RUNNER_TEMP": str(pop_tmp), "MATRIX_PLATFORM": "linux-x86_64"},
        capture_output=True,
        text=True,
    )
    if r_pop.returncode != 0 or list(pop_tmp.iterdir()):
        print(
            f"[bootstrap-contracts] ERROR: Scrub step failed to clean temp dirs (rc={r_pop.returncode}, bash={bash_bin!r}, left={list(pop_tmp.iterdir())}, stderr={r_pop.stderr!r}, stdout={r_pop.stdout!r})",
            file=sys.stderr,
        )
        sys.exit(1)

# Live runtime check (POSIX): --no-source preserves SOURCE_REPOSITORY and unsets
# SOURCE_DEPLOY_KEY, SOURCE_KNOWN_HOSTS, SOURCE_REPO (including when copied via alias),
# and RELEASE_LIB_* before invoking the verified cached CLI binary.
if hasattr(os, "uname") and os.uname().sysname in ("Linux", "Darwin"):
    uname = os.uname()
    os_arch_map = {
        ("Linux", "x86_64"): "linux-x86_64",
        ("Linux", "aarch64"): "linux-aarch64",
        ("Linux", "arm64"): "linux-aarch64",
        ("Darwin", "arm64"): "darwin-arm64",
        ("Darwin", "aarch64"): "darwin-arm64",
    }
    cache_arch = os_arch_map.get((uname.sysname, uname.machine), f"{uname.sysname.lower()}-{uname.machine}")
    pin_sha = "0123456789abcdef0123456789abcdef01234567"
    probe_bytes = (
        b"#!/bin/sh\n"
        b"printf 'SOURCE_REPOSITORY=%s\\n' \"${SOURCE_REPOSITORY-__UNSET__}\"\n"
        b"printf 'SOURCE_REPO=%s\\n' \"${SOURCE_REPO-__UNSET__}\"\n"
        b"printf 'SOURCE_DEPLOY_KEY=%s\\n' \"${SOURCE_DEPLOY_KEY-__UNSET__}\"\n"
        b"printf 'SOURCE_KNOWN_HOSTS=%s\\n' \"${SOURCE_KNOWN_HOSTS-__UNSET__}\"\n"
        b"printf 'RELEASE_LIB_REPO=%s\\n' \"${RELEASE_LIB_REPO-__UNSET__}\"\n"
        b"printf 'RELEASE_LIB_DEPLOY_KEY=%s\\n' \"${RELEASE_LIB_DEPLOY_KEY-__UNSET__}\"\n"
        b"printf 'RELEASE_LIB_KNOWN_HOSTS=%s\\n' \"${RELEASE_LIB_KNOWN_HOSTS-__UNSET__}\"\n"
    )
    probe_sha = hashlib.sha256(probe_bytes).hexdigest()
    expected_env_out = {
        "SOURCE_REPOSITORY": "example-org/app-source",
        "SOURCE_REPO": "__UNSET__",
        "SOURCE_DEPLOY_KEY": "__UNSET__",
        "SOURCE_KNOWN_HOSTS": "__UNSET__",
        "RELEASE_LIB_REPO": "__UNSET__",
        "RELEASE_LIB_DEPLOY_KEY": "__UNSET__",
        "RELEASE_LIB_KNOWN_HOSTS": "__UNSET__",
    }
    with tempfile.TemporaryDirectory() as tmp:
        runner_tmp = pathlib.Path(tmp) / "rtmp"
        runner_tmp.mkdir(mode=0o700)
        os.chmod(runner_tmp, 0o700)
        cache_dir = runner_tmp / "omni-release-bin"
        cache_dir.mkdir(mode=0o700)
        os.chmod(cache_dir, 0o700)
        probe_bin = cache_dir / f"omni-release-{pin_sha}-{cache_arch}"
        probe_bin.write_bytes(probe_bytes)
        os.chmod(probe_bin, 0o500)
        sidecar = cache_dir / f"{probe_bin.name}.sha256"
        sidecar.write_text(f"{probe_sha}\nsource:{pin_sha}\n", encoding="utf-8")
        os.chmod(sidecar, 0o400)
        for case_label, set_source_repo in (
            ("SOURCE_REPO and SOURCE_REPOSITORY set", True),
            ("only SOURCE_REPOSITORY set", False),
        ):
            probe_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "RUNNER_TEMP": str(runner_tmp),
                "RELEASE_LIB_REPO": "git@github.com:example-org/release-lib.git",
                "RELEASE_LIB_REF": "v0.1.1",
                "RELEASE_LIB_SHA": pin_sha,
                "RELEASE_LIB_DEPLOY_KEY": "example-lib-key-material",
                "RELEASE_LIB_KNOWN_HOSTS": "example-lib-known-hosts",
                "SOURCE_REPOSITORY": "example-org/app-source",
                "SOURCE_DEPLOY_KEY": "example-src-key-material",
                "SOURCE_KNOWN_HOSTS": "example-src-known-hosts",
            }
            if set_source_repo:
                probe_env["SOURCE_REPO"] = "git@github.com:example-org/app-source.git"
            r_probe = subprocess.run(
                [bash_bin, str(root / "scripts" / "bootstrap-release.sh"), "--no-source", "--", "--probe"],
                env=probe_env,
                capture_output=True,
                text=True,
            )
            if r_probe.returncode != 0:
                print(
                    f"[bootstrap-contracts] ERROR: --no-source runtime probe ({case_label}) failed (rc={r_probe.returncode}): stderr={r_probe.stderr!r} stdout={r_probe.stdout!r}",
                    file=sys.stderr,
                )
                sys.exit(1)
            observed = dict(line.split("=", 1) for line in r_probe.stdout.splitlines() if "=" in line)
            if observed != expected_env_out:
                print(
                    f"[bootstrap-contracts] ERROR: --no-source env mismatch ({case_label}): expected={expected_env_out!r} got={observed!r}",
                    file=sys.stderr,
                )
                sys.exit(1)
    print("[bootstrap-contracts] Live --no-source environment preservation probe passed (2/2).")

# RED-before-GREEN self-checks against temporary mutated workflow copies
mutations = [
    ("build-release-cli.yml", "actions/cache added", lambda s: s + "\n      - uses: actions/cache@0000000000000000000000000000000000000000\n"),
    ("build-release-cli.yml", "actions/upload-artifact added", lambda s: s + "\n      - uses: actions/upload-artifact@0000000000000000000000000000000000000000\n"),
    ("build-release-cli.yml", "pull_request_target added", lambda s: s.replace("workflow_dispatch:", "pull_request_target:\n  workflow_dispatch:", 1)),
    ("build-release-cli.yml", "pull_request added", lambda s: s.replace("workflow_dispatch:", "pull_request:\n  workflow_dispatch:", 1)),
    ("build-release-cli.yml", "is_private gate removed", lambda s: s.replace("is_private !== true", "true === false")),
    ("build-release-cli.yml", "Cargo.lock CRLF strip removed", lambda s: s.replace("tr -d '\\r' < \"$SRC_DIR/Cargo.lock\" | grep -E '^source = '", "grep -E '^source = ' \"$SRC_DIR/Cargo.lock\"")),
    ("build-release-cli.yml", "always() scrub step removed", lambda s: s.replace("if: always()", "if: success()")),
    ("build-release-cli.yml", "osArch missing underscore support", lambda s: re.sub(r"if\s*\([^\n;]+\)\s*fail\('invalid_platform'\)", "if (!/^[a-z0-9-]+$/.test(osArch)) fail('invalid_platform')", s)),
    ("build-release-cli.yml", "scrub loop nullglob removed", lambda s: s.replace("shopt -s nullglob\n", "")),
    ("build-release-cli.yml", "private Docker Hub slug leaked", lambda s: s + "\n# omni" + "solo/private\n"),
    ("tag-flow.yml", "--allow-submodules true removed", lambda s: s.replace("--allow-submodules true", "")),
    ("nightly-qa-longevity.yml", "dispatch timeout-minutes lowered below 25", lambda s: s.replace("timeout-minutes: 25", "timeout-minutes: 20")),
    ("nightly-qa-longevity.yml", "automatic schedule trigger removed", lambda s: re.sub(r"(?m)^\s*schedule:\n(?:\s*#[^\n]*\n)*\s*-\s*cron:[^\n]*\n", "", s, count=1)),
    ("nightly-testflight.yml", "automatic schedule trigger removed", lambda s: re.sub(r"(?m)^\s*schedule:\n(?:\s*#[^\n]*\n)*\s*-\s*cron:[^\n]*\n", "", s, count=1)),
    ("nightly-testflight.yml", "policy job restricted to workflow_dispatch only", lambda s: s.replace("github.ref == 'refs/heads/main'", "github.ref == 'refs/heads/main' && github.event_name == 'workflow_dispatch'", 1)),
    ("promote-release.yml", "--allow-submodules true removed", lambda s: s.replace("--allow-submodules true", "", 1)),
    ("promote-release.yml", "private release script path leaked", lambda s: s + "\n# scripts" + "/release/secret.mjs\n"),
    ("publish-agent-repo.yml", "--allow-submodules true removed", lambda s: s.replace("--allow-submodules true", "", 1)),
    ("publish-agent-repo.yml", "automatic schedule trigger removed", lambda s: re.sub(r"(?m)^\s*schedule:\n(?:\s*#[^\n]*\n)*\s*-\s*cron:[^\n]*\n", "", s, count=1)),
    ("publish-agent-repo.yml", "arm64 SHA guard removed", lambda s: s.replace("RELEASE_LIB_BIN_SHA256_ARM64", "RELEASE_LIB_BIN_SHA256")),
    ("publish-agent-repo.yml", "retired publish-agent-repo.mjs referenced", lambda s: s + "\n# ci/publish-agent-repo.mjs\n"),
    ("publish-agent-repo.yml", "private release script path leaked", lambda s: s + "\n# scripts" + "/release/secret.mjs\n"),
    ("source-discovery.yml", "automatic schedule trigger removed", lambda s: re.sub(r"(?m)^\s*schedule:\n(?:\s*#[^\n]*\n)*\s*-\s*cron:[^\n]*\n", "", s, count=1)),
]
for wf_name, desc, mutator in mutations:
    with tempfile.TemporaryDirectory() as tmp:
        troot = pathlib.Path(tmp)
        (troot / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
        (troot / "scripts").mkdir(parents=True, exist_ok=True)
        for sf in ("bootstrap-release.sh", "bootstrap-release.ps1"):
            shutil.copy2(root / "scripts" / sf, troot / "scripts" / sf)
        for wf in (root / ".github" / "workflows").glob("*.yml"):
            shutil.copy2(wf, troot / ".github" / "workflows" / wf.name)
        target = troot / ".github" / "workflows" / wf_name
        target.write_text(mutator(target.read_text(encoding="utf-8")), encoding="utf-8")
        mut_errs = audit_tree(troot)
        if not mut_errs:
            print(f"[bootstrap-contracts] ERROR: RED mutation '{desc}' in {wf_name} was not rejected!", file=sys.stderr)
            sys.exit(1)

print(f"[bootstrap-contracts] RED workflow mutation self-checks passed ({len(mutations)}/{len(mutations)} rejected).")

script_mutations = [
    (
        "bootstrap-release.sh",
        "--no-source unsets SOURCE_REPOSITORY",
        lambda s: s.replace(
            "unset SOURCE_DEPLOY_KEY SOURCE_KNOWN_HOSTS SOURCE_REPO",
            "unset SOURCE_DEPLOY_KEY SOURCE_KNOWN_HOSTS SOURCE_REPO SOURCE_REPOSITORY",
            1,
        ),
    ),
    (
        "bootstrap-release.sh",
        "--no-source omits SOURCE_DEPLOY_KEY",
        lambda s: s.replace(
            "unset SOURCE_DEPLOY_KEY SOURCE_KNOWN_HOSTS SOURCE_REPO",
            "unset SOURCE_KNOWN_HOSTS SOURCE_REPO",
            1,
        ),
    ),
    (
        "bootstrap-release.ps1",
        "-NoSource removes Env:SOURCE_REPOSITORY",
        lambda s: s.replace(
            "Env:SOURCE_DEPLOY_KEY, Env:SOURCE_KNOWN_HOSTS, Env:SOURCE_REPO -ErrorAction",
            "Env:SOURCE_DEPLOY_KEY, Env:SOURCE_KNOWN_HOSTS, Env:SOURCE_REPO, Env:SOURCE_REPOSITORY -ErrorAction",
            1,
        ),
    ),
    (
        "bootstrap-release.ps1",
        "-NoSource omits Env:SOURCE_DEPLOY_KEY",
        lambda s: s.replace(
            "Env:SOURCE_DEPLOY_KEY, Env:SOURCE_KNOWN_HOSTS, Env:SOURCE_REPO -ErrorAction",
            "Env:SOURCE_KNOWN_HOSTS, Env:SOURCE_REPO -ErrorAction",
            1,
        ),
    ),
]
for sf_name, desc, mutator in script_mutations:
    with tempfile.TemporaryDirectory() as tmp:
        troot = pathlib.Path(tmp)
        (troot / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
        (troot / "scripts").mkdir(parents=True, exist_ok=True)
        for sf in ("bootstrap-release.sh", "bootstrap-release.ps1"):
            shutil.copy2(root / "scripts" / sf, troot / "scripts" / sf)
        for wf in (root / ".github" / "workflows").glob("*.yml"):
            shutil.copy2(wf, troot / ".github" / "workflows" / wf.name)
        target = troot / "scripts" / sf_name
        mutated = mutator(target.read_text(encoding="utf-8"))
        if mutated == target.read_text(encoding="utf-8"):
            print(f"[bootstrap-contracts] ERROR: RED mutation '{desc}' in {sf_name} was a no-op!", file=sys.stderr)
            sys.exit(1)
        target.write_text(mutated, encoding="utf-8")
        if not audit_tree(troot):
            print(f"[bootstrap-contracts] ERROR: RED mutation '{desc}' in {sf_name} was not rejected!", file=sys.stderr)
            sys.exit(1)

print(f"[bootstrap-contracts] RED script mutation self-checks passed ({len(script_mutations)}/{len(script_mutations)} rejected).")
PY

echo "[bootstrap-contracts] All Batches 1-5 bootstrap, v0.1.1 OCI, and public-boundary contracts passed."
