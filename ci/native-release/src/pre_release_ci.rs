//! Unattended fail-closed pre-release full test + E2E gate for
//! `nightly-testflight.yml`. Reuses the exact same private source checkout,
//! credential stripping, `env -i` toolchain compilation, clean `ci_child_environment`,
//! 13-stage `leap-release ci` execution, and encrypted diagnostic sealing as
//! `source-ci.yml`, without leaking private source paths, logs, or secrets.
use crate::{
    Environment, Result,
    ci_request::{BUILDER_REPOSITORY, CI_STAGES, PipelineIdentity, SourceCiRequest},
    clean_environment, guards,
    input::{positive_number, valid_repo_slug, valid_sha},
    launch, process, source, source_api, source_handoff,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

pub const NIGHTLY_WORKFLOW: &str =
    "omnisolo-llc/leapterm-release/.github/workflows/nightly-testflight.yml@refs/heads/main";

fn required<'a>(env: &'a Environment, key: &str) -> Result<&'a str> {
    env.get(key)
        .map(String::as_str)
        .filter(|value| !value.is_empty())
        .ok_or("Missing pre-release CI configuration")
}

/// Strictly bind pre-release CI execution to `nightly-testflight.yml` on
/// `omnisolo-llc/leapterm-release` `refs/heads/main` triggered by `schedule`
/// or `workflow_dispatch`.
pub fn require_nightly_origin(env: &Environment) -> Result<()> {
    let event = required(env, "GITHUB_EVENT_NAME")?;
    if !["schedule", "workflow_dispatch"].contains(&event) {
        return Err("Pre-release CI requires schedule or workflow_dispatch");
    }
    for (key, expected) in [
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_REF", "refs/heads/main"),
        ("GITHUB_REPOSITORY", BUILDER_REPOSITORY),
        ("GITHUB_WORKFLOW_REF", NIGHTLY_WORKFLOW),
    ] {
        if env.get(key).map(String::as_str) != Some(expected) {
            return Err("Pre-release CI origin is not authorized");
        }
    }
    if !valid_sha(required(env, "GITHUB_SHA")?)
        || !positive_number(required(env, "GITHUB_RUN_ID")?, 32)
        || !positive_number(required(env, "GITHUB_RUN_ATTEMPT")?, 16)
        || !valid_repo_slug(required(env, "SOURCE_REPOSITORY")?)
        || required(env, "SOURCE_BRANCH")? != "main"
    {
        return Err("Invalid pre-release CI run identity");
    }
    Ok(())
}

/// Deterministic opaque 24-hex fingerprint binding `(source_sha, builder_sha, catalog_sha256)`.
/// Matches `computeNightlyGateFingerprint` in `ci/nightly-testflight-dispatch.mjs`.
pub fn gate_fingerprint(
    source_sha: &str,
    builder_sha: &str,
    catalog_sha256: &str,
) -> Result<String> {
    if !valid_sha(source_sha) || !valid_sha(builder_sha) || !source_api::hash(catalog_sha256) {
        return Err("Invalid pre-release CI gate fingerprint inputs");
    }
    let payload = format!("leap-nightly-ci-gate-v1:{source_sha}:{builder_sha}:{catalog_sha256}");
    let full = format!("{:x}", Sha256::digest(payload.as_bytes()));
    Ok(full[..24].to_owned())
}

fn audit_nightly_workflow() -> Result<()> {
    let builder_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .map_err(|_| "Builder root unavailable")?;
    let policy = crate::json::parse(
        &fs::read(builder_root.join("ci/standard-runner-policy.json"))
            .map_err(|_| "Runner policy unavailable")?,
    )?;
    let audit = crate::runner_policy::audit_workflows(
        &builder_root.join(".github/workflows/nightly-testflight.yml"),
        &policy,
    )?;
    if !audit["findings"].as_array().is_some_and(Vec::is_empty) {
        return Err("Nightly pre-release CI workflow policy refused");
    }
    Ok(())
}

fn validate_checkout_credentials(env: &Environment) -> Result<(&str, &str)> {
    let key_data = required(env, "SOURCE_DEPLOY_KEY")?;
    let hosts = required(env, "SOURCE_KNOWN_HOSTS")?;
    if key_data.len() > 32768
        || !key_data.trim_start().starts_with("-----BEGIN ")
        || !key_data.contains("PRIVATE KEY-----")
        || hosts.len() > 65536
    {
        return Err("Invalid pre-release CI checkout credential format");
    }
    Ok((key_data, hosts))
}

fn acquire_private_main_source(
    env: &Environment,
    root: &Path,
    src: &Path,
    requested_sha: &str,
    builder_sha: &str,
    resolve_predecessor: bool,
    full_history: bool,
) -> Result<(String, Option<String>)> {
    let (key_data, hosts) = validate_checkout_credentials(env)?;
    let key = root.join("identity");
    let known = root.join("known_hosts");
    let website_key = root.join("website-identity");
    launch::private_file(
        &key,
        format!("{}\n", key_data.replace("\r\n", "\n").trim()).as_bytes(),
    )?;
    launch::private_file(
        &known,
        format!("{}\n", hosts.replace("\r\n", "\n").trim()).as_bytes(),
    )?;
    let result = (|| {
        let mut acquisition = launch::checkout_environment(env, &key, &known)?;
        acquisition.insert(
            "NATIVE_GIT_LOG".into(),
            root.join("bootstrap.log").to_string_lossy().into_owned(),
        );
        let website = env
            .get("SOURCE_SUBMODULE_DEPLOY_KEY_BASE64")
            .filter(|value| !value.is_empty())
            .map(|value| -> Result<Environment> {
                launch::private_file(&website_key, &launch::decode_submodule_key(value)?)?;
                launch::checkout_environment(env, &website_key, &known)
            })
            .transpose()?;
        let origin_url = format!(
            "ssh://git@ssh.github.com:443/{}.git",
            required(env, "SOURCE_REPOSITORY")?
        );
        for args in [
            vec!["init".into(), "-q".into()],
            vec!["config".into(), "core.autocrlf".into(), "false".into()],
            vec!["remote".into(), "add".into(), "origin".into(), origin_url],
        ] {
            source::git(src, &args, &acquisition)?;
        }
        let explicit_predecessor = resolve_predecessor
            && env
                .get("SOURCE_CI_AGENT_PREDECESSOR_SHA")
                .is_some_and(|v| !v.trim().is_empty());
        let need_full = full_history
            || explicit_predecessor
            || (resolve_predecessor && !requested_sha.is_empty());
        let min_depth = if resolve_predecessor { 2 } else { 1 };
        let resolved = launch::fetch_reviewed_branch(
            src,
            "main",
            requested_sha,
            need_full,
            min_depth,
            &acquisition,
        )?;
        let predecessor = if resolve_predecessor {
            let configured = env
                .get("SOURCE_CI_AGENT_PREDECESSOR_SHA")
                .map(|v| v.trim().to_ascii_lowercase())
                .filter(|v| !v.is_empty());
            let candidate = if let Some(explicit) = configured {
                if !valid_sha(&explicit) || explicit == resolved {
                    return Err("Invalid pre-release agent predecessor SHA");
                }
                source::git(
                    src,
                    &[
                        "merge-base".into(),
                        "--is-ancestor".into(),
                        explicit.clone(),
                        resolved.clone(),
                    ],
                    &acquisition,
                )?;
                explicit
            } else {
                let raw = source::git(
                    src,
                    &[
                        "rev-parse".into(),
                        "--verify".into(),
                        format!("{resolved}~1"),
                    ],
                    &acquisition,
                )?;
                let parent_sha = String::from_utf8(raw)
                    .map_err(|_| "Invalid predecessor commit metadata")?
                    .trim()
                    .to_ascii_lowercase();
                if !valid_sha(&parent_sha) || parent_sha == resolved {
                    return Err("Predecessor commit unavailable for agent-lifecycle stage");
                }
                parent_sha
            };
            Some(candidate)
        } else {
            None
        };
        source::git(
            src,
            &[
                "checkout".into(),
                "--quiet".into(),
                "--detach".into(),
                resolved.clone(),
            ],
            &acquisition,
        )?;
        let checkout = clean_environment(env);
        source::materialize_scoped(
            src,
            &resolved,
            Some(builder_sha),
            env.get("SOURCE_SUBMODULE_TOKEN")
                .map(String::as_str)
                .unwrap_or(""),
            website.as_ref(),
            &checkout,
        )?;
        Ok((resolved, predecessor))
    })();
    let cleanup_ok = fs::remove_file(&key).is_ok()
        && fs::remove_file(&known).is_ok()
        && (!website_key.exists() || fs::remove_file(&website_key).is_ok());
    if !cleanup_ok {
        return Err("Pre-release CI checkout credential cleanup failed");
    }
    result
}

pub fn strip_checkout_credentials(env: &Environment) -> Environment {
    let mut parent = env.clone();
    for name in [
        "SOURCE_DEPLOY_KEY",
        "SOURCE_KNOWN_HOSTS",
        "SOURCE_SUBMODULE_TOKEN",
        "SOURCE_SUBMODULE_DEPLOY_KEY_BASE64",
        "STORAGE_CONFIG",
        "BUILD_CACHE_STORAGE_CONFIG",
        "LEAP_TRUSTED_CI_CACHE_DIR",
    ] {
        parent.remove(name);
    }
    parent
}

/// Build the tightly scoped parent-only environment for `pre-release-cache-restore`
/// and `pre-release-cache-save`. Contains ONLY minimal OS/Rust paths, source root,
/// and private build-cache storage configuration; never receives checkout keys,
/// signing secrets, or GitHub tokens.
pub fn trusted_ci_cache_environment(
    env: &Environment,
    build_env: &Environment,
    src: &Path,
) -> Option<Environment> {
    let storage = env
        .get("STORAGE_CONFIG")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let build_cache = env
        .get("BUILD_CACHE_STORAGE_CONFIG")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    if storage.is_none() && build_cache.is_none() {
        return None;
    }
    let mut cache_env = clean_environment(env);
    for key in ["HOME", "CARGO_HOME", "CARGO_TARGET_DIR", "RUSTUP_HOME"] {
        if let Some(value) = build_env.get(key) {
            cache_env.insert(key.into(), value.clone());
        }
    }
    cache_env.insert(
        "LEAP_RELEASE_SOURCE_ROOT".into(),
        src.to_string_lossy().into_owned(),
    );
    if let Some(value) = storage {
        cache_env.insert("STORAGE_CONFIG".into(), value.to_owned());
    }
    if let Some(value) = build_cache {
        cache_env.insert("BUILD_CACHE_STORAGE_CONFIG".into(), value.to_owned());
    }
    if let Some(predecessor) = env
        .get("LEAP_E2E_AGENT_PREDECESSOR_COMMIT")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        cache_env.insert(
            "LEAP_E2E_AGENT_PREDECESSOR_COMMIT".into(),
            predecessor.to_owned(),
        );
    }
    if let Some(timing_sha) = env
        .get("LEAP_CI_TIMING_PROFILE_SHA256")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        && source_api::hash(timing_sha)
    {
        cache_env.insert(
            "LEAP_CI_TIMING_PROFILE_SHA256".into(),
            timing_sha.to_owned(),
        );
    }
    if let Some(source_sha) = env
        .get("RESOLVED_SOURCE_SHA")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        && valid_sha(source_sha)
    {
        cache_env.insert(
            "LEAP_CI_PREBUILT_BINS_SOURCE_SHA".into(),
            source_sha.to_owned(),
        );
    }
    Some(cache_env)
}

fn native_target_cache_env(env: &Environment) -> Environment {
    let mut cache_env = clean_environment(env);
    for key in [
        "BUILD_CACHE_STORAGE_CONFIG",
        "STORAGE_CONFIG",
        "SOURCE_REPOSITORY",
    ] {
        if let Some(value) = env.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()) {
            cache_env.insert(key.into(), value.to_owned());
        }
    }
    cache_env
}

fn summarize_cache_counts(output: &[u8], first_key: &str, second_key: &str) -> Option<(u64, u64)> {
    let parsed = crate::json::parse(output).ok()?;
    let a = parsed.get(first_key)?.as_u64()?;
    let b = parsed.get(second_key)?.as_u64()?;
    Some((a, b))
}

fn create_private_scratch(
    env: &Environment,
    prefix: &str,
) -> Result<(tempfile::TempDir, PathBuf, PathBuf)> {
    let runner = PathBuf::from(required(env, "RUNNER_TEMP")?)
        .canonicalize()
        .map_err(|_| "Pre-release CI runner directory unavailable")?;
    guards::directory(&runner)?;
    let scratch = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(&runner)
        .map_err(|_| "Private pre-release CI workspace unavailable")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(scratch.path(), fs::Permissions::from_mode(0o700))
            .map_err(|_| "Cannot secure pre-release CI workspace")?;
    }
    let root = scratch
        .path()
        .canonicalize()
        .map_err(|_| "Private pre-release CI workspace unavailable")?;
    let src = root.join("source");
    launch::directory(&src)?;
    Ok((scratch, root, src))
}

pub struct DeterministicScratch(PathBuf);

impl DeterministicScratch {
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for DeterministicScratch {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.0)
            && meta.is_dir()
            && !guards::reparse(&meta)
        {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

/// Create a deterministic non-symlink scratch directory `$RUNNER_TEMP/<name>`
/// with private `0o700` permissions and clean it on drop. Used by pre-release
/// CI stages so `source` paths stay stable across runs for Cargo caching.
pub fn create_deterministic_ci_scratch(
    env: &Environment,
    name: &str,
) -> Result<(DeterministicScratch, PathBuf, PathBuf)> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("Invalid pre-release CI scratch name");
    }
    let runner_raw = PathBuf::from(required(env, "RUNNER_TEMP")?);
    let runner_meta = fs::symlink_metadata(&runner_raw)
        .map_err(|_| "Pre-release CI runner directory unavailable")?;
    if !runner_meta.is_dir() || guards::reparse(&runner_meta) {
        return Err("Pre-release CI runner directory unsafe");
    }
    let runner = runner_raw
        .canonicalize()
        .map_err(|_| "Pre-release CI runner directory unavailable")?;
    guards::directory(&runner)?;

    let scratch_path = runner.join(name);
    match fs::symlink_metadata(&scratch_path) {
        Ok(meta) => {
            if !meta.is_dir() || guards::reparse(&meta) {
                return Err("Pre-existing pre-release CI workspace is unsafe");
            }
            fs::remove_dir_all(&scratch_path)
                .map_err(|_| "Cannot reset pre-release CI workspace")?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("Cannot inspect pre-release CI workspace"),
    }
    fs::create_dir(&scratch_path).map_err(|_| "Private pre-release CI workspace unavailable")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&scratch_path, fs::Permissions::from_mode(0o700))
            .map_err(|_| "Cannot secure pre-release CI workspace")?;
    }
    let root = scratch_path
        .canonicalize()
        .map_err(|_| "Private pre-release CI workspace unavailable")?;
    if root != runner.join(name) {
        return Err("Pre-release CI workspace resolved unexpectedly");
    }
    guards::directory(&root)?;
    let src = root.join("source");
    launch::directory(&src)?;
    Ok((DeterministicScratch(root.clone()), root, src))
}

/// Resolve the exact `main` source SHA (or verified ancestor override),
/// compute the opaque `catalog_sha256` from the pinned source's own
/// `leap-release helper validation source-ci-catalog`, and output ONLY opaque
/// hashes (`source_sha`, `predecessor_sha`, `catalog_sha256`, `gate_fingerprint`).
pub fn resolve_nightly_source(env: &Environment) -> Result<()> {
    require_nightly_origin(env)?;
    audit_nightly_workflow()?;
    let requested = env
        .get("INPUT_SOURCE_SHA")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !requested.is_empty() && !valid_sha(&requested) {
        return Err("Invalid requested source SHA");
    }
    let builder_sha = required(env, "GITHUB_SHA")?.to_owned();
    let (_scratch, root, src) = create_private_scratch(env, "native-nightly-resolve-")?;
    let mut bootstrap = launch::private_file(&root.join("bootstrap.log"), b"")?;
    launch::private_file(&root.join("task.log"), b"")?;

    let result = (|| {
        println!("Native pre-release CI phase: private-checkout");
        let (source_sha, predecessor) = acquire_private_main_source(
            env,
            &root,
            &src,
            &requested,
            &builder_sha,
            true,
            !requested.is_empty(),
        )?;
        let predecessor_sha =
            predecessor.ok_or("Predecessor commit missing for agent-lifecycle stage")?;
        let parent = strip_checkout_credentials(env);
        let cache_env = native_target_cache_env(env);
        let (binary, build_env) = launch::build_release_cli(
            &src,
            &root,
            &parent,
            &cache_env,
            &source_sha,
            true,
            &mut bootstrap,
        )?;
        let mut helper_env = clean_environment(&parent);
        for key in ["HOME", "CARGO_HOME", "CARGO_TARGET_DIR", "RUSTUP_HOME"] {
            if let Some(value) = build_env.get(key) {
                helper_env.insert(key.into(), value.clone());
            }
        }
        helper_env.insert(
            "LEAP_RELEASE_SOURCE_ROOT".into(),
            src.to_string_lossy().into_owned(),
        );
        println!("Native pre-release CI phase: catalog-digest");
        let output = process::run(
            &binary,
            &[
                "helper".into(),
                "validation".into(),
                "source-ci-catalog".into(),
                "--source-sha".into(),
                source_sha.clone(),
            ],
            &root,
            &helper_env,
            Duration::from_secs(300),
            None,
        )?;
        let summary = crate::json::parse(&output)?;
        let catalog_sha256 = summary["catalog_sha256"]
            .as_str()
            .filter(|v| source_api::hash(v))
            .ok_or("Invalid source-CI catalog digest")?
            .to_owned();
        let fingerprint = gate_fingerprint(&source_sha, &builder_sha, &catalog_sha256)?;
        let timing_profile_sha256 = if let Some(ci_cache_env) =
            trusted_ci_cache_environment(env, &build_env, &src)
        {
            let timing_dir = root.join("timing-plan");
            launch::directory(&timing_dir)?;
            println!("Native pre-release CI phase: timing-plan");
            match process::run(
                &binary,
                &[
                    "helper".into(),
                    "artifacts".into(),
                    "pre-release-timing-plan".into(),
                    "--dir".into(),
                    timing_dir.to_string_lossy().into_owned(),
                ],
                &root,
                &ci_cache_env,
                Duration::from_secs(120),
                None,
            ) {
                Ok(out) => match crate::json::parse(&out) {
                    Ok(plan) => {
                        let sha = plan["timing_profile_sha256"]
                            .as_str()
                            .map(str::trim)
                            .unwrap_or("");
                        if sha.is_empty() {
                            println!("Native pre-release CI phase: timing-plan (cold fallback)");
                            String::new()
                        } else if source_api::hash(sha) {
                            let entries = plan["entries"].as_u64().unwrap_or(0);
                            let snapshots = plan["snapshots"].as_u64().unwrap_or(0);
                            println!(
                                "Native pre-release CI phase: timing-plan (entries={entries} snapshots={snapshots})"
                            );
                            sha.to_owned()
                        } else {
                            println!(
                                "Native pre-release CI phase: timing-plan (ignored malformed digest)"
                            );
                            String::new()
                        }
                    }
                    Err(_) => {
                        println!(
                            "Native pre-release CI phase: timing-plan (skipped: malformed plan)"
                        );
                        String::new()
                    }
                },
                Err(err) => {
                    println!("Native pre-release CI phase: timing-plan (skipped: {err})");
                    String::new()
                }
            }
        } else {
            String::new()
        };
        launch::write_outputs(
            env,
            &[
                ("source_sha", &source_sha),
                ("predecessor_sha", &predecessor_sha),
                ("catalog_sha256", &catalog_sha256),
                ("gate_fingerprint", &fingerprint),
                ("timing_profile_sha256", &timing_profile_sha256),
            ],
        )?;
        println!("Resolved nightly pre-release CI inputs (gate fingerprint: {fingerprint}).");
        Ok(())
    })();
    drop(bootstrap);
    if result.is_err() {
        eprintln!(
            "Checkout category: {}",
            launch::checkout_failure(&root.join("bootstrap.log"))
        );
        launch::seal(&root, env);
    }
    result
}

pub fn build_stage_request(env: &Environment) -> Result<(SourceCiRequest, String)> {
    require_nightly_origin(env)?;
    let stage = required(env, "PRE_RELEASE_CI_STAGE")?;
    if !CI_STAGES.contains(&stage) {
        return Err("Unsupported pre-release CI stage");
    }
    let shard_index = match env
        .get("PRE_RELEASE_CI_SHARD_INDEX")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        Some(raw) => raw
            .parse::<u16>()
            .map_err(|_| "Invalid pre-release CI shard index")?,
        None => 0,
    };
    let shard_count = match env
        .get("PRE_RELEASE_CI_SHARD_COUNT")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        Some(raw) => raw
            .parse::<u16>()
            .map_err(|_| "Invalid pre-release CI shard count")?,
        None => 1,
    };
    if !crate::ci_request::valid_shard_spec(stage, shard_index, shard_count) {
        return Err("Unsupported pre-release CI shard configuration");
    }
    let source_sha = required(env, "RESOLVED_SOURCE_SHA")?;
    let catalog_sha256 = required(env, "SOURCE_CI_CATALOG_SHA256")?;
    if !valid_sha(source_sha) || !source_api::hash(catalog_sha256) {
        return Err("Invalid pre-release CI stage inputs");
    }
    let request = SourceCiRequest {
        identity: PipelineIdentity {
            source_repository: required(env, "SOURCE_REPOSITORY")?.into(),
            source_sha: source_sha.into(),
            builder_repository: BUILDER_REPOSITORY.into(),
            builder_sha: required(env, "GITHUB_SHA")?.into(),
            run_id: required(env, "GITHUB_RUN_ID")?.into(),
            attempt: required(env, "GITHUB_RUN_ATTEMPT")?.into(),
        },
        source_ref: "refs/heads/main".into(),
        stage: stage.into(),
        shard_index,
        shard_count,
    };
    SourceCiRequest::parse(&serde_json::to_value(&request).map_err(|_| "Invalid CI request")?)?;
    Ok((request, catalog_sha256.into()))
}

pub fn verify_nightly_stage_receipt(
    path: &Path,
    request: &SourceCiRequest,
    expected_catalog_sha256: &str,
) -> Result<Value> {
    if path.file_name().and_then(|p| p.to_str()) != Some("source-ci-stage.json") {
        return Err("Pre-release CI receipt filename mismatch");
    }
    guards::directory(
        path.parent()
            .ok_or("Pre-release CI receipt parent missing")?,
    )?;
    let mut file = guards::open_regular(path, source_api::MAX_RECEIPT as u64)?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(source_api::MAX_RECEIPT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Pre-release CI receipt unreadable")?;
    if bytes.len() > source_api::MAX_RECEIPT {
        return Err("Pre-release CI receipt exceeds bound");
    }
    let receipt = crate::json::parse(&bytes)?;
    source_handoff::verify_stage_receipt_for_catalog(
        &receipt,
        request,
        expected_catalog_sha256,
        None,
    )
}

/// Returns `true` when `stage` requires full Git history rather than a
/// shallow `--depth=1` checkout (`security` scans history, `agent-lifecycle`
/// resolves the predecessor commit, and `packaging` verifies historical workflow
/// commits reachable from `HEAD`).
pub fn stage_requires_full_history(stage: &str) -> bool {
    matches!(stage, "security" | "agent-lifecycle" | "packaging")
}

/// Execute one zero-leak stage of the 13-stage pre-release CI gate on the exact
/// resolved `source_sha`. Strips all checkout credentials and secrets before
/// running `leap-release ci`, verifies every test case passed with zero skips,
/// and seals encrypted failure diagnostics when any check fails.
pub fn run_pre_release_ci(env: &Environment) -> Result<()> {
    let (request, catalog_sha256) = build_stage_request(env)?;
    audit_nightly_workflow()?;
    let (_scratch, root, src) = create_deterministic_ci_scratch(env, "n-ci")?;
    let mut bootstrap = launch::private_file(&root.join("bootstrap.log"), b"")?;
    launch::private_file(&root.join("task.log"), b"")?;

    let result = (|| {
        println!(
            "Native pre-release CI phase: private-checkout (stage={} shard={}/{})",
            request.stage,
            request.shard_index + 1,
            request.shard_count
        );
        let full_history = stage_requires_full_history(&request.stage);
        let (acquired, _) = acquire_private_main_source(
            env,
            &root,
            &src,
            &request.identity.source_sha,
            &request.identity.builder_sha,
            false,
            full_history,
        )?;
        if acquired != request.identity.source_sha {
            return Err("Pre-release CI resolved SHA mismatch");
        }
        let mut parent = strip_checkout_credentials(env);
        parent.insert("SOURCE_CI_CATALOG_SHA256".into(), catalog_sha256.clone());
        if let Some(timing_sha) = env
            .get("LEAP_CI_TIMING_PROFILE_SHA256")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            if !source_api::hash(timing_sha) {
                return Err("Invalid pre-release CI timing profile digest");
            }
            parent.insert(
                "LEAP_CI_TIMING_PROFILE_SHA256".into(),
                timing_sha.to_owned(),
            );
        }
        if request.stage == "agent-lifecycle" {
            let predecessor = required(env, "LEAP_E2E_AGENT_PREDECESSOR_COMMIT")?;
            if !valid_sha(predecessor) || predecessor == request.identity.source_sha {
                return Err("Invalid pre-release agent predecessor SHA");
            }
            parent.insert(
                "LEAP_E2E_AGENT_PREDECESSOR_COMMIT".into(),
                predecessor.into(),
            );
        }
        let cache_env = native_target_cache_env(env);
        let (binary, build_env) = launch::build_release_cli(
            &src,
            &root,
            &parent,
            &cache_env,
            &request.identity.source_sha,
            true,
            &mut bootstrap,
        )?;
        let cache_session = if let Some(cache_env) =
            trusted_ci_cache_environment(env, &build_env, &src)
        {
            let ci_cache = root.join("ci-cache");
            launch::directory(&ci_cache)?;
            let cache_args = vec![
                "helper".into(),
                "artifacts".into(),
                "pre-release-cache-restore".into(),
                "--stage".into(),
                request.stage.clone(),
                "--shard-index".into(),
                request.shard_index.to_string(),
                "--shard-count".into(),
                request.shard_count.to_string(),
                "--dir".into(),
                ci_cache.to_string_lossy().into_owned(),
            ];
            match process::run(
                &binary,
                &cache_args,
                &root,
                &cache_env,
                Duration::from_secs(600),
                None,
            ) {
                Ok(out) => {
                    if let Some((restored, missed)) =
                        summarize_cache_counts(&out, "restored", "missed")
                    {
                        println!(
                            "Native pre-release CI phase: private-cache-restore (restored={restored} missed={missed})"
                        );
                    } else {
                        println!("Native pre-release CI phase: private-cache-restore (ok)");
                    }
                }
                Err(err) => {
                    println!("Native pre-release CI phase: private-cache-restore (skipped: {err})");
                }
            }
            parent.insert(
                "LEAP_TRUSTED_CI_CACHE_DIR".into(),
                ci_cache.to_string_lossy().into_owned(),
            );
            Some((ci_cache, cache_env))
        } else {
            None
        };
        let ci_outcome = launch::dispatch_pre_built_ci(
            &src,
            &root,
            &binary,
            &build_env,
            &parent,
            &request,
            &mut bootstrap,
        );
        if let Some((ci_cache, cache_env)) = cache_session
            && fs::symlink_metadata(&ci_cache)
                .is_ok_and(|meta| meta.is_dir() && !meta.file_type().is_symlink())
        {
            if ci_outcome.is_err() {
                println!(
                    "Native pre-release CI phase: private-cache-save (best-effort after stage failure)"
                );
            }
            let save_args = vec![
                "helper".into(),
                "artifacts".into(),
                "pre-release-cache-save".into(),
                "--stage".into(),
                request.stage.clone(),
                "--shard-index".into(),
                request.shard_index.to_string(),
                "--shard-count".into(),
                request.shard_count.to_string(),
                "--dir".into(),
                ci_cache.to_string_lossy().into_owned(),
            ];
            match process::run(
                &binary,
                &save_args,
                &root,
                &cache_env,
                Duration::from_secs(600),
                None,
            ) {
                Ok(out) => {
                    if let Some((saved, skipped)) = summarize_cache_counts(&out, "saved", "skipped")
                    {
                        println!(
                            "Native pre-release CI phase: private-cache-save (saved={saved} skipped={skipped})"
                        );
                    } else {
                        println!("Native pre-release CI phase: private-cache-save (ok)");
                    }
                }
                Err(err) => {
                    println!("Native pre-release CI phase: private-cache-save (skipped: {err})");
                }
            }
        }
        ci_outcome?;
        let summary = verify_nightly_stage_receipt(
            &root.join("release-work/source-ci-stage.json"),
            &request,
            &catalog_sha256,
        )?;
        let passed = summary["passed"].as_u64().unwrap_or(0);
        println!(
            "Pre-release CI stage '{}' passed ({passed} verified test cases, 0 failed, 0 skipped).",
            request.stage
        );
        Ok(())
    })();
    drop(bootstrap);
    if result.is_err() {
        eprintln!(
            "Checkout category: {}",
            launch::checkout_failure(&root.join("bootstrap.log"))
        );
        launch::seal(&root, env);
    }
    result
}

/// Prebuild shared Linux debug CI binaries (`libclient_ffi.so`/`.d` + 14 workspace
/// binaries/examples) ONCE per `source_sha` inside `$RUNNER_TEMP/n-ci/{source,release-work}`
/// and publish them into private build-cache storage so ~40 parallel `source_ci_gate`
/// shards can verify and reuse them without redundant compilation.
///
/// Best-effort after origin/policy/input checks: any transient prebuild issue logs
/// an opaque warning and returns `Ok(())` because every `source_ci_gate` shard retains
/// full local compilation fallback.
pub fn prebuild_nightly_ci_bins(env: &Environment) -> Result<()> {
    require_nightly_origin(env)?;
    audit_nightly_workflow()?;
    let source_sha = required(env, "RESOLVED_SOURCE_SHA")?
        .trim()
        .to_ascii_lowercase();
    if !valid_sha(&source_sha) {
        return Err("Invalid resolved source SHA for CI prebuild");
    }
    let builder_sha = required(env, "GITHUB_SHA")?.to_owned();
    let (_scratch, root, src) = create_deterministic_ci_scratch(env, "n-ci")?;
    let mut bootstrap = launch::private_file(&root.join("bootstrap.log"), b"")?;
    launch::private_file(&root.join("task.log"), b"")?;

    let prebuild_result: Result<()> = (|| {
        println!("Native pre-release CI phase: prebuild-checkout");
        let (acquired, _) =
            acquire_private_main_source(env, &root, &src, &source_sha, &builder_sha, false, false)?;
        if acquired != source_sha {
            return Err("Pre-release CI prebuild SHA mismatch");
        }
        let parent = strip_checkout_credentials(env);
        let target_cache_env = native_target_cache_env(env);
        let (binary, build_env) = launch::build_release_cli(
            &src,
            &root,
            &parent,
            &target_cache_env,
            &source_sha,
            true,
            &mut bootstrap,
        )?;
        let Some(cache_env) = trusted_ci_cache_environment(env, &build_env, &src) else {
            println!("Native pre-release CI phase: prebuilt-bins (skipped: no cache config)");
            return Ok(());
        };
        let check_out = process::run(
            &binary,
            &[
                "helper".into(),
                "artifacts".into(),
                "pre-release-prebuilt-bins-check".into(),
                "--source-sha".into(),
                source_sha.clone(),
            ],
            &root,
            &cache_env,
            Duration::from_secs(120),
            None,
        )?;
        if let Ok(parsed) = crate::json::parse(&check_out)
            && parsed["cached"].as_bool() == Some(true)
        {
            println!("Native pre-release CI phase: prebuilt-bins (cache hit)");
            return Ok(());
        }

        let ci_cache = root.join("ci-cache");
        launch::directory(&ci_cache)?;
        match process::run(
            &binary,
            &[
                "helper".into(),
                "artifacts".into(),
                "pre-release-prebuilt-bins-restore-deps".into(),
                "--dir".into(),
                ci_cache.to_string_lossy().into_owned(),
            ],
            &root,
            &cache_env,
            Duration::from_secs(600),
            None,
        ) {
            Ok(out) => {
                if let Some((restored, missed)) = summarize_cache_counts(&out, "restored", "missed")
                {
                    println!(
                        "Native pre-release CI phase: prebuild-deps-restore (restored={restored} missed={missed})"
                    );
                }
            }
            Err(err) => {
                println!("Native pre-release CI phase: prebuild-deps-restore (skipped: {err})");
            }
        }

        // Match `run_pre_release_ci`'s exact `$RUNNER_TEMP/n-ci/release-work` path so
        // `libclient_ffi.d` dependency paths match verbatim across every shard.
        let work = root.join("release-work");
        launch::directory(&work)?;
        let mut helper_env = clean_environment(&parent);
        for key in ["HOME", "CARGO_HOME", "RUSTUP_HOME"] {
            if let Some(value) = build_env.get(key) {
                helper_env.insert(key.into(), value.clone());
            }
        }
        helper_env.insert(
            "LEAP_RELEASE_SOURCE_ROOT".into(),
            src.to_string_lossy().into_owned(),
        );
        helper_env.insert(
            "LEAP_TRUSTED_CI_CACHE_DIR".into(),
            ci_cache.to_string_lossy().into_owned(),
        );
        println!("Native pre-release CI phase: prebuild-compile");
        process::run(
            &binary,
            &[
                "helper".into(),
                "prebuild-ci-bins".into(),
                "--source-sha".into(),
                source_sha.clone(),
                "--work".into(),
                work.to_string_lossy().into_owned(),
            ],
            &root,
            &helper_env,
            Duration::from_secs(2400),
            None,
        )?;

        let host_triple = match std::env::consts::ARCH {
            "aarch64" => "aarch64-unknown-linux-gnu",
            _ => "x86_64-unknown-linux-gnu",
        };
        let staging = root.join("prebuilt-staging");
        launch::directory(&staging)?;
        println!("Native pre-release CI phase: prebuild-publish");
        let publish_out = process::run(
            &binary,
            &[
                "helper".into(),
                "artifacts".into(),
                "pre-release-prebuilt-bins-publish".into(),
                "--cargo-target".into(),
                work.join("cargo-target").to_string_lossy().into_owned(),
                "--host-triple".into(),
                host_triple.into(),
                "--source-sha".into(),
                source_sha.clone(),
                "--staging".into(),
                staging.to_string_lossy().into_owned(),
            ],
            &root,
            &cache_env,
            Duration::from_secs(600),
            None,
        )?;
        if let Ok(parsed) = crate::json::parse(&publish_out) {
            let stored = parsed["stored"].as_bool().unwrap_or(false);
            let files = parsed["files"].as_u64().unwrap_or(0);
            println!("Native pre-release CI phase: prebuilt-bins (stored={stored} files={files})");
        }
        let _ = process::run(
            &binary,
            &[
                "helper".into(),
                "artifacts".into(),
                "pre-release-prebuilt-bins-save-deps".into(),
                "--dir".into(),
                ci_cache.to_string_lossy().into_owned(),
            ],
            &root,
            &cache_env,
            Duration::from_secs(600),
            None,
        );
        Ok(())
    })();
    drop(bootstrap);
    if let Err(err) = prebuild_result {
        println!(
            "Native pre-release CI phase: prebuilt-bins (non-fatal fallback to shard compilation: {err})"
        );
    }
    Ok(())
}

/// Upload encrypted failure diagnostics produced by `resolve-nightly-source` or
/// `pre-release-ci` into private storage (`STORAGE_CONFIG`) with zero plaintext
/// exposure.
pub fn retain_nightly_diagnostics(env: &Environment) -> Result<()> {
    require_nightly_origin(env)?;
    audit_nightly_workflow()?;
    let source_sha = required(env, "RESOLVED_SOURCE_SHA")?;
    if !valid_sha(source_sha) {
        return Err("Invalid resolved source SHA for diagnostic retention");
    }
    let scope = required(env, "RELEASE_ARTIFACT_SCOPE")?;
    if scope.is_empty()
        || scope.len() > 64
        || !scope.as_bytes()[0].is_ascii_lowercase()
        || !scope
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err("Invalid nightly diagnostic scope");
    }
    required(env, "STORAGE_CONFIG")?;
    let runner = PathBuf::from(required(env, "RUNNER_TEMP")?)
        .canonicalize()
        .map_err(|_| "Runner temporary directory unavailable")?;
    guards::directory(&runner)?;
    let sealed = runner.join("encrypted-diagnostics/diagnostics.sealed");
    match fs::symlink_metadata(&sealed) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            println!("No encrypted diagnostic produced by this job.");
            return Ok(());
        }
        Err(_) => return Err("Encrypted diagnostic unavailable"),
        Ok(_) => {}
    }
    for ancestor in sealed.ancestors().take_while(|p| *p != runner) {
        if guards::reparse(
            &fs::symlink_metadata(ancestor).map_err(|_| "Unsafe encrypted diagnostic path")?,
        ) {
            return Err("Unsafe encrypted diagnostic path");
        }
    }
    guards::open_regular(&sealed, 32 * 1024 * 1024)?;

    let storage_config = required(env, "STORAGE_CONFIG")?;
    let identity = serde_json::json!({
        "source_repository": required(env, "SOURCE_REPOSITORY")?,
        "source_sha": source_sha,
        "builder_repository": BUILDER_REPOSITORY,
        "builder_sha": required(env, "GITHUB_SHA")?,
        "run_id": required(env, "GITHUB_RUN_ID")?,
        "attempt": required(env, "GITHUB_RUN_ATTEMPT")?,
    });
    crate::direct_storage::retain_diagnostics(
        env,
        &runner,
        &sealed,
        &identity,
        "nightly-ci",
        scope,
        storage_config,
    )?;
    println!("Encrypted pre-release CI diagnostic retained privately.");
    Ok(())
}
