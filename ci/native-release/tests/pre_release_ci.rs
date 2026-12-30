use leap_release_launcher::{
    Environment,
    ci_request::{BUILDER_REPOSITORY, CI_STAGES, PipelineIdentity, SourceCiRequest},
    pre_release_ci::{
        NIGHTLY_WORKFLOW, build_stage_request, gate_fingerprint, require_nightly_origin,
        verify_nightly_stage_receipt,
    },
    runner_policy, source_api,
};
use serde_json::{Value, json};
use std::{collections::BTreeSet, fs, path::Path};

fn repository() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

fn valid_nightly_env(event: &str) -> Environment {
    [
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_EVENT_NAME", event),
        ("GITHUB_REF", "refs/heads/main"),
        ("GITHUB_REPOSITORY", BUILDER_REPOSITORY),
        ("GITHUB_WORKFLOW_REF", NIGHTLY_WORKFLOW),
        ("GITHUB_SHA", &"b".repeat(40)),
        ("GITHUB_RUN_ID", "45001234567"),
        ("GITHUB_RUN_ATTEMPT", "1"),
        ("SOURCE_REPOSITORY", "example-org/private-source"),
        ("SOURCE_BRANCH", "main"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect()
}

fn sample_request(stage: &str) -> SourceCiRequest {
    SourceCiRequest {
        identity: PipelineIdentity {
            source_repository: "example-org/private-source".into(),
            source_sha: "a".repeat(40),
            builder_repository: BUILDER_REPOSITORY.into(),
            builder_sha: "b".repeat(40),
            run_id: "45001234567".into(),
            attempt: "1".into(),
        },
        source_ref: "refs/heads/main".into(),
        stage: stage.into(),
        shard_index: 0,
        shard_count: 1,
    }
}

fn sample_passing_receipt(request: &SourceCiRequest, catalog_sha256: &str) -> Value {
    let suite_id = format!("{}:0:unit", request.stage);
    let case_id = format!("{suite_id}::case-1");
    let cases = json!([case_id]);
    let case_digest = source_api::json_digest(&cases).unwrap();
    let input_hash = "c".repeat(64);
    let inputs = json!({"Cargo.toml": input_hash});
    json!({
        "schema": "leapterm.source-ci.stage.v1",
        "request": request,
        "catalog_sha256": catalog_sha256,
        "inputs": inputs,
        "suites": [{
            "id": suite_id,
            "kind": "node",
            "command_sha256": "d".repeat(64),
            "input_sha256": inputs,
            "case_ids": cases,
            "case_ids_sha256": case_digest,
            "expected": 1,
            "registered": 1,
            "executed": 1,
            "passed": 1,
            "failed": 0,
            "skipped": 0,
            "status": "passed",
        }],
        "case_ids_sha256": case_digest,
        "expected": 1,
        "registered": 1,
        "executed": 1,
        "passed": 1,
        "failed": 0,
        "skipped": 0,
        "status": "passed",
    })
}

#[test]
fn nightly_origin_accepts_only_main_schedule_or_dispatch() {
    assert!(require_nightly_origin(&valid_nightly_env("schedule")).is_ok());
    assert!(require_nightly_origin(&valid_nightly_env("workflow_dispatch")).is_ok());

    for (key, bad_value) in [
        ("GITHUB_EVENT_NAME", "pull_request"),
        ("GITHUB_EVENT_NAME", "push"),
        ("GITHUB_REF", "refs/heads/feature"),
        ("GITHUB_REPOSITORY", "other-org/leapterm-release"),
        (
            "GITHUB_WORKFLOW_REF",
            "omnisolo-llc/leapterm-release/.github/workflows/release.yml@refs/heads/main",
        ),
        ("SOURCE_BRANCH", "dev"),
        ("GITHUB_ACTIONS", "false"),
    ] {
        let mut env = valid_nightly_env("schedule");
        env.insert(key.into(), bad_value.into());
        assert!(
            require_nightly_origin(&env).is_err(),
            "expected rejection for {key}={bad_value}"
        );
    }
}

#[test]
fn gate_fingerprint_is_deterministic_24_hex_and_rejects_malformed_inputs() {
    let fp1 = gate_fingerprint(&"a".repeat(40), &"b".repeat(40), &"c".repeat(64)).unwrap();
    let fp2 = gate_fingerprint(&"a".repeat(40), &"b".repeat(40), &"c".repeat(64)).unwrap();
    assert_eq!(fp1, fp2);
    assert_eq!(fp1.len(), 24);
    assert!(fp1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    let fp_diff = gate_fingerprint(&"d".repeat(40), &"b".repeat(40), &"c".repeat(64)).unwrap();
    assert_ne!(fp1, fp_diff);

    assert!(gate_fingerprint("short", &"b".repeat(40), &"c".repeat(64)).is_err());
    assert!(gate_fingerprint(&"a".repeat(40), "short", &"c".repeat(64)).is_err());
    assert!(gate_fingerprint(&"a".repeat(40), &"b".repeat(40), "short").is_err());
}

#[test]
fn build_stage_request_requires_valid_stage_sha_and_catalog() {
    let mut env = valid_nightly_env("schedule");
    env.insert("PRE_RELEASE_CI_STAGE".into(), "worker".into());
    env.insert("RESOLVED_SOURCE_SHA".into(), "a".repeat(40));
    env.insert("SOURCE_CI_CATALOG_SHA256".into(), "e".repeat(64));
    let (request, catalog) = build_stage_request(&env).unwrap();
    assert_eq!(request.stage, "worker");
    assert_eq!(request.source_ref, "refs/heads/main");
    assert_eq!(catalog, "e".repeat(64));

    env.insert("PRE_RELEASE_CI_STAGE".into(), "unknown-stage".into());
    assert!(build_stage_request(&env).is_err());

    // Approved shard configurations pass; unapproved or out-of-range shards fail closed.
    for (stage, idx, count) in [
        ("flutter-vm", "0", "29"),
        ("flutter-vm", "28", "29"),
        ("flutter-browser", "0", "4"),
        ("flutter-browser", "3", "4"),
        ("rust", "0", "7"),
        ("rust", "6", "7"),
        ("relay", "0", "3"),
        ("relay", "2", "3"),
        ("worker", "0", "4"),
        ("worker", "1", "4"),
        ("worker", "2", "4"),
        ("worker", "3", "4"),
        ("web", "0", "2"),
        ("packaging", "0", "3"),
        ("packaging", "2", "3"),
        ("source", "0", "1"),
    ] {
        let mut sharded = valid_nightly_env("schedule");
        sharded.insert("PRE_RELEASE_CI_STAGE".into(), stage.into());
        sharded.insert("PRE_RELEASE_CI_SHARD_INDEX".into(), idx.into());
        sharded.insert("PRE_RELEASE_CI_SHARD_COUNT".into(), count.into());
        sharded.insert("RESOLVED_SOURCE_SHA".into(), "a".repeat(40));
        sharded.insert("SOURCE_CI_CATALOG_SHA256".into(), "e".repeat(64));
        let (req, _) = build_stage_request(&sharded).unwrap();
        assert_eq!(req.shard_index, idx.parse::<u16>().unwrap());
        assert_eq!(req.shard_count, count.parse::<u16>().unwrap());
    }
    for (stage, idx, count) in [
        ("source", "0", "2"),
        ("rust", "7", "7"),
        ("rust", "0", "4"),
        ("rust", "0", "5"),
        ("flutter-vm", "29", "29"),
        ("flutter-vm", "0", "21"),
        ("flutter-vm", "0", "17"),
        ("flutter-browser", "4", "4"),
        ("flutter-browser", "0", "3"),
        ("relay", "3", "3"),
        ("relay", "0", "2"),
        ("worker", "4", "4"),
        ("worker", "0", "3"),
        ("worker", "0", "5"),
        ("packaging", "3", "3"),
        ("packaging", "0", "2"),
        ("web", "0", "0"),
    ] {
        let mut bad = valid_nightly_env("schedule");
        bad.insert("PRE_RELEASE_CI_STAGE".into(), stage.into());
        bad.insert("PRE_RELEASE_CI_SHARD_INDEX".into(), idx.into());
        bad.insert("PRE_RELEASE_CI_SHARD_COUNT".into(), count.into());
        bad.insert("RESOLVED_SOURCE_SHA".into(), "a".repeat(40));
        bad.insert("SOURCE_CI_CATALOG_SHA256".into(), "e".repeat(64));
        assert!(
            build_stage_request(&bad).is_err(),
            "expected rejection for {stage} {idx}/{count}"
        );
    }
}

#[test]
fn pre_release_ci_strips_storage_secrets_from_child_and_scopes_cache_env() {
    let temp = tempfile::tempdir().unwrap();
    let cache_dir = temp.path().join("ci-cache");
    fs::create_dir(&cache_dir).unwrap();
    let mut env = valid_nightly_env("schedule");
    env.insert("SOURCE_DEPLOY_KEY".into(), "deploy-secret".into());
    env.insert("SOURCE_KNOWN_HOSTS".into(), "known-hosts".into());
    env.insert("STORAGE_CONFIG".into(), r#"{"token":"secret-tok"}"#.into());
    env.insert(
        "BUILD_CACHE_STORAGE_CONFIG".into(),
        r#"{"bucket":"cache-bkt"}"#.into(),
    );
    env.insert(
        "LEAP_TRUSTED_CI_CACHE_DIR".into(),
        cache_dir.to_string_lossy().into_owned(),
    );

    let stripped = leap_release_launcher::pre_release_ci::strip_checkout_credentials(&env);
    for forbidden in [
        "SOURCE_DEPLOY_KEY",
        "SOURCE_KNOWN_HOSTS",
        "STORAGE_CONFIG",
        "BUILD_CACHE_STORAGE_CONFIG",
        "LEAP_TRUSTED_CI_CACHE_DIR",
    ] {
        assert!(
            !stripped.contains_key(forbidden),
            "strip_checkout_credentials must remove {forbidden}"
        );
    }

    let build_env = Environment::from([
        ("HOME".into(), temp.path().to_string_lossy().into_owned()),
        (
            "CARGO_HOME".into(),
            temp.path().join("cargo").to_string_lossy().into_owned(),
        ),
        (
            "CARGO_TARGET_DIR".into(),
            temp.path().join("target").to_string_lossy().into_owned(),
        ),
        (
            "RUSTUP_HOME".into(),
            temp.path().join("rustup").to_string_lossy().into_owned(),
        ),
    ]);
    env.insert("LEAP_E2E_AGENT_PREDECESSOR_COMMIT".into(), "b".repeat(40));
    let cache_env = leap_release_launcher::pre_release_ci::trusted_ci_cache_environment(
        &env,
        &build_env,
        temp.path(),
    )
    .expect("cache_env must be constructed when storage config is set");
    assert_eq!(
        cache_env.get("STORAGE_CONFIG").map(String::as_str),
        Some(r#"{"token":"secret-tok"}"#)
    );
    assert_eq!(
        cache_env
            .get("BUILD_CACHE_STORAGE_CONFIG")
            .map(String::as_str),
        Some(r#"{"bucket":"cache-bkt"}"#)
    );
    assert_eq!(
        cache_env
            .get("LEAP_E2E_AGENT_PREDECESSOR_COMMIT")
            .map(String::as_str),
        Some("b".repeat(40).as_str())
    );
    assert!(!cache_env.contains_key("SOURCE_DEPLOY_KEY"));
    assert!(!cache_env.contains_key("SOURCE_KNOWN_HOSTS"));
    assert!(!cache_env.contains_key("GITHUB_TOKEN"));

    // Child CI environment receives validated LEAP_TRUSTED_CI_CACHE_DIR ONLY when
    // set explicitly by trusted parent, and NEVER receives STORAGE_CONFIG.
    let mut parent = stripped;
    parent.insert(
        "LEAP_TRUSTED_CI_CACHE_DIR".into(),
        cache_dir.to_string_lossy().into_owned(),
    );
    parent.insert(
        "STORAGE_CONFIG".into(),
        r#"{"token":"must-not-leak"}"#.into(),
    );
    parent.insert(
        "BUILD_CACHE_STORAGE_CONFIG".into(),
        r#"{"bucket":"must-not-leak"}"#.into(),
    );
    let child =
        leap_release_launcher::ci_request::ci_child_environment(&parent, &sample_request("rust"))
            .unwrap();
    assert_eq!(
        child.get("LEAP_TRUSTED_CI_CACHE_DIR").map(String::as_str),
        Some(cache_dir.to_string_lossy().as_ref())
    );
    assert!(!child.contains_key("STORAGE_CONFIG"));
    assert!(!child.contains_key("BUILD_CACHE_STORAGE_CONFIG"));
}

#[test]
fn verify_nightly_stage_receipt_is_fail_closed_on_failures_skips_or_catalog_drift() {
    let temp = tempfile::tempdir().unwrap();
    let receipt_path = temp.path().join("source-ci-stage.json");
    let request = sample_request("worker");
    let catalog = "f".repeat(64);

    let good = sample_passing_receipt(&request, &catalog);
    fs::write(&receipt_path, serde_json::to_vec(&good).unwrap()).unwrap();
    let summary = verify_nightly_stage_receipt(&receipt_path, &request, &catalog).unwrap();
    assert_eq!(summary["passed"], 1);
    assert_eq!(summary["failed"], 0);
    assert_eq!(summary["skipped"], 0);

    // Wrong catalog digest must fail closed.
    assert!(verify_nightly_stage_receipt(&receipt_path, &request, &"0".repeat(64)).is_err());

    // Any failed or skipped case must fail closed.
    let mut with_skip = good.clone();
    with_skip["skipped"] = json!(1);
    with_skip["passed"] = json!(0);
    fs::write(&receipt_path, serde_json::to_vec(&with_skip).unwrap()).unwrap();
    assert!(verify_nightly_stage_receipt(&receipt_path, &request, &catalog).is_err());

    let mut with_failure = good.clone();
    with_failure["status"] = json!("failed");
    with_failure["failed"] = json!(1);
    with_failure["passed"] = json!(0);
    fs::write(&receipt_path, serde_json::to_vec(&with_failure).unwrap()).unwrap();
    assert!(verify_nightly_stage_receipt(&receipt_path, &request, &catalog).is_err());

    // Wrong filename must fail closed.
    let wrong_name = temp.path().join("other.json");
    fs::write(&wrong_name, serde_json::to_vec(&good).unwrap()).unwrap();
    assert!(verify_nightly_stage_receipt(&wrong_name, &request, &catalog).is_err());
}

#[test]
fn verify_nightly_stage_receipt_accepts_large_flutter_vm_receipt_and_rejects_oversize() {
    let temp = tempfile::tempdir().unwrap();
    let receipt_path = temp.path().join("source-ci-stage.json");
    let request = sample_request("flutter-vm");
    let catalog = "f".repeat(64);
    let suite_id = "flutter-vm:flutter-quality-and-tests:0000";
    let pad = "a".repeat(96);
    let mut case_ids: Vec<String> = (0..10_000)
        .map(|i| {
            format!(
                "{suite_id}::test/suite_{:04}_test.dart::case_{i:05}_{pad}",
                i / 8
            )
        })
        .collect();
    case_ids.sort();
    let case_digest = source_api::json_digest(&json!(case_ids)).unwrap();
    let mut input_map = serde_json::Map::new();
    let input_hash = "c".repeat(64);
    for i in 0..4_500 {
        input_map.insert(
            format!("app/test/suite_{i:04}_test.dart"),
            json!(input_hash),
        );
    }
    let inputs = Value::Object(input_map);
    let large = json!({
        "schema": "leapterm.source-ci.stage.v1",
        "request": request,
        "catalog_sha256": catalog,
        "inputs": inputs,
        "suites": [{
            "id": suite_id,
            "kind": "flutter",
            "command_sha256": "d".repeat(64),
            "input_sha256": inputs,
            "case_ids": case_ids,
            "case_ids_sha256": case_digest,
            "expected": case_ids.len(),
            "registered": case_ids.len(),
            "executed": case_ids.len(),
            "passed": case_ids.len(),
            "failed": 0,
            "skipped": 0,
            "status": "passed",
        }],
        "case_ids_sha256": case_digest,
        "expected": case_ids.len(),
        "registered": case_ids.len(),
        "executed": case_ids.len(),
        "passed": case_ids.len(),
        "failed": 0,
        "skipped": 0,
        "status": "passed",
    });
    let encoded = serde_json::to_vec(&large).unwrap();
    assert!(
        encoded.len() > 1_048_576,
        "receipt fixture must exceed 1 MiB"
    );
    fs::write(&receipt_path, &encoded).unwrap();
    let summary = verify_nightly_stage_receipt(&receipt_path, &request, &catalog).unwrap();
    assert_eq!(summary["passed"], 10_000);

    // Receipts exceeding MAX_RECEIPT must still fail closed.
    let mut oversize = vec![b' '; source_api::MAX_RECEIPT + 1];
    oversize[0] = b'{';
    oversize[source_api::MAX_RECEIPT] = b'}';
    fs::write(&receipt_path, &oversize).unwrap();
    assert!(verify_nightly_stage_receipt(&receipt_path, &request, &catalog).is_err());
}

#[test]
fn nightly_workflow_obeys_runner_policy_covers_all_13_stages_and_is_fail_closed() {
    let repo = repository();
    let workflow_path = repo.join(".github/workflows/nightly-testflight.yml");
    let policy_path = repo.join("ci/standard-runner-policy.json");
    let policy = leap_release_launcher::json::parse(&fs::read(&policy_path).unwrap()).unwrap();
    let audit = runner_policy::audit_workflows(&workflow_path, &policy).unwrap();
    assert_eq!(
        audit["findings"].as_array().unwrap().len(),
        0,
        "nightly-testflight.yml violated standard-runner-policy: {audit}"
    );

    let raw = fs::read_to_string(&workflow_path).unwrap();
    let parsed: serde_yaml::Value = serde_yaml::from_str(&raw).unwrap();

    // No skip_tests input bypass allowed.
    let inputs = parsed["on"]["workflow_dispatch"]["inputs"]
        .as_mapping()
        .unwrap();
    assert!(
        inputs.keys().all(|k| !k
            .as_str()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("skip")),
        "nightly-testflight.yml must never expose a skip_tests bypass input"
    );

    // No continue-on-error or workflow-level env secrets.
    assert!(parsed["env"].is_null());
    assert!(!raw.contains("continue-on-error"));

    // Verify all 59 sharded cells covering all 13 CI_STAGES are wired into source_ci_gate matrix.
    let strategy = &parsed["jobs"]["source_ci_gate"]["strategy"];
    assert_eq!(strategy["max-parallel"].as_u64(), Some(60));
    let include = strategy["matrix"]["include"].as_sequence().unwrap();
    assert_eq!(include.len(), 59);
    let mut stage_shards: std::collections::BTreeMap<&str, (u16, BTreeSet<u16>)> =
        std::collections::BTreeMap::new();
    let mut scopes = BTreeSet::new();
    for cell in include {
        let stage = cell["stage"].as_str().unwrap();
        let shard_index = cell["shard_index"].as_u64().unwrap() as u16;
        let shard_count = cell["shard_count"].as_u64().unwrap() as u16;
        let scope = cell["scope"].as_str().unwrap();
        assert!(
            leap_release_launcher::ci_request::valid_shard_spec(stage, shard_index, shard_count),
            "invalid shard spec in nightly-testflight.yml: {stage} {shard_index}/{shard_count}"
        );
        assert!(
            scopes.insert(scope),
            "duplicate nightly diagnostic scope {scope}"
        );
        let entry = stage_shards
            .entry(stage)
            .or_insert_with(|| (shard_count, BTreeSet::new()));
        assert_eq!(entry.0, shard_count);
        assert!(entry.1.insert(shard_index));
    }
    let stages: BTreeSet<&str> = stage_shards.keys().copied().collect();
    let expected: BTreeSet<&str> = CI_STAGES.into_iter().collect();
    assert_eq!(stages, expected);
    for (stage, (count, indices)) in &stage_shards {
        assert_eq!(
            indices.len(),
            *count as usize,
            "incomplete shard partition for {stage}"
        );
    }
    assert_eq!(stage_shards["flutter-vm"].0, 29);
    assert_eq!(stage_shards["flutter-browser"].0, 4);
    assert_eq!(stage_shards["rust"].0, 7);
    assert_eq!(stage_shards["relay"].0, 3);
    assert_eq!(stage_shards["worker"].0, 4);
    assert_eq!(stage_shards["web"].0, 2);
    assert_eq!(stage_shards["packaging"].0, 3);

    let resolve_source_step = parsed["jobs"]["resolve_nightly"]["steps"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|s| s["run"].as_str() == Some("bash ci/native-release/run.sh resolve-nightly-source"))
        .expect("missing resolve-nightly-source step");
    assert_eq!(
        resolve_source_step["env"]["STORAGE_CONFIG"].as_str(),
        Some("${{ secrets.STORAGE_CONFIG }}")
    );
    assert_eq!(
        resolve_source_step["env"]["BUILD_CACHE_STORAGE_CONFIG"].as_str(),
        Some("${{ secrets.BUILD_CACHE_STORAGE_CONFIG }}")
    );

    // Verify source_ci_gate conditional public toolchain caches (exact keys, zero restore-keys) and diagnostic retention.
    let gate_steps = parsed["jobs"]["source_ci_gate"]["steps"]
        .as_sequence()
        .unwrap();
    let flutter_cache = gate_steps
        .iter()
        .find(|s| s["name"].as_str() == Some("Restore public Flutter SDK cache"))
        .expect("missing Flutter SDK cache step in nightly-testflight.yml");
    assert_eq!(
        flutter_cache["uses"].as_str(),
        Some("actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9")
    );
    assert!(flutter_cache["with"]["restore-keys"].is_null());
    assert_eq!(
        flutter_cache["with"]["path"].as_str(),
        Some("${{ runner.temp }}/public-toolchain-cache/flutter-sdk")
    );
    let flutter_if = flutter_cache["if"].as_str().unwrap();
    assert!(flutter_if.contains("matrix.stage != 'security'"));
    assert!(flutter_if.contains("matrix.stage != 'packaging'"));
    assert!(flutter_if.contains("!(matrix.stage == 'rust' && matrix.shard_index != 1)"));
    assert!(flutter_if.contains("!(matrix.stage == 'worker' && matrix.shard_index >= 1)"));

    let pw_cache = gate_steps
        .iter()
        .find(|s| s["name"].as_str() == Some("Restore public Playwright Chromium cache"))
        .expect("missing Playwright Chromium cache step in nightly-testflight.yml");
    assert!(pw_cache["with"]["restore-keys"].is_null());
    assert_eq!(
        pw_cache["with"]["path"].as_str(),
        Some("${{ runner.temp }}/public-toolchain-cache/playwright-chromium")
    );
    let pw_if = pw_cache["if"].as_str().unwrap();
    assert!(pw_if.contains("matrix.stage == 'web'"));
    assert!(pw_if.contains("matrix.stage == 'flutter-browser'"));
    assert!(pw_if.contains("(matrix.stage == 'rust' && matrix.shard_index == 1)"));
    assert!(!pw_if.contains("matrix.stage == 'worker'"));

    let ci_step = gate_steps
        .iter()
        .find(|s| s["run"].as_str() == Some("bash ci/native-release/run.sh pre-release-ci"))
        .unwrap();
    assert!(
        ci_step["env"]["LEAP_PUBLIC_FLUTTER_SDK_CACHE_DIR"]
            .as_str()
            .is_some_and(|v| v.contains("public-toolchain-cache/flutter-sdk")
                && v.contains("!(matrix.stage == 'worker' && matrix.shard_index >= 1)"))
    );
    assert!(
        ci_step["env"]["LEAP_PUBLIC_PLAYWRIGHT_CACHE_DIR"]
            .as_str()
            .is_some_and(|v| v.contains("public-toolchain-cache/playwright-chromium"))
    );
    assert_eq!(
        ci_step["env"]["STORAGE_CONFIG"].as_str(),
        Some("${{ secrets.STORAGE_CONFIG }}")
    );
    assert_eq!(
        ci_step["env"]["BUILD_CACHE_STORAGE_CONFIG"].as_str(),
        Some("${{ secrets.BUILD_CACHE_STORAGE_CONFIG }}")
    );
    assert!(gate_steps.iter().any(|s| {
        s["run"].as_str() == Some("bash ci/native-release/run.sh retain-nightly-diagnostics")
            && s["if"].as_str() == Some("${{ failure() }}")
    }));

    // Verify dispatch_nightly requires source_ci_gate success (or verified reuse) and pins REQUIRE_SOURCE_CI_GATE=true.
    let dispatch = &parsed["jobs"]["dispatch_nightly"];
    let dispatch_if = dispatch["if"].as_str().unwrap();
    assert!(dispatch_if.contains("needs.source_ci_gate.result == 'success'"));
    assert!(dispatch_if.contains("needs.resolve_nightly.outputs.already_verified == 'true'"));
    let dispatch_step = dispatch["steps"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|s| {
            s["run"]
                .as_str()
                .is_some_and(|r| r.contains("--target nightly-testflight-dispatch"))
        })
        .unwrap();
    let dispatch_run = dispatch_step["run"].as_str().unwrap();
    assert!(dispatch_run.contains("scripts/bootstrap-release.sh -- checkout"));
    assert!(dispatch_run.contains("unset SOURCE_DEPLOY_KEY SOURCE_KNOWN_HOSTS SOURCE_REPO"));
    assert_eq!(
        dispatch_step["env"]["REQUIRE_SOURCE_CI_GATE"].as_str(),
        Some("true")
    );
    assert_eq!(
        dispatch_step["env"]["VERIFIED_SOURCE_SHA"].as_str(),
        Some("${{ needs.resolve_nightly.outputs.source_sha }}")
    );
}

#[test]
fn stage_requires_full_history_includes_packaging_security_and_agent_lifecycle() {
    for stage in ["security", "agent-lifecycle", "packaging"] {
        assert!(
            leap_release_launcher::pre_release_ci::stage_requires_full_history(stage),
            "{stage} requires full Git history in pre-release CI"
        );
    }
    for stage in [
        "source",
        "rust",
        "flutter-vm",
        "flutter-browser",
        "mcp",
        "web",
    ] {
        assert!(
            !leap_release_launcher::pre_release_ci::stage_requires_full_history(stage),
            "{stage} should use shallow checkout"
        );
    }
}

#[test]
fn create_deterministic_ci_scratch_resets_cleanly_cleans_on_drop_and_rejects_symlinks() {
    let temp = tempfile::tempdir().unwrap();
    let runner = temp.path().canonicalize().unwrap();
    let env = Environment::from([("RUNNER_TEMP".into(), runner.to_string_lossy().into_owned())]);

    // First invocation creates deterministic <runner>/n-ci/source.
    let expected_root = runner.join("n-ci");
    let stale_file = expected_root.join("stale.txt");
    {
        let (scratch, root, src) =
            leap_release_launcher::pre_release_ci::create_deterministic_ci_scratch(&env, "n-ci")
                .unwrap();
        assert_eq!(scratch.path(), expected_root);
        assert_eq!(root, expected_root);
        assert_eq!(src, expected_root.join("source"));
        assert!(src.is_dir());
        fs::write(&stale_file, b"leftover").unwrap();
        assert!(stale_file.exists());
    }
    // Dropping DeterministicScratch removes the scratch directory.
    assert!(!expected_root.exists());

    // Pre-existing non-symlink scratch directory is cleanly reset on retry.
    fs::create_dir_all(expected_root.join("old")).unwrap();
    fs::write(&stale_file, b"stale").unwrap();
    {
        let (_scratch, root, src) =
            leap_release_launcher::pre_release_ci::create_deterministic_ci_scratch(&env, "n-ci")
                .unwrap();
        assert_eq!(root, expected_root);
        assert!(src.is_dir());
        assert!(!stale_file.exists());
        assert!(!expected_root.join("old").exists());
    }
    assert!(!expected_root.exists());

    // Symlink at n-ci or RUNNER_TEMP fails closed without deleting target.
    #[cfg(unix)]
    {
        let target = runner.join("real-target");
        fs::create_dir(&target).unwrap();
        let sentinel = target.join("keep.txt");
        fs::write(&sentinel, b"keep").unwrap();
        std::os::unix::fs::symlink(&target, &expected_root).unwrap();
        assert!(
            leap_release_launcher::pre_release_ci::create_deterministic_ci_scratch(&env, "n-ci")
                .is_err()
        );
        assert!(sentinel.exists());
        let _ = fs::remove_file(&expected_root);

        let link_runner = runner.join("link-runner");
        std::os::unix::fs::symlink(&target, &link_runner).unwrap();
        let link_env = Environment::from([(
            "RUNNER_TEMP".into(),
            link_runner.to_string_lossy().into_owned(),
        )]);
        assert!(
            leap_release_launcher::pre_release_ci::create_deterministic_ci_scratch(
                &link_env, "n-ci"
            )
            .is_err()
        );
        assert!(sentinel.exists());
    }
}

#[test]
fn timing_profile_and_prebuilt_bins_env_are_validated_and_wired_in_nightly_workflow() {
    let temp = tempfile::tempdir().unwrap();
    let mut env = valid_nightly_env("schedule");
    env.insert("STORAGE_CONFIG".into(), r#"{"token":"secret-tok"}"#.into());
    env.insert("RESOLVED_SOURCE_SHA".into(), "a".repeat(40));
    env.insert("LEAP_CI_TIMING_PROFILE_SHA256".into(), "f".repeat(64));
    let build_env = Environment::new();

    let cache_env = leap_release_launcher::pre_release_ci::trusted_ci_cache_environment(
        &env,
        &build_env,
        temp.path(),
    )
    .expect("cache_env expected");
    assert_eq!(
        cache_env
            .get("LEAP_CI_TIMING_PROFILE_SHA256")
            .map(String::as_str),
        Some("f".repeat(64).as_str())
    );
    assert_eq!(
        cache_env
            .get("LEAP_CI_PREBUILT_BINS_SOURCE_SHA")
            .map(String::as_str),
        Some("a".repeat(40).as_str())
    );

    // Malformed timing/source digests are not forwarded into cache_env.
    let mut bad_cache = env.clone();
    bad_cache.insert("LEAP_CI_TIMING_PROFILE_SHA256".into(), "not-sha256".into());
    bad_cache.insert("RESOLVED_SOURCE_SHA".into(), "not-sha1".into());
    let sanitized = leap_release_launcher::pre_release_ci::trusted_ci_cache_environment(
        &bad_cache,
        &build_env,
        temp.path(),
    )
    .unwrap();
    assert!(!sanitized.contains_key("LEAP_CI_TIMING_PROFILE_SHA256"));
    assert!(!sanitized.contains_key("LEAP_CI_PREBUILT_BINS_SOURCE_SHA"));

    // ci_child_environment forwards valid 64-hex timing digest and fails closed on malformed digest.
    let mut parent = Environment::new();
    parent.insert("LEAP_CI_TIMING_PROFILE_SHA256".into(), "e".repeat(64));
    let child =
        leap_release_launcher::ci_request::ci_child_environment(&parent, &sample_request("worker"))
            .unwrap();
    assert_eq!(
        child
            .get("LEAP_CI_TIMING_PROFILE_SHA256")
            .map(String::as_str),
        Some("e".repeat(64).as_str())
    );
    parent.insert("LEAP_CI_TIMING_PROFILE_SHA256".into(), "malformed".into());
    assert!(
        leap_release_launcher::ci_request::ci_child_environment(&parent, &sample_request("worker"))
            .is_err()
    );

    // nightly-testflight.yml wires timing_profile_sha256 output, prebuild step, and source_ci_gate env.
    let raw =
        fs::read_to_string(repository().join(".github/workflows/nightly-testflight.yml")).unwrap();
    let parsed: serde_yaml::Value = serde_yaml::from_str(&raw).unwrap();
    assert_eq!(
        parsed["jobs"]["resolve_nightly"]["outputs"]["timing_profile_sha256"].as_str(),
        Some("${{ steps.source.outputs.timing_profile_sha256 }}")
    );
    let resolve_steps = parsed["jobs"]["resolve_nightly"]["steps"]
        .as_sequence()
        .unwrap();
    let prebuild_step = resolve_steps
        .iter()
        .find(|s| {
            s["run"].as_str() == Some("bash ci/native-release/run.sh prebuild-nightly-ci-bins")
        })
        .expect("missing prebuild-nightly-ci-bins step");
    assert_eq!(
        prebuild_step["env"]["RESOLVED_SOURCE_SHA"].as_str(),
        Some("${{ steps.source.outputs.source_sha }}")
    );
    let gate_steps = parsed["jobs"]["source_ci_gate"]["steps"]
        .as_sequence()
        .unwrap();
    let ci_step = gate_steps
        .iter()
        .find(|s| s["run"].as_str() == Some("bash ci/native-release/run.sh pre-release-ci"))
        .unwrap();
    assert_eq!(
        ci_step["env"]["LEAP_CI_TIMING_PROFILE_SHA256"].as_str(),
        Some("${{ needs.resolve_nightly.outputs.timing_profile_sha256 }}")
    );
}
