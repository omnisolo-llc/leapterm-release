use leap_release_launcher::{Environment, input::Request, retained_artifacts};
use serde_json::json;
use std::{fs, path::Path};

fn environment(runner: &Path) -> Environment {
    Environment::from([
        ("GITHUB_ACTIONS".into(), "true".into()),
        ("GITHUB_EVENT_NAME".into(), "workflow_dispatch".into()),
        (
            "GITHUB_REPOSITORY".into(),
            "omnisolo-llc/leapterm-release".into(),
        ),
        ("GITHUB_REF".into(), "refs/heads/main".into()),
        (
            "GITHUB_WORKFLOW_REF".into(),
            "omnisolo-llc/leapterm-release/.github/workflows/release.yml@refs/heads/main".into(),
        ),
        ("GITHUB_SHA".into(), "b".repeat(40)),
        ("GITHUB_RUN_ID".into(), "42".into()),
        ("GITHUB_RUN_ATTEMPT".into(), "2".into()),
        (
            "SOURCE_REPOSITORY".into(),
            "example-org/private-source".into(),
        ),
        ("SOURCE_BRANCH".into(), "main".into()),
        ("RESOLVED_SOURCE_SHA".into(), "a".repeat(40)),
        ("RUNNER_TEMP".into(), runner.to_string_lossy().into_owned()),
        ("STORAGE_CONFIG".into(), "fixture-selected-storage".into()),
        ("RELEASE_ARTIFACT_KIND".into(), "diagnostics".into()),
        ("RELEASE_ARTIFACT_SCOPE".into(), "verify-windows".into()),
        ("RELEASE_TARGET".into(), "windows".into()),
    ])
}
fn request(preview: bool) -> Request {
    Request::parse(&json!({"build_only":true,"verify_target":"windows","preview_windows_self_sign":preview,"source_sha":"a".repeat(40),"build_number":"42"}).to_string()).unwrap()
}
#[test]
fn agent_retention_binds_the_approved_source_version_platform_and_separate_storage_kind() {
    let temp = tempfile::tempdir().unwrap();
    let mut env = environment(temp.path());
    let pin = leap_release_launcher::agent::approved_source().unwrap();
    let raw = json!({"build_only":true,"source_sha":pin.source_sha,"version":pin.version,
        "build_number":"1","ios_action":"skip","automatic_release":false,"include_selfhost":true})
    .to_string();
    env.insert(
        "GITHUB_WORKFLOW_REF".into(),
        leap_release_launcher::agent::WORKFLOW_REF.into(),
    );
    env.insert("RELEASE_REQUEST".into(), raw.clone());
    env.insert("SOURCE_BRANCH".into(), pin.source_branch);
    env.insert("RESOLVED_SOURCE_SHA".into(), pin.source_sha.clone());
    env.insert("RELEASE_TARGET".into(), "linux".into());
    env.insert("LEAP_AGENT_PLATFORM".into(), "linux-x86_64".into());
    env.insert("RELEASE_ARTIFACT_SCOPE".into(), "agent-linux-x86-64".into());
    let child =
        retained_artifacts::storage_environment(&env, temp.path(), &pin.source_sha).unwrap();
    assert_eq!(child["RELEASE_STORAGE_KIND"], "agent");
    assert_eq!(child["LEAP_AGENT_VERSION"], pin.version);
    assert_eq!(child["LEAP_AGENT_PLATFORM"], "linux-x86_64");
    assert!(
        retained_artifacts::artifact(&env, &Request::parse(&raw).unwrap())
            .unwrap()
            .is_none()
    );
    env.insert(
        "RELEASE_ARTIFACT_SCOPE".into(),
        "agent-linux-aarch64".into(),
    );
    assert!(retained_artifacts::artifact(&env, &Request::parse(&raw).unwrap()).is_err());
    env.insert("LEAP_AGENT_PLATFORM".into(), "windows-x86_64".into());
    assert!(retained_artifacts::storage_environment(&env, temp.path(), &pin.source_sha).is_err());
}

#[test]
fn retention_child_gets_only_storage_authority_and_captured_identity() {
    let temp = tempfile::tempdir().unwrap();
    let mut env = environment(temp.path());
    for key in [
        "SOURCE_DEPLOY_KEY",
        "SOURCE_KNOWN_HOSTS",
        "SIGNING_CONFIG",
        "DIAGNOSTICS_PUBLIC_KEY",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "BUILD_CONFIG",
        "RELEASE_REQUEST",
        "WINDOWS_PREVIEW_OUTPUT_DIR",
        "LEAP_PROVIDER_TOKEN",
        "GITHUB_OUTPUT",
    ] {
        env.insert(key.into(), "fixture-secret-not-to-inherit".into());
    }
    let child =
        retained_artifacts::storage_environment(&env, temp.path(), &"a".repeat(40)).unwrap();
    assert_eq!(child["STORAGE_CONFIG"], "fixture-selected-storage");
    assert_eq!(child["PUBLIC_BUILDER_SHA"], "b".repeat(40));
    assert_eq!(child["RESOLVED_SOURCE_SHA"], "a".repeat(40));
    assert_eq!(child["GITHUB_RUN_ATTEMPT"], "2");
    for key in [
        "SOURCE_DEPLOY_KEY",
        "SOURCE_KNOWN_HOSTS",
        "SIGNING_CONFIG",
        "DIAGNOSTICS_PUBLIC_KEY",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "BUILD_CONFIG",
        "RELEASE_REQUEST",
        "WINDOWS_PREVIEW_OUTPUT_DIR",
        "LEAP_PROVIDER_TOKEN",
        "GITHUB_OUTPUT",
    ] {
        assert!(!child.contains_key(key), "{key}");
    }
    assert!(retained_artifacts::storage_environment(&env, temp.path(), &"c".repeat(40)).is_err());
    env.insert("PUBLIC_BUILDER_SHA".into(), "d".repeat(40));
    assert!(retained_artifacts::storage_environment(&env, temp.path(), &"a".repeat(40)).is_err());
}

#[test]
fn retention_cannot_select_files_or_turn_missing_evaluation_into_success() {
    let temp = tempfile::tempdir().unwrap();
    let physical_parent = temp.path().join("physical");
    fs::create_dir(&physical_parent).unwrap();
    fs::create_dir(physical_parent.join("runner")).unwrap();
    // An ancestor alias reproduces native temporary-directory spelling while
    // the runner leaf stays an ordinary directory on every platform.
    #[cfg(unix)]
    let runner_parent = {
        let alias = temp.path().join("alias");
        std::os::unix::fs::symlink(&physical_parent, &alias).unwrap();
        alias
    };
    #[cfg(not(unix))]
    let runner_parent = physical_parent;
    let runner = runner_parent.join("runner");
    let metadata = fs::symlink_metadata(&runner).unwrap();
    assert!(metadata.is_dir() && !metadata.is_symlink());
    let canonical_runner = runner.canonicalize().unwrap();
    #[cfg(unix)]
    assert_ne!(runner, canonical_runner);
    let mut env = environment(&runner);
    assert!(
        retained_artifacts::artifact(&env, &request(false))
            .unwrap()
            .is_none()
    );
    fs::create_dir(runner.join("encrypted-diagnostics")).unwrap();
    fs::write(
        runner.join("encrypted-diagnostics/diagnostics.sealed"),
        b"fixture-cipher",
    )
    .unwrap();
    let input = retained_artifacts::artifact(&env, &request(false))
        .unwrap()
        .unwrap();
    assert_eq!(
        input.path,
        canonical_runner.join("encrypted-diagnostics/diagnostics.sealed")
    );
    for value in [
        "../private",
        "verify/windows",
        "verify%2fwindows",
        "Verify",
        "",
    ] {
        env.insert("RELEASE_ARTIFACT_SCOPE".into(), value.into());
        assert!(retained_artifacts::artifact(&env, &request(false)).is_err());
    }
    env.insert("RELEASE_ARTIFACT_SCOPE".into(), "verify-windows".into());
    env.insert("RELEASE_ARTIFACT_KIND".into(), "evaluation".into());
    assert!(retained_artifacts::artifact(&env, &request(false)).is_err());
    assert!(retained_artifacts::artifact(&env, &request(true)).is_err());
    fs::create_dir(runner.join("encrypted-evaluation")).unwrap();
    fs::write(
        runner.join("encrypted-evaluation/evaluation.sealed"),
        b"fixture-cipher",
    )
    .unwrap();
    assert!(
        retained_artifacts::artifact(&env, &request(true))
            .unwrap()
            .is_some()
    );
    env.insert("RELEASE_ARTIFACT_SCOPE".into(), "downloads-windows".into());
    assert!(retained_artifacts::artifact(&env, &request(true)).is_err());
}

#[cfg(unix)]
mod direct_storage_tests {
    use base64::Engine;
    use leap_release_launcher::{Environment, direct_storage, windows_sdk};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::{
        collections::BTreeMap,
        fs,
        io::{Read, Write},
        net::TcpListener,
        path::Path,
        process::Command,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        thread,
        time::Duration,
    };

    fn valid_sealed_bytes(tag_byte: u8) -> Vec<u8> {
        let b64 = base64::engine::general_purpose::STANDARD;
        serde_json::to_vec(&json!({
            "version": 1,
            "key": b64.encode(vec![tag_byte; 512]),
            "iv": b64.encode([0x11u8; 12]),
            "tag": b64.encode([0x22u8; 16]),
            "data": b64.encode(vec![0x33u8; 64]),
        }))
        .unwrap()
    }

    type HttpRequest = (String, String, BTreeMap<String, String>, Vec<u8>);
    type StoredObjectMap = Arc<Mutex<BTreeMap<String, (Vec<u8>, String, String)>>>;

    fn read_http_request(stream: &mut std::net::TcpStream) -> Option<HttpRequest> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut chunk).ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let head = std::str::from_utf8(&buf[..header_end]).ok()?.to_owned();
        let mut lines = head.lines();
        let req_line = lines.next()?;
        let mut parts = req_line.split_whitespace();
        let method = parts.next()?.to_owned();
        let target = parts.next()?.to_owned();
        let mut headers = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let content_len = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = buf[header_end + 4..].to_vec();
        while body.len() < content_len {
            let n = stream.read(&mut chunk).ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(content_len);
        Some((method, target, headers, body))
    }

    fn write_http_response(
        stream: &mut std::net::TcpStream,
        status: u16,
        headers: &[(&str, String)],
        body: &[u8],
    ) {
        let reason = match status {
            200 => "OK",
            201 => "Created",
            204 => "No Content",
            302 => "Found",
            404 => "Not Found",
            412 => "Precondition Failed",
            _ => "Error",
        };
        let mut resp = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\n");
        if status != 204
            && !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        {
            resp.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        for (k, v) in headers {
            resp.push_str(&format!("{k}: {v}\r\n"));
        }
        resp.push_str("\r\n");
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.write_all(body);
        let _ = stream.flush();
    }

    #[test]
    fn direct_s3_retention_signs_sigv4_writes_wire_compatible_receipt_and_is_idempotent() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let objects: StoredObjectMap = Arc::default();
        let auth_headers: Arc<Mutex<Vec<String>>> = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));

        let objects_srv = objects.clone();
        let auth_srv = auth_headers.clone();
        let stop_srv = stop.clone();
        let server = thread::spawn(move || {
            while !stop_srv.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        if let Some((method, target, headers, body)) =
                            read_http_request(&mut stream)
                        {
                            if let Some(auth) = headers.get("authorization") {
                                auth_srv.lock().unwrap().push(auth.clone());
                            }
                            let key = target.trim_start_matches('/').to_owned();
                            let mut store = objects_srv.lock().unwrap();
                            match method.as_str() {
                                "HEAD" => {
                                    if let Some((data, _, meta_sha)) = store.get(&key) {
                                        let etag = format!("\"{}\"", data.len());
                                        write_http_response(
                                            &mut stream,
                                            200,
                                            &[
                                                ("ETag", etag),
                                                ("Content-Length", data.len().to_string()),
                                                ("x-amz-meta-sha256", meta_sha.clone()),
                                            ],
                                            b"",
                                        );
                                    } else {
                                        write_http_response(&mut stream, 404, &[], b"");
                                    }
                                }
                                "GET" => {
                                    if let Some((data, ct, meta_sha)) = store.get(&key) {
                                        write_http_response(
                                            &mut stream,
                                            200,
                                            &[
                                                ("Content-Type", ct.clone()),
                                                ("x-amz-meta-sha256", meta_sha.clone()),
                                            ],
                                            data,
                                        );
                                    } else {
                                        write_http_response(&mut stream, 404, &[], b"");
                                    }
                                }
                                "PUT" => {
                                    if headers.get("if-none-match").map(String::as_str) == Some("*")
                                        && store.contains_key(&key)
                                    {
                                        write_http_response(&mut stream, 412, &[], b"");
                                    } else {
                                        let ct = headers
                                            .get("content-type")
                                            .cloned()
                                            .unwrap_or_else(|| "application/octet-stream".into());
                                        let meta_sha = headers
                                            .get("x-amz-meta-sha256")
                                            .cloned()
                                            .unwrap_or_else(|| direct_storage::sha256_hex(&body));
                                        store.insert(key, (body, ct, meta_sha));
                                        write_http_response(&mut stream, 200, &[], b"");
                                    }
                                }
                                _ => write_http_response(&mut stream, 405, &[], b""),
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let temp = tempfile::tempdir().unwrap();
        let runner = temp.path().join("runner");
        fs::create_dir_all(runner.join("encrypted-diagnostics")).unwrap();
        let sealed_path = runner.join("encrypted-diagnostics/diagnostics.sealed");
        let sealed_bytes = valid_sealed_bytes(0x5a);
        let expected_hash = format!("{:x}", Sha256::digest(&sealed_bytes));
        fs::write(&sealed_path, &sealed_bytes).unwrap();

        let env = Environment::from([(
            "PATH".into(),
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
        )]);
        let identity = json!({
            "source_repository": "example-org/private-source",
            "source_sha": "a".repeat(40),
            "builder_repository": "omnisolo-llc/leapterm-release",
            "builder_sha": "b".repeat(40),
            "run_id": "42",
            "attempt": "1",
        });
        let storage_config = json!({
            "S3_ENDPOINT": format!("http://127.0.0.1:{port}"),
            "S3_REGION": "auto",
            "S3_PRIVATE_BUCKET": "private-diag-bucket",
            "S3_ACCESS_KEY_ID": "AKIA_TEST_KEY",
            "S3_SECRET_ACCESS_KEY": "test_secret_access_key_value",
            "PRIVATE_BUCKET_POLICY_REVIEWED": true,
        })
        .to_string();

        let summary = direct_storage::retain_diagnostics_with_endpoints(
            &env,
            &runner,
            &sealed_path,
            &identity,
            "application",
            "verify-linux",
            &storage_config,
            "https://api.github.com",
            "https://uploads.github.com",
            true,
        )
        .unwrap();
        assert_eq!(summary["sha256"], expected_hash);
        assert_eq!(summary["scope"], "verify-linux");

        // Verify AWS4-HMAC-SHA256 SigV4 authorization headers were sent.
        assert!(
            auth_headers
                .lock()
                .unwrap()
                .iter()
                .all(|h| h.starts_with("AWS4-HMAC-SHA256 Credential=AKIA_TEST_KEY/"))
        );

        let prefix = format!(
            "private-diag-bucket/retained/diagnostics/{}/{}/42/1/verify-linux",
            "b".repeat(40),
            "a".repeat(40)
        );
        let stored_payload_key = format!("{prefix}/{expected_hash}.sealed");
        let stored_receipt_key = format!("{prefix}/{expected_hash}.json");
        let stored_scope_key = format!("{prefix}/scope.json");

        let (receipt_before, first_retained_at) = {
            let store = objects.lock().unwrap();
            assert_eq!(store[&stored_payload_key].0, sealed_bytes);
            let receipt: Value = serde_json::from_slice(&store[&stored_receipt_key].0).unwrap();
            assert_eq!(receipt["schema"], 1);
            assert_eq!(receipt["purpose"], "private-build-artifact-retention");
            assert_eq!(receipt["pipeline_kind"], "application");
            assert_eq!(receipt["kind"], "diagnostics");
            assert_eq!(receipt["scope"], "verify-linux");
            assert_eq!(receipt["retention_days"], 1);
            assert_eq!(receipt["payload"]["sha256"], expected_hash);
            let scope_ref: Value = serde_json::from_slice(&store[&stored_scope_key].0).unwrap();
            assert_eq!(
                scope_ref["purpose"],
                "native-encrypted-diagnostic-reference"
            );
            assert_eq!(
                scope_ref["receipt"]["sha256"],
                direct_storage::sha256_hex(&store[&stored_receipt_key].0)
            );
            (
                store[&stored_receipt_key].0.clone(),
                receipt["retained_at_epoch"].as_u64().unwrap(),
            )
        };

        // Idempotent retry must preserve retained_at_epoch and succeed.
        let retry = direct_storage::retain_diagnostics_with_endpoints(
            &env,
            &runner,
            &sealed_path,
            &identity,
            "application",
            "verify-linux",
            &storage_config,
            "https://api.github.com",
            "https://uploads.github.com",
            true,
        )
        .unwrap();
        assert_eq!(retry["sha256"], expected_hash);
        {
            let store = objects.lock().unwrap();
            assert_eq!(store[&stored_receipt_key].0, receipt_before);
            let receipt: Value = serde_json::from_slice(&store[&stored_receipt_key].0).unwrap();
            assert_eq!(
                receipt["retained_at_epoch"].as_u64(),
                Some(first_retained_at)
            );
        }

        // Plaintext (non-envelope) payload must fail closed before any upload.
        let plaintext = runner.join("encrypted-diagnostics/plaintext.sealed");
        fs::write(&plaintext, b"not a sealed diagnostic json").unwrap();
        assert!(
            direct_storage::retain_diagnostics_with_endpoints(
                &env,
                &runner,
                &plaintext,
                &identity,
                "application",
                "verify-linux",
                &storage_config,
                "https://api.github.com",
                "https://uploads.github.com",
                true,
            )
            .is_err()
        );

        // Conflicting second sealed payload for the same scope must fail closed (scope.json immutability).
        let conflicting = runner.join("encrypted-diagnostics/other.sealed");
        fs::write(&conflicting, valid_sealed_bytes(0x7b)).unwrap();
        assert!(
            direct_storage::retain_diagnostics_with_endpoints(
                &env,
                &runner,
                &conflicting,
                &identity,
                "application",
                "verify-linux",
                &storage_config,
                "https://api.github.com",
                "https://uploads.github.com",
                true,
            )
            .is_err()
        );

        stop.store(true, Ordering::Release);
        let _ = server.join();
    }

    #[test]
    fn direct_github_retention_enforces_private_repo_and_draft_immutability() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let is_private = Arc::new(AtomicBool::new(true));
        let duplicate_on_create = Arc::new(AtomicBool::new(false));
        let starter_once = Arc::new(AtomicBool::new(false));
        let releases: Arc<Mutex<Vec<Value>>> = Arc::default();
        let asset_bytes: Arc<Mutex<BTreeMap<u64, Vec<u8>>>> = Arc::default();
        let next_id = Arc::new(Mutex::new(100u64));
        let stop = Arc::new(AtomicBool::new(false));

        let is_private_srv = is_private.clone();
        let duplicate_srv = duplicate_on_create.clone();
        let starter_srv = starter_once.clone();
        let releases_srv = releases.clone();
        let asset_bytes_srv = asset_bytes.clone();
        let next_id_srv = next_id.clone();
        let stop_srv = stop.clone();
        let server = thread::spawn(move || {
            while !stop_srv.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        if let Some((method, target, _headers, body)) =
                            read_http_request(&mut stream)
                        {
                            let (path_only, query) =
                                target.split_once('?').unwrap_or((&target, ""));
                            if method == "GET" && path_only == "/repos/example-org/private-source" {
                                let payload = serde_json::to_vec(&json!({
                                    "full_name": "example-org/private-source",
                                    "private": is_private_srv.load(Ordering::Acquire),
                                }))
                                .unwrap();
                                write_http_response(
                                    &mut stream,
                                    200,
                                    &[("Content-Type", "application/json".into())],
                                    &payload,
                                );
                            } else if method == "GET"
                                && path_only == "/repos/example-org/private-source/releases"
                            {
                                let payload =
                                    serde_json::to_vec(&*releases_srv.lock().unwrap()).unwrap();
                                write_http_response(
                                    &mut stream,
                                    200,
                                    &[("Content-Type", "application/json".into())],
                                    &payload,
                                );
                            } else if method == "POST"
                                && path_only == "/repos/example-org/private-source/releases"
                            {
                                let mut rel: Value = serde_json::from_slice(&body).unwrap();
                                let mut nid = next_id_srv.lock().unwrap();
                                *nid += 1;
                                rel["id"] = json!(*nid);
                                rel["assets"] = json!([]);
                                releases_srv.lock().unwrap().push(rel.clone());
                                if duplicate_srv.swap(false, Ordering::AcqRel) {
                                    *nid += 1;
                                    let mut dup = rel.clone();
                                    dup["id"] = json!(*nid);
                                    releases_srv.lock().unwrap().push(dup);
                                }
                                let payload = serde_json::to_vec(&rel).unwrap();
                                write_http_response(
                                    &mut stream,
                                    201,
                                    &[("Content-Type", "application/json".into())],
                                    &payload,
                                );
                            } else if let Some(rel_id_str) = path_only
                                .strip_prefix("/repos/example-org/private-source/releases/")
                                && !rel_id_str.contains('/')
                                && let Ok(rel_id) = rel_id_str.parse::<u64>()
                            {
                                if method == "GET" {
                                    let list = releases_srv.lock().unwrap();
                                    if let Some(rel) =
                                        list.iter().find(|r| r["id"].as_u64() == Some(rel_id))
                                    {
                                        let payload = serde_json::to_vec(rel).unwrap();
                                        write_http_response(
                                            &mut stream,
                                            200,
                                            &[("Content-Type", "application/json".into())],
                                            &payload,
                                        );
                                    } else {
                                        write_http_response(&mut stream, 404, &[], b"");
                                    }
                                } else if method == "DELETE" {
                                    let mut list = releases_srv.lock().unwrap();
                                    let before = list.len();
                                    list.retain(|r| r["id"].as_u64() != Some(rel_id));
                                    let status = if list.len() < before { 204 } else { 404 };
                                    write_http_response(&mut stream, status, &[], b"");
                                } else {
                                    write_http_response(&mut stream, 405, &[], b"");
                                }
                            } else if method == "GET" && path_only.ends_with("/assets") {
                                let parts: Vec<_> = path_only.split('/').collect();
                                let rel_id: u64 = parts[parts.len() - 2].parse().unwrap_or(0);
                                let mut list = releases_srv.lock().unwrap();
                                let assets = list
                                    .iter_mut()
                                    .find(|r| r["id"].as_u64() == Some(rel_id))
                                    .and_then(|r| r["assets"].as_array_mut())
                                    .cloned()
                                    .unwrap_or_default();
                                if let Some(rel) =
                                    list.iter_mut().find(|r| r["id"].as_u64() == Some(rel_id))
                                    && let Some(arr) = rel["assets"].as_array_mut()
                                {
                                    for a in arr {
                                        if a["state"] == "starter" {
                                            a["state"] = json!("uploaded");
                                        }
                                    }
                                }
                                let payload = serde_json::to_vec(&assets).unwrap();
                                write_http_response(
                                    &mut stream,
                                    200,
                                    &[("Content-Type", "application/json".into())],
                                    &payload,
                                );
                            } else if method == "POST" && path_only.ends_with("/assets") {
                                let parts: Vec<_> = path_only.split('/').collect();
                                let rel_id: u64 = parts[parts.len() - 2].parse().unwrap_or(0);
                                let mut name = String::new();
                                let mut label = String::new();
                                for kv in query.split('&') {
                                    if let Some((k, v)) = kv.split_once('=') {
                                        let decoded = v.replace("%3A", ":").replace("%3a", ":");
                                        if k == "name" {
                                            name = decoded;
                                        } else if k == "label" {
                                            label = decoded;
                                        }
                                    }
                                }
                                let mut nid = next_id_srv.lock().unwrap();
                                *nid += 1;
                                let aid = *nid;
                                let initial_state = if starter_srv.swap(false, Ordering::AcqRel) {
                                    "starter"
                                } else {
                                    "uploaded"
                                };
                                let asset = json!({
                                    "id": aid,
                                    "name": name,
                                    "label": label,
                                    "state": initial_state,
                                    "size": body.len(),
                                });
                                asset_bytes_srv.lock().unwrap().insert(aid, body);
                                let mut list = releases_srv.lock().unwrap();
                                if let Some(rel) =
                                    list.iter_mut().find(|r| r["id"].as_u64() == Some(rel_id))
                                {
                                    rel["assets"].as_array_mut().unwrap().push(asset.clone());
                                }
                                let payload = serde_json::to_vec(&asset).unwrap();
                                write_http_response(
                                    &mut stream,
                                    201,
                                    &[("Content-Type", "application/json".into())],
                                    &payload,
                                );
                            } else if method == "GET" && path_only.contains("/releases/assets/") {
                                let aid: u64 = path_only
                                    .rsplit('/')
                                    .next()
                                    .unwrap_or("0")
                                    .parse()
                                    .unwrap_or(0);
                                if let Some(data) = asset_bytes_srv.lock().unwrap().get(&aid) {
                                    write_http_response(
                                        &mut stream,
                                        200,
                                        &[("Content-Type", "application/octet-stream".into())],
                                        data,
                                    );
                                } else {
                                    write_http_response(&mut stream, 404, &[], b"");
                                }
                            } else {
                                write_http_response(&mut stream, 404, &[], b"{}");
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let temp = tempfile::tempdir().unwrap();
        let runner = temp.path().join("runner");
        fs::create_dir_all(runner.join("encrypted-diagnostics")).unwrap();
        let sealed_path = runner.join("encrypted-diagnostics/diagnostics.sealed");
        fs::write(&sealed_path, valid_sealed_bytes(0x41)).unwrap();

        let env = Environment::from([(
            "PATH".into(),
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
        )]);
        let identity = json!({
            "source_repository": "example-org/private-source",
            "source_sha": "a".repeat(40),
            "builder_repository": "omnisolo-llc/leapterm-release",
            "builder_sha": "b".repeat(40),
            "run_id": "99",
            "attempt": "1",
        });
        let storage_config = json!({
            "backend": "github-release-assets",
            "kind": "application",
            "token": "ghs_test_token_value",
        })
        .to_string();
        let base = format!("http://127.0.0.1:{port}");

        // Nightly CI maps storage_kind -> "application" while retaining pipeline_kind="nightly-ci".
        let res = direct_storage::retain_diagnostics_with_endpoints(
            &env,
            &runner,
            &sealed_path,
            &identity,
            "nightly-ci",
            "nightly-ci-rust-1-of-2",
            &storage_config,
            &base,
            &base,
            true,
        )
        .unwrap();
        assert_eq!(res["scope"], "nightly-ci-rust-1-of-2");
        assert_eq!(releases.lock().unwrap().len(), 1);
        assert_eq!(
            releases.lock().unwrap()[0]["tag_name"],
            "ci-stage/application-99-1"
        );
        assert_eq!(
            releases.lock().unwrap()[0]["assets"]
                .as_array()
                .unwrap()
                .len(),
            3
        );

        // Idempotent retry must not duplicate assets or releases.
        direct_storage::retain_diagnostics_with_endpoints(
            &env,
            &runner,
            &sealed_path,
            &identity,
            "nightly-ci",
            "nightly-ci-rust-1-of-2",
            &storage_config,
            &base,
            &base,
            true,
        )
        .unwrap();
        assert_eq!(releases.lock().unwrap().len(), 1);
        assert_eq!(
            releases.lock().unwrap()[0]["assets"]
                .as_array()
                .unwrap()
                .len(),
            3
        );

        // Concurrent POST race + transient starter asset state: reconcile_release deletes the empty duplicate
        // and find_asset waits out the transient "starter" state before verifying bytes.
        duplicate_on_create.store(true, Ordering::Release);
        starter_once.store(true, Ordering::Release);
        let id2 = json!({
            "source_repository": "example-org/private-source",
            "source_sha": "a".repeat(40),
            "builder_repository": "omnisolo-llc/leapterm-release",
            "builder_sha": "b".repeat(40),
            "run_id": "101",
            "attempt": "1",
        });
        direct_storage::retain_diagnostics_with_endpoints(
            &env,
            &runner,
            &sealed_path,
            &id2,
            "application",
            "verify-linux",
            &storage_config,
            &base,
            &base,
            true,
        )
        .unwrap();
        let run101_count = releases
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r["tag_name"] == "ci-stage/application-101-1")
            .count();
        assert_eq!(
            run101_count, 1,
            "duplicate empty draft must be reconciled cleanly"
        );

        // Non-private repository must fail closed!
        is_private.store(false, Ordering::Release);
        assert!(
            direct_storage::retain_diagnostics_with_endpoints(
                &env,
                &runner,
                &sealed_path,
                &identity,
                "nightly-ci",
                "nightly-ci-rust-1-of-2",
                &storage_config,
                &base,
                &base,
                true,
            )
            .is_err()
        );

        stop.store(true, Ordering::Release);
        let _ = server.join();
    }

    #[test]
    fn windows_sdk_cache_key_is_stable_and_invalidates_when_recipe_changes() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("src");
        fs::create_dir_all(&repo).unwrap();
        let run_git = |args: &[&str]| {
            let out = Command::new("/usr/bin/git")
                .args([
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .args(args)
                .current_dir(&repo)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_git(&["init", "-q", "-b", "main"]);
        run_git(&["config", "user.name", "Fixture"]);
        run_git(&["config", "user.email", "fixture@example.invalid"]);
        fs::write(repo.join("recipe.mjs"), "console.log('v1');\n").unwrap();
        run_git(&["add", "recipe.mjs"]);
        run_git(&["commit", "-qm", "v1"]);

        let mut env = Environment::from([
            (
                "PATH".into(),
                std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
            ),
            ("LEAP_WINDOWS_SDK_RECIPE".into(), "recipe.mjs".into()),
        ]);
        let key1 = windows_sdk::cache_key(Path::new(&repo), &env).unwrap();
        let key2 = windows_sdk::cache_key(Path::new(&repo), &env).unwrap();
        assert_eq!(key1.len(), 64);
        assert_eq!(key1, key2);

        fs::write(repo.join("recipe.mjs"), "console.log('v2');\n").unwrap();
        run_git(&["add", "recipe.mjs"]);
        run_git(&["commit", "-qm", "v2"]);
        let key3 = windows_sdk::cache_key(Path::new(&repo), &env).unwrap();
        assert_ne!(
            key1, key3,
            "cache key must change whenever recipe bytes change"
        );

        env.remove("LEAP_WINDOWS_SDK_RECIPE");
        assert!(windows_sdk::cache_key(Path::new(&repo), &env).is_err());
    }
}
