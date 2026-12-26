use leap_release_launcher::{
    Environment,
    native_target_cache::{
        CacheLookup, KEY_MARKER_FILE, MAX_NATIVE_TARGET_CACHE_BYTES,
        MAX_STAGED_NATIVE_TARGET_CACHE_BYTES, compute_key_with_rustc, read_rustc_vv,
        resolve_native_cargo_home, resolve_native_target_dir, restore_with_options,
        save_with_options,
    },
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::{BufRead, BufReader, Read, Write},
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

#[derive(Default)]
struct LoopbackStore {
    objects: HashMap<String, (String, Vec<u8>)>,
    head_count: usize,
    get_count: usize,
    put_count: usize,
    corrupt_next_get: bool,
}

struct LoopbackS3Server {
    addr: String,
    store: Arc<Mutex<LoopbackStore>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LoopbackS3Server {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let store = Arc::new(Mutex::new(LoopbackStore::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&store);
        let st = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !st.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                        let _ = handle_conn(&mut stream, &s);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            store,
            stop,
            handle: Some(handle),
        }
    }

    fn storage_config_json(&self) -> String {
        serde_json::json!({
            "S3_ENDPOINT": self.addr,
            "S3_REGION": "auto",
            "S3_PRIVATE_BUCKET": "cache-bucket",
            "S3_ACCESS_KEY_ID": "test-access",
            "S3_SECRET_ACCESS_KEY": "test-secret",
            "PRIVATE_BUCKET_POLICY_REVIEWED": true
        })
        .to_string()
    }
}

impl Drop for LoopbackS3Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_conn(
    stream: &mut std::net::TcpStream,
    store: &Arc<Mutex<LoopbackStore>>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0];
    let key = parts[1].trim_start_matches("/cache-bucket/").to_owned();
    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let len = headers
        .get("content-length")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut body)?;
    }

    let mut guard = store.lock().unwrap();
    match method {
        "HEAD" => {
            guard.head_count += 1;
            if let Some((sha, bytes)) = guard.objects.get(&key) {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nx-amz-meta-sha256: {sha}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                stream.write_all(resp.as_bytes())?;
            } else {
                stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )?;
            }
        }
        "PUT" => {
            guard.put_count += 1;
            let sha = headers
                .get("x-amz-meta-sha256")
                .cloned()
                .unwrap_or_else(|| format!("{:x}", Sha256::digest(&body)));
            guard.objects.insert(key, (sha, body));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
        }
        "GET" => {
            guard.get_count += 1;
            if let Some((sha, bytes)) = guard.objects.get(&key).cloned() {
                let mut payload = bytes;
                if guard.corrupt_next_get && !payload.is_empty() {
                    guard.corrupt_next_get = false;
                    payload[0] ^= 0xff;
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nx-amz-meta-sha256: {sha}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                stream.write_all(resp.as_bytes())?;
                stream.write_all(&payload)?;
            } else {
                stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )?;
            }
        }
        _ => {
            stream.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
        }
    }
    Ok(())
}

fn create_real_vendored_workspace(root: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let src = root.join("source");
    let vendor_ext = src.join("vendor/ext-dep");
    let local_proto = src.join("local-deps/local-proto");
    let cli = src.join("cli-crates/sample-cli");
    fs::create_dir_all(vendor_ext.join("src")).unwrap();
    fs::create_dir_all(local_proto.join("src")).unwrap();
    fs::create_dir_all(cli.join("src")).unwrap();
    fs::create_dir_all(src.join(".cargo")).unwrap();

    fs::write(
        vendor_ext.join("Cargo.toml"),
        "[package]\nname = \"ext-dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        vendor_ext.join("src/lib.rs"),
        "pub fn ext_value() -> &'static str { \"ext-ok\" }\n",
    )
    .unwrap();
    let checksum = serde_json::json!({
        "package": serde_json::Value::Null,
        "files": {
            "Cargo.toml": format!("{:x}", Sha256::digest(fs::read(vendor_ext.join("Cargo.toml")).unwrap())),
            "src/lib.rs": format!("{:x}", Sha256::digest(fs::read(vendor_ext.join("src/lib.rs")).unwrap())),
        }
    });
    fs::write(
        vendor_ext.join(".cargo-checksum.json"),
        serde_json::to_vec(&checksum).unwrap(),
    )
    .unwrap();

    fs::write(
        local_proto.join("Cargo.toml"),
        "[package]\nname = \"api-protocol\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        local_proto.join("src/lib.rs"),
        "pub fn proto_tag() -> &'static str { \"proto-v1\" }\n",
    )
    .unwrap();

    fs::write(
        cli.join("Cargo.toml"),
        "[package]\nname = \"leap-release\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[workspace]\n[dependencies]\next-dep = \"0.1.0\"\napi-protocol = { path = \"../../local-deps/local-proto\" }\n",
    )
    .unwrap();
    fs::write(
        cli.join("src/main.rs"),
        "fn main() { println!(\"v1:{}:{}\", ext_dep::ext_value(), api_protocol::proto_tag()); }\n",
    )
    .unwrap();
    let lock = concat!(
        "version = 3\n\n",
        "[[package]]\n",
        "name = \"api-protocol\"\n",
        "version = \"0.1.0\"\n\n",
        "[[package]]\n",
        "name = \"ext-dep\"\n",
        "version = \"0.1.0\"\n",
        "source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n",
        "[[package]]\n",
        "name = \"leap-release\"\n",
        "version = \"0.1.0\"\n",
        "dependencies = [\n",
        " \"api-protocol\",\n",
        " \"ext-dep\",\n",
        "]\n",
    );
    fs::write(cli.join("Cargo.lock"), lock).unwrap();
    fs::write(
        src.join(".cargo/config.toml"),
        "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n[source.vendored-sources]\ndirectory = \"vendor\"\n",
    )
    .unwrap();

    (src, cli)
}

fn strip_verbatim(path: std::path::PathBuf) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        if let Some(rest) = path.to_str().and_then(|s| s.strip_prefix(r"\\?\UNC\")) {
            return std::path::PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = path.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
            return std::path::PathBuf::from(rest);
        }
    }
    path
}

#[test]
fn resolve_native_target_dir_and_cargo_home_enforce_runner_temp_boundaries() {
    let temp = tempfile::tempdir().unwrap();
    let base = strip_verbatim(temp.path().canonicalize().unwrap());
    let root = base.join("job-root");
    let runner = base.join("runner");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&runner).unwrap();

    let local_env =
        Environment::from([("RUNNER_TEMP".into(), runner.to_string_lossy().into_owned())]);
    assert_eq!(
        resolve_native_target_dir(&root, &local_env).unwrap(),
        root.join("native-target")
    );
    assert_eq!(
        resolve_native_cargo_home(&root, &local_env).unwrap(),
        root.join("cargo-home")
    );

    let gha_env = Environment::from([
        ("RUNNER_TEMP".into(), runner.to_string_lossy().into_owned()),
        ("RUNNER_OS".into(), "Linux".into()),
        ("RUNNER_ARCH".into(), "X64".into()),
    ]);
    let expected_root = runner.join("leap-native-release-target");
    let expected_leaf = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    assert_eq!(
        resolve_native_target_dir(&root, &gha_env).unwrap(),
        expected_root.join(expected_leaf)
    );
    assert_eq!(
        resolve_native_cargo_home(&root, &gha_env).unwrap(),
        expected_root.join("cargo-home")
    );

    #[cfg(unix)]
    {
        let bad_target = base.join("outside");
        fs::create_dir(&bad_target).unwrap();
        let sym_runner = base.join("sym-runner");
        std::os::unix::fs::symlink(&bad_target, &sym_runner).unwrap();
        let bad_env = Environment::from([
            (
                "RUNNER_TEMP".into(),
                sym_runner.to_string_lossy().into_owned(),
            ),
            ("RUNNER_OS".into(), "Linux".into()),
            ("RUNNER_ARCH".into(), "X64".into()),
        ]);
        assert!(resolve_native_target_dir(&root, &bad_env).is_err());
    }
}

#[test]
fn native_target_cache_end_to_end_real_cargo_loopback_s3_and_tamper_rejection() {
    let server = LoopbackS3Server::start();
    let temp = tempfile::tempdir().unwrap();
    let base = strip_verbatim(temp.path().canonicalize().unwrap());
    let runner = base.join("runner");
    let root = base.join("work");
    fs::create_dir_all(&runner).unwrap();
    fs::create_dir_all(&root).unwrap();
    let (src, cli) = create_real_vendored_workspace(&base);

    let os_clean = leap_release_launcher::clean_environment(&std::env::vars().collect());
    let cargo_home = root.join("cargo-home");
    fs::create_dir_all(&cargo_home).unwrap();
    let mut build_env = os_clean.clone();
    build_env.insert("HOME".into(), root.to_string_lossy().into_owned());
    build_env.insert(
        "CARGO_HOME".into(),
        cargo_home.to_string_lossy().into_owned(),
    );
    let mut cache_env = os_clean;
    cache_env.insert(
        "BUILD_CACHE_STORAGE_CONFIG".into(),
        server.storage_config_json(),
    );

    let manifest = cli.join("Cargo.toml");
    let target_dir = root.join("native-target");
    fs::create_dir_all(&target_dir).unwrap();
    let vv = read_rustc_vv(&src, &build_env, &["-Vv"]).unwrap();
    let key = compute_key_with_rustc(&src, &manifest, &target_dir, &build_env, &vv).unwrap();
    assert!(key.starts_with("native-target-cache/v1/"));
    const {
        assert!(MAX_NATIVE_TARGET_CACHE_BYTES == 1024 * 1024 * 1024);
        assert!(MAX_STAGED_NATIVE_TARGET_CACHE_BYTES == 4 * 1024 * 1024 * 1024);
        assert!(MAX_STAGED_NATIVE_TARGET_CACHE_BYTES > MAX_NATIVE_TARGET_CACHE_BYTES);
    }

    // 1) Initial miss
    let first = restore_with_options(
        &src,
        &manifest,
        &root,
        &target_dir,
        &build_env,
        &cache_env,
        true,
        &[],
    )
    .unwrap();
    assert_eq!(first, CacheLookup::Miss(key.clone()));

    // 2) Real cargo build compiles ext-dep + api-protocol + leap-release
    let build_status = Command::new("cargo")
        .current_dir(&src)
        .args([
            "build",
            "--locked",
            "--offline",
            "--release",
            "--manifest-path",
        ])
        .arg(&manifest)
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("CARGO_HOME", &cargo_home)
        .output()
        .unwrap();
    assert!(
        build_status.status.success(),
        "{}",
        String::from_utf8_lossy(&build_status.stderr)
    );

    // 3) Save uploads external artifacts (excluding local leap-release & api-protocol)
    let saved = save_with_options(
        &src,
        &manifest,
        &root,
        &target_dir,
        &build_env,
        &cache_env,
        &key,
        true,
        &[],
    )
    .unwrap();
    assert!(saved);
    assert!(target_dir.join(KEY_MARKER_FILE).is_file());
    {
        let store = server.store.lock().unwrap();
        assert_eq!(store.put_count, 1);
        assert!(store.objects.contains_key(&key));
        let inspect_tar = base.join("inspect.tar.gz");
        fs::write(&inspect_tar, &store.objects[&key].1).unwrap();
        let listing = Command::new("tar")
            .current_dir(&base)
            .args(["-tzf", "inspect.tar.gz"])
            .output()
            .unwrap();
        assert!(listing.status.success());
        let text = String::from_utf8_lossy(&listing.stdout);
        assert!(
            text.contains("ext_dep") || text.contains("ext-dep"),
            "missing external crate in archive: {text}"
        );
        assert!(
            !text.contains("leap_release") && !text.contains("leap-release"),
            "local bin leaked: {text}"
        );
        assert!(
            !text.contains("api_protocol") && !text.contains("api-protocol"),
            "local lib leaked: {text}"
        );
    }

    // 4) Local marker hit avoids HTTP traffic completely
    let heads_before = server.store.lock().unwrap().head_count;
    let gets_before = server.store.lock().unwrap().get_count;
    assert_eq!(
        restore_with_options(
            &src,
            &manifest,
            &root,
            &target_dir,
            &build_env,
            &cache_env,
            true,
            &[]
        )
        .unwrap(),
        CacheLookup::Hit(key.clone())
    );
    assert_eq!(server.store.lock().unwrap().head_count, heads_before);
    assert_eq!(server.store.lock().unwrap().get_count, gets_before);

    // 5) Wipe target_dir, edit local crate source, restore external deps, rebuild only local crates
    fs::remove_dir_all(&target_dir).unwrap();
    fs::create_dir_all(&target_dir).unwrap();
    fs::write(
        cli.join("src/main.rs"),
        "fn main() { println!(\"v2:{}:{}\", ext_dep::ext_value(), api_protocol::proto_tag()); }\n",
    )
    .unwrap();
    let restored = restore_with_options(
        &src,
        &manifest,
        &root,
        &target_dir,
        &build_env,
        &cache_env,
        true,
        &[],
    )
    .unwrap();
    assert_eq!(restored, CacheLookup::Hit(key.clone()));
    let rebuild = Command::new("cargo")
        .current_dir(&src)
        .args([
            "build",
            "--locked",
            "--offline",
            "--release",
            "--manifest-path",
        ])
        .arg(&manifest)
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("CARGO_HOME", &cargo_home)
        .output()
        .unwrap();
    assert!(rebuild.status.success());
    let stderr = String::from_utf8_lossy(&rebuild.stderr);
    assert!(
        !stderr.contains("Compiling ext-dep"),
        "ext-dep rebuilt unexpectedly: {stderr}"
    );
    assert!(
        stderr.contains("Compiling leap-release"),
        "local edit must rebuild: {stderr}"
    );
    let exe = target_dir.join("release").join(if cfg!(windows) {
        "leap-release.exe"
    } else {
        "leap-release"
    });
    let run_out = Command::new(exe).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&run_out.stdout).trim(),
        "v2:ext-ok:proto-v1"
    );

    // 6) Modifying local manifest invalidates cache key
    fs::write(
        src.join("local-deps/local-proto/Cargo.toml"),
        "[package]\nname = \"api-protocol\"\nversion = \"0.1.1\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let next_key = compute_key_with_rustc(&src, &manifest, &target_dir, &build_env, &vv).unwrap();
    assert_ne!(next_key, key);

    // 7) Tampered cached payload for existing key is rejected and target stays clean
    fs::write(
        src.join("local-deps/local-proto/Cargo.toml"),
        "[package]\nname = \"api-protocol\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::remove_dir_all(&target_dir).unwrap();
    fs::create_dir_all(&target_dir).unwrap();
    server.store.lock().unwrap().corrupt_next_get = true;
    assert!(
        restore_with_options(
            &src,
            &manifest,
            &root,
            &target_dir,
            &build_env,
            &cache_env,
            true,
            &[]
        )
        .is_err()
    );
    assert!(!target_dir.join(KEY_MARKER_FILE).exists());
}

#[test]
fn storage_config_fallback_applies_when_build_cache_var_missing_or_empty() {
    let server = LoopbackS3Server::start();
    let temp = tempfile::tempdir().unwrap();
    let base = strip_verbatim(temp.path().canonicalize().unwrap());
    let root = base.join("work");
    fs::create_dir_all(&root).unwrap();
    let (src, cli) = create_real_vendored_workspace(&base);
    let manifest = cli.join("Cargo.toml");
    let cargo_home = root.join("cargo-home");
    fs::create_dir_all(&cargo_home).unwrap();
    let target_dir = root.join("native-target");
    fs::create_dir_all(&target_dir).unwrap();

    let os_clean = leap_release_launcher::clean_environment(&std::env::vars().collect());
    let mut build_env = os_clean.clone();
    build_env.insert("HOME".into(), root.to_string_lossy().into_owned());
    build_env.insert(
        "CARGO_HOME".into(),
        cargo_home.to_string_lossy().into_owned(),
    );

    let mut only_storage_env = os_clean.clone();
    only_storage_env.insert("STORAGE_CONFIG".into(), server.storage_config_json());
    let miss_when_unset = restore_with_options(
        &src,
        &manifest,
        &root,
        &target_dir,
        &build_env,
        &only_storage_env,
        true,
        &[],
    )
    .unwrap();
    assert!(matches!(miss_when_unset, CacheLookup::Miss(_)));

    let mut blank_primary_env = os_clean;
    blank_primary_env.insert("BUILD_CACHE_STORAGE_CONFIG".into(), "   ".into());
    blank_primary_env.insert("STORAGE_CONFIG".into(), server.storage_config_json());
    let miss_when_blank = restore_with_options(
        &src,
        &manifest,
        &root,
        &target_dir,
        &build_env,
        &blank_primary_env,
        true,
        &[],
    )
    .unwrap();
    assert!(matches!(miss_when_blank, CacheLookup::Miss(_)));
}

#[test]
fn github_storage_config_saves_restores_reconciles_duplicate_drafts_and_fails_closed_on_tamper_or_public_repo()
 {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };
    use std::thread;

    #[derive(Clone)]
    struct GhAsset {
        id: u64,
        name: String,
        label: String,
        state: String,
        bytes: Vec<u8>,
    }
    struct GhDraft {
        id: u64,
        tag_name: String,
        body: String,
        draft: bool,
        prerelease: bool,
        assets: Vec<GhAsset>,
    }
    #[derive(Default)]
    struct GhState {
        next_release_id: u64,
        next_asset_id: u64,
        private_repo: bool,
        releases: Vec<GhDraft>,
        saw_auth_on_redirect_download: bool,
        corrupt_next_download: bool,
        download_count: usize,
        upload_count: usize,
        deleted_assets: usize,
        deleted_releases: usize,
    }

    fn parse_query_param(query: &str, key: &str) -> Option<String> {
        query.split('&').find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            if k == key {
                Some(v.replace("%3A", ":").replace("%3a", ":"))
            } else {
                None
            }
        })
    }

    fn handle_gh(
        mut stream: TcpStream,
        base_url: &str,
        state: &Arc<Mutex<GhState>>,
    ) -> std::io::Result<()> {
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut req_line = String::new();
        if reader.read_line(&mut req_line)? == 0 {
            return Ok(());
        }
        let parts: Vec<&str> = req_line.split_whitespace().collect();
        if parts.len() < 2 {
            return Ok(());
        }
        let method = parts[0];
        let target = parts[1];
        let (path, query) = target.split_once('?').unwrap_or((target, ""));

        let mut headers = BTreeMap::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line)?;
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let len = headers
            .get("content-length")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut body)?;
        }

        let write_json = |s: &mut TcpStream,
                          status: &str,
                          val: serde_json::Value|
         -> std::io::Result<()> {
            let payload = serde_json::to_vec(&val).unwrap();
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            s.write_all(head.as_bytes())?;
            s.write_all(&payload)
        };

        let mut guard = state.lock().unwrap();
        if method == "GET" && path == "/repos/example-org/private-source" {
            return write_json(
                &mut stream,
                "200 OK",
                serde_json::json!({
                    "id": 1,
                    "full_name": "example-org/private-source",
                    "private": guard.private_repo,
                }),
            );
        }
        if method == "GET" && path == "/repos/example-org/private-source/releases" {
            let rows: Vec<serde_json::Value> = guard
                .releases
                .iter()
                .map(|r| {
                    serde_json::json!({
                        "id": r.id,
                        "tag_name": r.tag_name,
                        "body": r.body,
                        "draft": r.draft,
                        "prerelease": r.prerelease,
                    })
                })
                .collect();
            return write_json(&mut stream, "200 OK", serde_json::Value::Array(rows));
        }
        if method == "POST" && path == "/repos/example-org/private-source/releases" {
            let req_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            guard.next_release_id += 1;
            let id = guard.next_release_id;
            let rel = GhDraft {
                id,
                tag_name: req_json["tag_name"].as_str().unwrap().to_owned(),
                body: req_json["body"].as_str().unwrap().to_owned(),
                draft: req_json["draft"].as_bool().unwrap(),
                prerelease: req_json["prerelease"].as_bool().unwrap(),
                assets: Vec::new(),
            };
            let out = serde_json::json!({
                "id": rel.id,
                "tag_name": rel.tag_name,
                "body": rel.body,
                "draft": rel.draft,
                "prerelease": rel.prerelease,
            });
            guard.releases.push(rel);
            return write_json(&mut stream, "201 Created", out);
        }
        if method == "DELETE"
            && let Some(rid_raw) = path.strip_prefix("/repos/example-org/private-source/releases/")
            && !rid_raw.contains('/')
            && let Ok(rid) = rid_raw.parse::<u64>()
        {
            guard.releases.retain(|r| r.id != rid);
            guard.deleted_releases += 1;
            return write_json(&mut stream, "204 No Content", serde_json::Value::Null);
        }
        if method == "GET"
            && let Some(rest) = path.strip_prefix("/repos/example-org/private-source/releases/")
            && let Some(rid_raw) = rest.strip_suffix("/assets")
            && let Ok(rid) = rid_raw.parse::<u64>()
        {
            let rows: Vec<serde_json::Value> = guard
                .releases
                .iter()
                .find(|r| r.id == rid)
                .map(|r| {
                    r.assets
                        .iter()
                        .map(|a| {
                            serde_json::json!({
                                "id": a.id,
                                "name": a.name,
                                "label": a.label,
                                "state": a.state,
                                "size": a.bytes.len() as u64,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            return write_json(&mut stream, "200 OK", serde_json::Value::Array(rows));
        }
        if method == "POST"
            && let Some(rest) = path.strip_prefix("/repos/example-org/private-source/releases/")
            && let Some(rid_raw) = rest.strip_suffix("/assets")
            && let Ok(rid) = rid_raw.parse::<u64>()
        {
            let name = parse_query_param(query, "name").unwrap();
            let label = parse_query_param(query, "label").unwrap();
            guard.upload_count += 1;
            guard.next_asset_id += 1;
            let aid = guard.next_asset_id;
            if let Some(rel) = guard.releases.iter_mut().find(|r| r.id == rid) {
                rel.assets.push(GhAsset {
                    id: aid,
                    name: name.clone(),
                    label: label.clone(),
                    state: "uploaded".into(),
                    bytes: body,
                });
            }
            return write_json(
                &mut stream,
                "201 Created",
                serde_json::json!({"id": aid, "name": name, "state": "uploaded"}),
            );
        }
        if method == "DELETE"
            && let Some(aid_raw) =
                path.strip_prefix("/repos/example-org/private-source/releases/assets/")
            && let Ok(aid) = aid_raw.parse::<u64>()
        {
            let mut removed = 0;
            for rel in &mut guard.releases {
                let before = rel.assets.len();
                rel.assets.retain(|a| a.id != aid);
                removed += before - rel.assets.len();
            }
            guard.deleted_assets += removed;
            return write_json(&mut stream, "204 No Content", serde_json::Value::Null);
        }
        if method == "GET"
            && let Some(aid_raw) =
                path.strip_prefix("/repos/example-org/private-source/releases/assets/")
            && let Ok(aid) = aid_raw.parse::<u64>()
        {
            let found = guard
                .releases
                .iter()
                .flat_map(|r| r.assets.iter())
                .any(|a| a.id == aid);
            if found {
                let loc = format!("{base_url}/download/{aid}");
                let head = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                return stream.write_all(head.as_bytes());
            }
            return write_json(&mut stream, "404 Not Found", serde_json::json!({}));
        }
        if method == "GET"
            && let Some(aid_raw) = path.strip_prefix("/download/")
            && let Ok(aid) = aid_raw.parse::<u64>()
        {
            if headers.contains_key("authorization") {
                guard.saw_auth_on_redirect_download = true;
            }
            guard.download_count += 1;
            if let Some(asset) = guard
                .releases
                .iter()
                .flat_map(|r| r.assets.iter())
                .find(|a| a.id == aid)
            {
                let mut payload = asset.bytes.clone();
                if guard.corrupt_next_download && !payload.is_empty() {
                    guard.corrupt_next_download = false;
                    payload[0] ^= 0xff;
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                stream.write_all(head.as_bytes())?;
                return stream.write_all(&payload);
            }
            return write_json(&mut stream, "404 Not Found", serde_json::json!({}));
        }
        write_json(&mut stream, "404 Not Found", serde_json::json!({}))
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let draft_body = serde_json::json!({
        "schema": 1,
        "purpose": "private-build-cache",
        "kind": "native-target",
    })
    .to_string();
    let state = Arc::new(Mutex::new(GhState {
        next_release_id: 100,
        next_asset_id: 200,
        private_repo: true,
        releases: vec![
            // Simulate two empty duplicate drafts left by concurrent cold runs.
            GhDraft {
                id: 98,
                tag_name: "ci-build-cache/v1-native-target".into(),
                body: draft_body.clone(),
                draft: true,
                prerelease: true,
                assets: Vec::new(),
            },
            GhDraft {
                id: 99,
                tag_name: "ci-build-cache/v1-native-target".into(),
                body: draft_body,
                draft: true,
                prerelease: true,
                assets: Vec::new(),
            },
        ],
        ..Default::default()
    }));
    let stop = Arc::new(AtomicBool::new(false));
    let thread_state = Arc::clone(&state);
    let thread_stop = Arc::clone(&stop);
    let thread_base = base_url.clone();
    let handle = thread::spawn(move || {
        while !thread_stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                    let _ = handle_gh(stream, &thread_base, &thread_state);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let base = strip_verbatim(temp.path().canonicalize().unwrap());
    let root = base.join("work");
    let cargo_home = root.join("cargo-home");
    fs::create_dir_all(&cargo_home).unwrap();
    let (src, cli) = create_real_vendored_workspace(&base);
    let manifest = cli.join("Cargo.toml");
    let target_1 = base.join("target_1");
    fs::create_dir_all(&target_1).unwrap();

    let os_clean = leap_release_launcher::clean_environment(&std::env::vars().collect());
    let mut build_env = os_clean.clone();
    build_env.insert("HOME".into(), root.to_string_lossy().into_owned());
    build_env.insert(
        "CARGO_HOME".into(),
        cargo_home.to_string_lossy().into_owned(),
    );
    build_env.insert(
        "CARGO_TARGET_DIR".into(),
        target_1.to_string_lossy().into_owned(),
    );

    let mut cache_env = os_clean;
    cache_env.insert(
        "SOURCE_REPOSITORY".into(),
        "example-org/private-source".into(),
    );
    cache_env.insert(
        "STORAGE_CONFIG".into(),
        serde_json::json!({
            "backend": "github-release-assets",
            "kind": "application",
            "token": "canary-gh-cache-token",
        })
        .to_string(),
    );

    let lookup1 = leap_release_launcher::native_target_cache::restore_with_endpoints(
        &src,
        &manifest,
        &root,
        &target_1,
        &build_env,
        &cache_env,
        &base_url,
        &base_url,
        true,
        &[],
    )
    .unwrap();
    let CacheLookup::Miss(key) = lookup1 else {
        panic!("expected cold GitHub cache miss, got {lookup1:?}");
    };

    let build_status = Command::new("cargo")
        .current_dir(&src)
        .args([
            "build",
            "--locked",
            "--offline",
            "--release",
            "--manifest-path",
        ])
        .arg(&manifest)
        .env("CARGO_TARGET_DIR", &target_1)
        .env("CARGO_HOME", &cargo_home)
        .output()
        .unwrap();
    assert!(
        build_status.status.success(),
        "{}",
        String::from_utf8_lossy(&build_status.stderr)
    );

    let saved = leap_release_launcher::native_target_cache::save_with_endpoints(
        &src,
        &manifest,
        &root,
        &target_1,
        &build_env,
        &cache_env,
        &key,
        &base_url,
        &base_url,
        true,
        &[],
    )
    .unwrap();
    assert!(saved);

    // Pre-existing duplicate empty release row was deleted and 1 asset saved.
    {
        let st = state.lock().unwrap();
        assert_eq!(st.deleted_releases, 1);
        assert_eq!(st.releases.len(), 1);
        assert_eq!(st.releases[0].assets.len(), 1);
        assert_eq!(st.upload_count, 1);
        assert_eq!(st.deleted_assets, 0);
    }

    // A concurrent runner producing a different tarball (e.g. different mtimes)
    // for the same key must keep the already-verified uploaded asset immutable.
    fs::remove_file(target_1.join(KEY_MARKER_FILE)).unwrap();
    fs::write(target_1.join("release/deps/ext_dep_extra.d"), b"extra").unwrap();
    let saved_again = leap_release_launcher::native_target_cache::save_with_endpoints(
        &src,
        &manifest,
        &root,
        &target_1,
        &build_env,
        &cache_env,
        &key,
        &base_url,
        &base_url,
        true,
        &[],
    )
    .unwrap();
    assert!(saved_again);
    {
        let st = state.lock().unwrap();
        assert_eq!(st.upload_count, 1);
        assert_eq!(st.deleted_assets, 0);
    }

    // Corrupting asset bytes during download must fail closed without polluting target_1.
    // Wipe and reuse the same canonical target_dir path because native_target_cache
    // hashes `cargo_target_dir` into the key (matching `PrivateTaskDir::Deterministic`).
    state.lock().unwrap().corrupt_next_download = true;
    fs::remove_dir_all(&target_1).unwrap();
    fs::create_dir_all(&target_1).unwrap();
    let corrupt_res = leap_release_launcher::native_target_cache::restore_with_endpoints(
        &src,
        &manifest,
        &root,
        &target_1,
        &build_env,
        &cache_env,
        &base_url,
        &base_url,
        true,
        &[],
    );
    assert!(
        corrupt_res.is_err(),
        "expected corrupt_res Err, got {corrupt_res:?}"
    );
    assert!(!target_1.join("release/deps").exists());

    // Valid restore populates external ext-dep artifacts without auth leak on redirect target.
    fs::remove_dir_all(&target_1).unwrap();
    fs::create_dir_all(&target_1).unwrap();
    let lookup2 = leap_release_launcher::native_target_cache::restore_with_endpoints(
        &src,
        &manifest,
        &root,
        &target_1,
        &build_env,
        &cache_env,
        &base_url,
        &base_url,
        true,
        &[],
    )
    .unwrap();
    assert_eq!(lookup2, CacheLookup::Hit(key));
    let deps_dir = target_1.join("release/deps");
    let restored_names: Vec<String> = fs::read_dir(&deps_dir)
        .unwrap()
        .filter_map(|e| e.ok().and_then(|d| d.file_name().into_string().ok()))
        .collect();
    assert!(
        restored_names.iter().any(|n| n.contains("ext_dep")),
        "missing external ext_dep in {restored_names:?}"
    );
    assert!(
        !restored_names.iter().any(|n| n.contains("leap_release")),
        "local crate leap_release must not be cached: {restored_names:?}"
    );
    assert!(
        !restored_names.iter().any(|n| n.contains("api_protocol")),
        "local crate api_protocol must not be cached: {restored_names:?}"
    );
    {
        let st = state.lock().unwrap();
        assert!(!st.saw_auth_on_redirect_download);
        assert!(st.download_count >= 2);
    }

    // Public repository fails closed cleanly.
    state.lock().unwrap().private_repo = false;
    fs::remove_dir_all(&target_1).unwrap();
    fs::create_dir_all(&target_1).unwrap();
    let pub_res = leap_release_launcher::native_target_cache::restore_with_endpoints(
        &src,
        &manifest,
        &root,
        &target_1,
        &build_env,
        &cache_env,
        &base_url,
        &base_url,
        true,
        &[],
    );
    assert!(pub_res.is_err());

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[cfg(unix)]
#[test]
fn save_and_restore_accept_uncompressed_tree_above_512_mib_when_archive_fits() {
    let server = LoopbackS3Server::start();
    let temp = tempfile::tempdir().unwrap();
    let base = strip_verbatim(temp.path().canonicalize().unwrap());
    let root = base.join("work");
    let cargo_home = root.join("cargo-home");
    let target_dir = root.join("native-target");
    fs::create_dir_all(&cargo_home).unwrap();
    fs::create_dir_all(target_dir.join("release/deps")).unwrap();
    let (src, cli) = create_real_vendored_workspace(&base);
    let manifest = cli.join("Cargo.toml");

    let os_clean = leap_release_launcher::clean_environment(&std::env::vars().collect());
    let mut build_env = os_clean.clone();
    build_env.insert("HOME".into(), root.to_string_lossy().into_owned());
    build_env.insert(
        "CARGO_HOME".into(),
        cargo_home.to_string_lossy().into_owned(),
    );
    let mut cache_env = os_clean;
    cache_env.insert("STORAGE_CONFIG".into(), server.storage_config_json());

    let vv = read_rustc_vv(&src, &build_env, &["-Vv"]).unwrap();
    let key = compute_key_with_rustc(&src, &manifest, &target_dir, &build_env, &vv).unwrap();

    // 513 MiB sparse external artifact exceeds the old 512 MiB staging cap
    // while compressing to ~510 KiB (matching opt-level=0 release deps).
    const LARGE_LEN: u64 = 513 * 1024 * 1024;
    let large = target_dir.join("release/deps/libext_dep_large.rlib");
    let file = fs::File::create(&large).unwrap();
    file.set_len(LARGE_LEN).unwrap();
    drop(file);

    let saved = save_with_options(
        &src,
        &manifest,
        &root,
        &target_dir,
        &build_env,
        &cache_env,
        &key,
        true,
        &[],
    )
    .unwrap();
    assert!(saved);
    {
        let store = server.store.lock().unwrap();
        let compressed = store.objects[&key].1.len() as u64;
        assert!(compressed < 512 * 1024 * 1024, "compressed={compressed}");
    }

    fs::remove_dir_all(&target_dir).unwrap();
    fs::create_dir_all(&target_dir).unwrap();
    let restored = restore_with_options(
        &src,
        &manifest,
        &root,
        &target_dir,
        &build_env,
        &cache_env,
        true,
        &[],
    )
    .unwrap();
    assert_eq!(restored, CacheLookup::Hit(key));
    assert_eq!(fs::metadata(&large).unwrap().len(), LARGE_LEN);
}

#[test]
fn save_succeeds_offline_with_unfetched_registry_deps_and_excludes_local_path_crates() {
    let server = LoopbackS3Server::start();
    let temp = tempfile::tempdir().unwrap();
    let base = strip_verbatim(temp.path().canonicalize().unwrap());
    let root = base.join("work");
    let cargo_home = root.join("empty-cargo-home");
    let target_dir = root.join("native-target");
    let deps_dir = target_dir.join("release/deps");
    fs::create_dir_all(&cargo_home).unwrap();
    fs::create_dir_all(&deps_dir).unwrap();
    let (src, cli) = create_real_vendored_workspace(&base);

    // Add a transitive local path crate inside a multi-member workspace to
    // verify only the referenced crate is excluded (not unrelated siblings).
    let sub_ws = src.join("sub-ws");
    let leaf = sub_ws.join("crates/local-leaf");
    let sibling = sub_ws.join("crates/unrelated-sibling");
    fs::create_dir_all(leaf.join("src")).unwrap();
    fs::create_dir_all(sibling.join("src")).unwrap();
    fs::write(
        sub_ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/local-leaf\", \"crates/unrelated-sibling\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    fs::write(
        leaf.join("Cargo.toml"),
        "[package]\nname = \"local-leaf\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(leaf.join("src/lib.rs"), "pub fn leaf() -> u8 { 1 }\n").unwrap();
    fs::write(
        sibling.join("Cargo.toml"),
        "[package]\nname = \"unrelated-sibling\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(sibling.join("src/lib.rs"), "pub fn sib() -> u8 { 2 }\n").unwrap();
    fs::write(
        src.join("local-deps/local-proto/Cargo.toml"),
        "[package]\nname = \"api-protocol\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nlocal-leaf = { path = \"../../sub-ws/crates/local-leaf\" }\n",
    )
    .unwrap();

    // Remove vendored sources so registry crates are unfetched (reproducing
    // cross-platform or dev dependencies skipped by `cargo build --release`).
    fs::remove_file(src.join(".cargo/config.toml")).unwrap();
    fs::remove_dir_all(src.join("vendor")).unwrap();
    let manifest = cli.join("Cargo.toml");

    let os_clean = leap_release_launcher::clean_environment(&std::env::vars().collect());
    let mut build_env = os_clean.clone();
    build_env.insert("HOME".into(), root.to_string_lossy().into_owned());
    build_env.insert(
        "CARGO_HOME".into(),
        cargo_home.to_string_lossy().into_owned(),
    );
    let mut cache_env = os_clean;
    cache_env.insert("STORAGE_CONFIG".into(), server.storage_config_json());

    // Confirm plain offline `cargo metadata` (without `--no-deps`) indeed fails.
    let probe = Command::new("cargo")
        .current_dir(&src)
        .env_clear()
        .envs(&build_env)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--offline",
            "--manifest-path",
        ])
        .arg(&manifest)
        .output()
        .unwrap();
    assert!(!probe.status.success());

    let vv = read_rustc_vv(&src, &build_env, &["-Vv"]).unwrap();
    let key = compute_key_with_rustc(&src, &manifest, &target_dir, &build_env, &vv).unwrap();

    fs::write(deps_dir.join("libext_dep-0123456789abcdef.rlib"), b"ext").unwrap();
    fs::write(
        deps_dir.join("libunrelated_sibling-0123456789abcdef.rlib"),
        b"sib",
    )
    .unwrap();
    fs::write(
        deps_dir.join("libleap_release-0123456789abcdef.rlib"),
        b"cli",
    )
    .unwrap();
    fs::write(
        deps_dir.join("libapi_protocol-0123456789abcdef.rlib"),
        b"proto",
    )
    .unwrap();
    fs::write(
        deps_dir.join("liblocal_leaf-0123456789abcdef.rlib"),
        b"leaf",
    )
    .unwrap();

    let saved = save_with_options(
        &src,
        &manifest,
        &root,
        &target_dir,
        &build_env,
        &cache_env,
        &key,
        true,
        &[],
    )
    .unwrap();
    assert!(saved);

    fs::remove_dir_all(&target_dir).unwrap();
    fs::create_dir_all(&target_dir).unwrap();
    let restored = restore_with_options(
        &src,
        &manifest,
        &root,
        &target_dir,
        &build_env,
        &cache_env,
        true,
        &[],
    )
    .unwrap();
    assert_eq!(restored, CacheLookup::Hit(key));
    let restored_names: Vec<String> = fs::read_dir(&deps_dir)
        .unwrap()
        .filter_map(|e| e.ok().and_then(|d| d.file_name().into_string().ok()))
        .collect();
    assert!(restored_names.iter().any(|n| n.contains("ext_dep")));
    assert!(
        restored_names
            .iter()
            .any(|n| n.contains("unrelated_sibling"))
    );
    assert!(!restored_names.iter().any(|n| n.contains("leap_release")));
    assert!(!restored_names.iter().any(|n| n.contains("api_protocol")));
    assert!(!restored_names.iter().any(|n| n.contains("local_leaf")));
}
