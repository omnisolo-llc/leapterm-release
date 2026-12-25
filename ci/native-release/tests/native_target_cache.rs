use leap_release_launcher::{
    Environment,
    native_target_cache::{
        CacheLookup, KEY_MARKER_FILE, MAX_NATIVE_TARGET_CACHE_BYTES, compute_key_with_rustc,
        read_rustc_vv, resolve_native_cargo_home, resolve_native_target_dir, restore_with_options,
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
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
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
        assert!(MAX_NATIVE_TARGET_CACHE_BYTES == 512 * 1024 * 1024);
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
