//! Bounded S3/R2 or GitHub draft-release asset external-dependency target cache
//! and intra-job `$RUNNER_TEMP` target reuse for ephemeral `leap-release` builds.
use crate::{
    Environment, Result, clean_environment, direct_storage::sha256_file,
    direct_storage_s3::S3Client, guards, native_target_cache_github::GitHubBuildCacheClient,
    process,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, SystemTime},
};

pub const MAX_NATIVE_TARGET_CACHE_BYTES: u64 = 1024 * 1024 * 1024;
pub const MAX_STAGED_NATIVE_TARGET_CACHE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const KEY_MARKER_FILE: &str = ".native-target-release.key";
const MAX_STAGED_FILES: usize = 120_000;
const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum CacheLookup {
    Unavailable,
    Hit(String),
    Miss(String),
}

fn strip_verbatim(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(rest) = path.to_str().and_then(|s| s.strip_prefix(r"\\?\UNC\")) {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = path.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
            return PathBuf::from(rest);
        }
    }
    path
}

fn safe_env_ident(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn ensure_safe_dir(path: &Path) -> Result<PathBuf> {
    match fs::symlink_metadata(path) {
        Ok(m) if !m.is_dir() || guards::reparse(&m) => {
            return Err("Unsafe native target cache directory");
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(path).map_err(|_| "Cannot create native target cache directory")?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                    .map_err(|_| "Cannot secure native target cache directory")?;
            }
        }
        Err(_) => return Err("Cannot inspect native target cache directory"),
    }
    guards::directory(path)?;
    path.canonicalize()
        .map(strip_verbatim)
        .map_err(|_| "Native target cache directory unavailable")
}

fn shared_runner_cache_root(env: &Environment) -> Result<Option<PathBuf>> {
    let has_runner_arch = env
        .get("RUNNER_OS")
        .is_some_and(|v| safe_env_ident(v.trim()))
        && env
            .get("RUNNER_ARCH")
            .is_some_and(|v| safe_env_ident(v.trim()));
    if !has_runner_arch {
        return Ok(None);
    }
    let Some(raw) = env
        .get("RUNNER_TEMP")
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
    else {
        return Ok(None);
    };
    let runner_path = Path::new(raw);
    let meta =
        fs::symlink_metadata(runner_path).map_err(|_| "Runner temporary directory unavailable")?;
    if !meta.is_dir() || guards::reparse(&meta) {
        return Err("Runner temporary directory unsafe");
    }
    let runner = runner_path
        .canonicalize()
        .map_err(|_| "Runner temporary directory unavailable")?;
    guards::directory(&runner)?;
    Ok(Some(ensure_safe_dir(
        &runner.join("leap-native-release-target"),
    )?))
}

/// Resolves deterministic `$RUNNER_TEMP/leap-native-release-target/<os>-<arch>`
/// when running on a GitHub Actions runner, or `root.join("native-target")`.
pub fn resolve_native_target_dir(root: &Path, env: &Environment) -> Result<PathBuf> {
    if let Some(shared) = shared_runner_cache_root(env)? {
        let leaf = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
        return ensure_safe_dir(&shared.join(leaf));
    }
    ensure_safe_dir(&root.join("native-target"))
}

/// Resolves deterministic `$RUNNER_TEMP/leap-native-release-target/cargo-home`
/// on hosted runners so restored `.fingerprint` dep-info paths match, or
/// `root.join("cargo-home")` elsewhere.
pub fn resolve_native_cargo_home(root: &Path, env: &Environment) -> Result<PathBuf> {
    if let Some(shared) = shared_runner_cache_root(env)? {
        return ensure_safe_dir(&shared.join("cargo-home"));
    }
    ensure_safe_dir(&root.join("cargo-home"))
}

pub(crate) fn append_field(hasher: &mut Sha256, label: &str, bytes: &[u8]) {
    hasher.update(label.as_bytes());
    hasher.update(b":");
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
    hasher.update([0]);
}

fn hash_file_or_absent(hasher: &mut Sha256, label: &str, path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.is_file() || guards::reparse(&meta) || meta.len() > MAX_INPUT_BYTES {
                return Err("Unsafe Cargo manifest for native target cache key");
            }
            let bytes = fs::read(path).map_err(|_| "Unreadable Cargo manifest for cache key")?;
            append_field(hasher, label, b"present");
            append_field(hasher, label, &bytes);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            append_field(hasher, label, b"absent");
        }
        Err(_) => return Err("Cannot inspect Cargo manifest for cache key"),
    }
    Ok(())
}

fn rustc_tool_env(build_env: &Environment) -> Environment {
    let mut env = clean_environment(build_env);
    for key in ["HOME", "CARGO_HOME", "RUSTUP_HOME"] {
        if let Some(value) = build_env.get(key) {
            env.insert(key.into(), value.clone());
        }
    }
    env
}

pub fn read_rustc_vv(root: &Path, build_env: &Environment, args: &[&str]) -> Result<Vec<u8>> {
    let env = rustc_tool_env(build_env);
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let out = process::run(
        Path::new("rustc"),
        &owned,
        root,
        &env,
        Duration::from_secs(30),
        None,
    )
    .map_err(|_| "Unable to query rustc -Vv for native target cache key")?;
    if out.is_empty() {
        return Err("Empty rustc -Vv output");
    }
    Ok(out)
}

fn normalized_src_relative(canon_src: &Path, path: &Path) -> Result<(PathBuf, String)> {
    let canon = fs::canonicalize(path).map_err(|_| "Cannot canonicalize native cache manifest")?;
    let rel = canon
        .strip_prefix(canon_src)
        .map_err(|_| "Manifest escapes source tree")?;
    let label = rel.to_string_lossy().replace('\\', "/");
    Ok((rel.to_path_buf(), label))
}

pub fn compute_key_with_rustc(
    src: &Path,
    manifest: &Path,
    target_dir: &Path,
    build_env: &Environment,
    rustc_vv: &[u8],
) -> Result<String> {
    let mut hasher = Sha256::new();
    append_field(&mut hasher, "schema", b"native-target-cache-v1");
    append_field(&mut hasher, "os", std::env::consts::OS.as_bytes());
    append_field(&mut hasher, "arch", std::env::consts::ARCH.as_bytes());
    append_field(&mut hasher, "profile", b"opt0-cgu256-stripnone");
    let norm_target = strip_verbatim(target_dir.to_path_buf());
    append_field(
        &mut hasher,
        "cargo_target_dir",
        norm_target.to_string_lossy().replace('\\', "/").as_bytes(),
    );
    let norm_home = strip_verbatim(PathBuf::from(
        build_env
            .get("CARGO_HOME")
            .map(String::as_str)
            .unwrap_or(""),
    ));
    append_field(
        &mut hasher,
        "cargo_home",
        norm_home.to_string_lossy().replace('\\', "/").as_bytes(),
    );
    append_field(&mut hasher, "rustc_vv", rustc_vv);

    let canon_src =
        fs::canonicalize(src).map_err(|_| "Cannot resolve source directory for cache key")?;
    let (manifest_rel, manifest_label) = normalized_src_relative(&canon_src, manifest)?;
    let manifest_dir = manifest
        .parent()
        .ok_or("Manifest missing parent directory for native target cache")?;
    let lock_path = manifest_dir.join("Cargo.lock");
    let lock_label = match normalized_src_relative(&canon_src, &lock_path) {
        Ok((_, label)) => label,
        Err(_) => manifest_label.replacen("Cargo.toml", "Cargo.lock", 1),
    };
    hash_file_or_absent(&mut hasher, &manifest_label, manifest)?;
    hash_file_or_absent(&mut hasher, &lock_label, &lock_path)?;

    let mut manifests_to_scan = BTreeSet::new();
    manifests_to_scan.insert(manifest_rel);
    if let Some(group_dir) = manifest_dir.parent()
        && let Ok(canon_group) = fs::canonicalize(group_dir)
        && canon_group.starts_with(&canon_src)
        && canon_group != canon_src
        && let Ok(group_rel) = canon_group.strip_prefix(&canon_src)
    {
        let group_prefix = group_rel.to_string_lossy().replace('\\', "/");
        if let Ok(meta) = fs::symlink_metadata(&canon_group)
            && meta.is_dir()
            && !guards::reparse(&meta)
        {
            let mut names = BTreeSet::new();
            for entry in
                fs::read_dir(&canon_group).map_err(|_| "Cannot inspect sibling manifests")?
            {
                let entry = entry.map_err(|_| "Cannot read sibling manifest entry")?;
                if fs::symlink_metadata(entry.path())
                    .is_ok_and(|m| m.is_dir() && !guards::reparse(&m))
                    && let Some(name) = entry.file_name().to_str()
                {
                    names.insert(name.to_owned());
                }
            }
            for name in names {
                let candidate = canon_group.join(&name).join("Cargo.toml");
                if fs::symlink_metadata(&candidate)
                    .is_ok_and(|m| m.is_file() && !guards::reparse(&m))
                {
                    let label = format!("{group_prefix}/{name}/Cargo.toml");
                    let rel = PathBuf::from(&label);
                    if !manifests_to_scan.contains(&rel) {
                        hash_file_or_absent(&mut hasher, &label, &candidate)?;
                        manifests_to_scan.insert(rel);
                    }
                }
            }
        }
    }
    hash_referenced_local_manifests(&mut hasher, src, &manifests_to_scan)?;
    Ok(format!(
        "native-target-cache/v1/{}-{}/leap-release/{:x}.tar.gz",
        std::env::consts::OS,
        std::env::consts::ARCH,
        hasher.finalize()
    ))
}

/// Discovers relative `path = "..."` crate manifests referenced by bootstrap
/// manifests so cache keys invalidate whenever any local path dependency's
/// `Cargo.toml` changes, without hardcoding private repository paths.
fn hash_referenced_local_manifests(
    hasher: &mut Sha256,
    src: &Path,
    roots: &BTreeSet<PathBuf>,
) -> Result<()> {
    let Ok(canonical_src) = fs::canonicalize(src) else {
        return Ok(());
    };
    let mut visited = BTreeSet::new();
    let mut queue: Vec<PathBuf> = roots.iter().cloned().collect();
    let mut extra_manifests = BTreeSet::new();
    while let Some(rel) = queue.pop() {
        if !visited.insert(rel.clone()) {
            continue;
        }
        let abs = src.join(&rel);
        let Ok(meta) = fs::symlink_metadata(&abs) else {
            continue;
        };
        if !meta.is_file() || guards::reparse(&meta) || meta.len() > MAX_INPUT_BYTES {
            continue;
        }
        let Ok(text) = fs::read_to_string(&abs) else {
            continue;
        };
        let Some(parent) = abs.parent() else {
            continue;
        };
        for dep_rel in extract_toml_path_values(&text) {
            let candidate = parent.join(&dep_rel).join("Cargo.toml");
            let Ok(canon) = fs::canonicalize(&candidate) else {
                continue;
            };
            let Ok(within_src) = canon.strip_prefix(&canonical_src) else {
                continue;
            };
            let norm = within_src.to_path_buf();
            if !roots.contains(&norm) && extra_manifests.insert(norm.clone()) {
                queue.push(norm);
            }
        }
    }
    for rel in extra_manifests {
        let label = rel.to_string_lossy().replace('\\', "/");
        hash_file_or_absent(hasher, &label, &src.join(&rel))?;
    }
    Ok(())
}

fn extract_toml_path_values(content: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for line in content.lines() {
        let trimmed = line.split('#').next().unwrap_or("");
        let bytes = trimmed.as_bytes();
        let mut i = 0;
        while i + 4 < bytes.len() {
            if &bytes[i..i + 4] == b"path"
                && (i == 0
                    || !(bytes[i - 1].is_ascii_alphanumeric()
                        || bytes[i - 1] == b'_'
                        || bytes[i - 1] == b'-'))
            {
                let mut j = i + 4;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'=' {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'"' {
                        j += 1;
                        let start = j;
                        while j < bytes.len() && bytes[j] != b'"' {
                            j += 1;
                        }
                        if j < bytes.len()
                            && let Ok(val) = std::str::from_utf8(&bytes[start..j])
                            && !val.is_empty()
                        {
                            paths.push(val.to_owned());
                        }
                        i = j + 1;
                        continue;
                    }
                }
            }
            i += 1;
        }
    }
    paths
}

pub(crate) enum CacheBackend {
    S3(S3Client),
    GitHub(GitHubBuildCacheClient),
}

pub(crate) enum ResolvedHead {
    S3(String),
    GitHub(crate::native_target_cache_github::GitHubCachedAsset),
}

pub(crate) fn resolve_cache_backend(
    cache_env: &Environment,
    github_api_base: &str,
    github_upload_base: &str,
    allow_loopback_http: bool,
) -> Option<CacheBackend> {
    for var in ["BUILD_CACHE_STORAGE_CONFIG", "STORAGE_CONFIG"] {
        let Some(raw) = cache_env
            .get(var)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Ok(cfg) = crate::json::parse(raw.as_bytes()) else {
            continue;
        };
        if cfg.get("backend").is_none()
            && let Ok(client) = S3Client::from_config(&cfg, allow_loopback_http)
        {
            return Some(CacheBackend::S3(client));
        }
        let mut single_env = cache_env.clone();
        single_env.remove("BUILD_CACHE_STORAGE_CONFIG");
        single_env.insert("STORAGE_CONFIG".into(), raw.to_owned());
        if let Some(client) = GitHubBuildCacheClient::from_env(
            &single_env,
            github_api_base,
            github_upload_base,
            allow_loopback_http,
        ) {
            return Some(CacheBackend::GitHub(client));
        }
    }
    None
}

fn marker_matches(target_dir: &Path, key: &str) -> bool {
    let path = target_dir.join(KEY_MARKER_FILE);
    fs::symlink_metadata(&path).is_ok_and(|m| m.is_file() && !guards::reparse(&m) && m.len() <= 512)
        && fs::read_to_string(&path).is_ok_and(|s| s.trim() == key)
}

pub(crate) fn run_cmd_env(
    cwd: &Path,
    bin: &str,
    args: &[&str],
    env: &Environment,
    secs: u64,
) -> Result<Vec<u8>> {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    process::run(
        Path::new(bin),
        &owned,
        cwd,
        env,
        Duration::from_secs(secs),
        None,
    )
}

fn validate_extracted_tree(
    root: &Path,
    dir: &Path,
    files: &mut usize,
    bytes: &mut u64,
) -> Result<()> {
    for entry in fs::read_dir(dir).map_err(|_| "Cannot inspect extracted native cache")? {
        let path = entry.map_err(|_| "Cannot read extracted entry")?.path();
        let meta = fs::symlink_metadata(&path).map_err(|_| "Unsafe extracted entry")?;
        if guards::reparse(&meta) || (!meta.is_dir() && !meta.is_file()) {
            return Err("Native target cache contains forbidden symlink or special file");
        }
        let rel = path
            .strip_prefix(root)
            .map_err(|_| "Native cache path escape")?;
        let mut comps = rel.components();
        if comps.next().and_then(|c| c.as_os_str().to_str()) != Some("release") {
            return Err("Unexpected top-level path in native target cache");
        }
        if let Some(sub) = comps.next().and_then(|c| c.as_os_str().to_str())
            && !matches!(
                sub,
                "deps" | "build" | ".fingerprint" | "CACHEDIR.TAG" | ".rustc_info.json"
            )
        {
            return Err("Unexpected release subdir in native target cache");
        }
        if meta.is_dir() {
            validate_extracted_tree(root, &path, files, bytes)?;
        } else {
            *files += 1;
            *bytes = bytes.saturating_add(meta.len());
            if *files > MAX_STAGED_FILES || *bytes > MAX_STAGED_NATIVE_TARGET_CACHE_BYTES {
                return Err("Extracted native target cache exceeds size limit");
            }
        }
    }
    Ok(())
}

fn merge_extracted(
    src: &Path,
    dst: &Path,
    only_fp: bool,
    touched: &mut Vec<PathBuf>,
) -> Result<()> {
    let Ok(meta) = fs::symlink_metadata(src) else {
        return Ok(());
    };
    if !meta.is_dir() || guards::reparse(&meta) {
        return Err("Unsafe extracted cache directory");
    }
    fs::create_dir_all(dst).map_err(|_| "Cannot create restored target directory")?;
    for entry in fs::read_dir(src).map_err(|_| "Cannot read extracted cache dir")? {
        let entry = entry.map_err(|_| "Cannot read extracted entry")?;
        let path = entry.path();
        let em = fs::symlink_metadata(&path).map_err(|_| "Extracted entry metadata error")?;
        if guards::reparse(&em) {
            return Err("Extracted cache contains forbidden symlink");
        }
        let name = entry.file_name();
        let is_fp = name == OsStr::new(".fingerprint");
        if em.is_dir() {
            if is_fp && !only_fp {
                continue;
            }
            merge_extracted(
                &path,
                &dst.join(&name),
                if is_fp { false } else { only_fp },
                touched,
            )?;
        } else if em.is_file() && !only_fp {
            let dst_file = dst.join(&name);
            let _ = fs::remove_file(&dst_file);
            if fs::rename(&path, &dst_file).is_err() {
                fs::copy(&path, &dst_file).map_err(|_| "Cannot restore native cache file")?;
            }
            if dst_file
                .components()
                .any(|c| c.as_os_str() == OsStr::new(".fingerprint"))
            {
                touched.push(dst_file);
            }
        }
    }
    Ok(())
}

pub fn restore(
    src: &Path,
    manifest: &Path,
    root: &Path,
    target_dir: &Path,
    build_env: &Environment,
    cache_env: &Environment,
) -> Result<CacheLookup> {
    restore_with_options(
        src,
        manifest,
        root,
        target_dir,
        build_env,
        cache_env,
        false,
        &["+1.95.0"],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn restore_with_options(
    src: &Path,
    manifest: &Path,
    root: &Path,
    target_dir: &Path,
    build_env: &Environment,
    cache_env: &Environment,
    allow_loopback_http: bool,
    cargo_prefix: &[&str],
) -> Result<CacheLookup> {
    restore_with_endpoints(
        src,
        manifest,
        root,
        target_dir,
        build_env,
        cache_env,
        "https://api.github.com",
        "https://uploads.github.com",
        allow_loopback_http,
        cargo_prefix,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn restore_with_endpoints(
    src: &Path,
    manifest: &Path,
    root: &Path,
    target_dir: &Path,
    build_env: &Environment,
    cache_env: &Environment,
    github_api_base: &str,
    github_upload_base: &str,
    allow_loopback_http: bool,
    cargo_prefix: &[&str],
) -> Result<CacheLookup> {
    let Some(backend) = resolve_cache_backend(
        cache_env,
        github_api_base,
        github_upload_base,
        allow_loopback_http,
    ) else {
        return Ok(CacheLookup::Unavailable);
    };
    let mut rustc_args = cargo_prefix.to_vec();
    rustc_args.push("-Vv");
    let vv = read_rustc_vv(src, build_env, &rustc_args)?;
    let key = compute_key_with_rustc(src, manifest, target_dir, build_env, &vv)?;
    if marker_matches(target_dir, &key) && target_dir.join("release").is_dir() {
        return Ok(CacheLookup::Hit(key));
    }
    let work = tempfile::Builder::new()
        .prefix("native-target-restore-")
        .tempdir_in(root)
        .map_err(|_| "Native target cache restore workspace unavailable")?;
    let head = match &backend {
        CacheBackend::S3(s3) => s3
            .head_bounded(cache_env, work.path(), &key, MAX_NATIVE_TARGET_CACHE_BYTES)?
            .map(|(_, sha)| ResolvedHead::S3(sha)),
        CacheBackend::GitHub(gh) => gh
            .head_bounded(cache_env, work.path(), &key, MAX_NATIVE_TARGET_CACHE_BYTES)?
            .map(ResolvedHead::GitHub),
    };
    let Some(head) = head else {
        return Ok(CacheLookup::Miss(key));
    };
    // Materialize crates.io sources before touching restored .fingerprint mtimes.
    let manifest_str = manifest.to_string_lossy().into_owned();
    let mut fetch_args = cargo_prefix.to_vec();
    fetch_args.extend(["fetch", "--locked", "--manifest-path", &manifest_str]);
    let _ = run_cmd_env(src, "cargo", &fetch_args, &rustc_tool_env(build_env), 300);

    let archive = work.path().join("native-target.tar.gz");
    match (&backend, head) {
        (CacheBackend::S3(s3), ResolvedHead::S3(expected_sha)) => {
            s3.get_file_to_path(
                cache_env,
                work.path(),
                &key,
                &archive,
                Some(&expected_sha),
                MAX_NATIVE_TARGET_CACHE_BYTES,
            )?;
        }
        (CacheBackend::GitHub(gh), ResolvedHead::GitHub(asset)) => {
            gh.get_file_to_path(
                cache_env,
                work.path(),
                &asset,
                &archive,
                MAX_NATIVE_TARGET_CACHE_BYTES,
            )?;
        }
        _ => return Err("Native target cache backend mismatch"),
    }
    let tree = work.path().join("tree");
    fs::create_dir(&tree).map_err(|_| "Cannot create extraction staging directory")?;
    let tar_env = clean_environment(cache_env);
    run_cmd_env(
        work.path(),
        "tar",
        &["-xzf", "native-target.tar.gz", "-C", "tree"],
        &tar_env,
        300,
    )
    .map_err(|_| "Native target cache extraction failed")?;
    let mut extracted_files = 0usize;
    let mut extracted_bytes = 0u64;
    validate_extracted_tree(&tree, &tree, &mut extracted_files, &mut extracted_bytes)?;

    let src_release = tree.join("release");
    if src_release.is_dir() {
        let dst_release = target_dir.join("release");
        merge_extracted(&src_release, &dst_release, false, &mut Vec::new())?;
        let mut fp_files = Vec::new();
        merge_extracted(&src_release, &dst_release, true, &mut fp_files)?;
        let now = SystemTime::now();
        for fp in fp_files {
            if let Ok(file) = fs::OpenOptions::new().write(true).open(&fp) {
                let _ = file.set_modified(now);
            }
        }
    }
    fs::write(target_dir.join(KEY_MARKER_FILE), format!("{key}\n"))
        .map_err(|_| "Cannot write native target cache marker")?;
    Ok(CacheLookup::Hit(key))
}

fn discover_local_idents(
    src: &Path,
    manifest: &Path,
    build_env: &Environment,
    cargo_prefix: &[&str],
) -> Result<BTreeSet<String>> {
    const MAX_LOCAL_MANIFESTS: usize = 256;
    let canon_src = strip_verbatim(
        fs::canonicalize(src).map_err(|_| "Cannot resolve source directory for cache save")?,
    );
    let canon_root = strip_verbatim(
        fs::canonicalize(manifest).map_err(|_| "Cannot resolve manifest for cache save")?,
    );
    if !canon_root.starts_with(&canon_src) {
        return Err("Manifest escapes source tree");
    }
    let tool_env = rustc_tool_env(build_env);
    let mut visited = BTreeSet::new();
    let mut queue = vec![canon_root.clone()];
    let mut idents = BTreeSet::new();

    while let Some(current) = queue.pop() {
        if !visited.insert(current.clone()) {
            continue;
        }
        if visited.len() > MAX_LOCAL_MANIFESTS {
            return Err("Too many local manifests during native target cache save");
        }
        let mut cmd = Command::new("cargo");
        cmd.current_dir(&canon_src).env_clear().envs(&tool_env);
        cmd.args(cargo_prefix)
            .args([
                "metadata",
                "--format-version",
                "1",
                "--offline",
                "--no-deps",
                "--manifest-path",
            ])
            .arg(&current);
        let output = cmd.output().map_err(|_| "Failed to run cargo metadata")?;
        if !output.status.success() {
            return Err("cargo metadata failed during native target cache save");
        }
        let parsed: Value =
            serde_json::from_slice(&output.stdout).map_err(|_| "Invalid cargo metadata JSON")?;
        let Some(packages) = parsed["packages"].as_array() else {
            continue;
        };
        let local_pkgs: Vec<&Value> = packages.iter().filter(|p| p["source"].is_null()).collect();
        let exact: Vec<&Value> = local_pkgs
            .iter()
            .copied()
            .filter(|p| {
                p["manifest_path"]
                    .as_str()
                    .and_then(|s| fs::canonicalize(s).ok())
                    .map(strip_verbatim)
                    .is_some_and(|m| m == current)
            })
            .collect();
        let selected = if !exact.is_empty() {
            exact
        } else if current == canon_root {
            local_pkgs
        } else {
            Vec::new()
        };
        for pkg in selected {
            if let Some(name) = pkg["name"].as_str() {
                idents.insert(name.replace('-', "_"));
            }
            if let Some(targets) = pkg["targets"].as_array() {
                for target in targets {
                    if let Some(name) = target["name"].as_str() {
                        idents.insert(name.replace('-', "_"));
                    }
                }
            }
            if let Some(deps) = pkg["dependencies"].as_array() {
                for dep in deps {
                    let Some(dep_path) = dep["path"].as_str() else {
                        continue;
                    };
                    let candidate = Path::new(dep_path).join("Cargo.toml");
                    let Ok(meta) = fs::symlink_metadata(&candidate) else {
                        continue;
                    };
                    if !meta.is_file() || guards::reparse(&meta) {
                        continue;
                    }
                    if let Ok(raw_dep) = fs::canonicalize(&candidate) {
                        let canon_dep = strip_verbatim(raw_dep);
                        if canon_dep.starts_with(&canon_src) && !visited.contains(&canon_dep) {
                            queue.push(canon_dep);
                        }
                    }
                }
            }
        }
    }
    Ok(idents)
}

fn is_local_entry(name: &str, local_idents: &BTreeSet<String>) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    let norm = stem.replace('-', "_");
    let base = if norm.len() > 17
        && norm.as_bytes()[norm.len() - 17] == b'_'
        && norm[norm.len() - 16..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        &norm[..norm.len() - 17]
    } else {
        norm.as_str()
    };
    local_idents.contains(base)
        || base
            .strip_prefix("lib")
            .is_some_and(|r| local_idents.contains(r))
}

fn copy_filtered_tree(src: &Path, dst: &Path, files: &mut usize, bytes: &mut u64) -> Result<()> {
    copy_filtered_tree_with_limit(src, dst, files, bytes, MAX_STAGED_NATIVE_TARGET_CACHE_BYTES)
}

fn copy_filtered_tree_with_limit(
    src: &Path,
    dst: &Path,
    files: &mut usize,
    bytes: &mut u64,
    max_bytes: u64,
) -> Result<()> {
    let meta = fs::symlink_metadata(src).map_err(|_| "Cannot inspect staged artifact")?;
    if guards::reparse(&meta) {
        return Ok(());
    }
    if meta.is_file() {
        if src.extension().is_some_and(|ext| ext == "ilk") {
            return Ok(());
        }
        *files += 1;
        *bytes = bytes.saturating_add(meta.len());
        if *files > MAX_STAGED_FILES || *bytes > max_bytes {
            return Err("Staged native target cache exceeds size limit");
        }
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|_| "Cannot create staged cache parent")?;
        }
        if fs::hard_link(src, dst).is_err() {
            fs::copy(src, dst).map_err(|_| "Cannot copy staged cache file")?;
        }
    } else if meta.is_dir() {
        fs::create_dir_all(dst).map_err(|_| "Cannot create staged cache directory")?;
        for entry in fs::read_dir(src).map_err(|_| "Cannot read target directory")? {
            let entry = entry.map_err(|_| "Cannot read target entry")?;
            copy_filtered_tree_with_limit(
                &entry.path(),
                &dst.join(entry.file_name()),
                files,
                bytes,
                max_bytes,
            )?;
        }
    }
    Ok(())
}

pub fn save(
    src: &Path,
    manifest: &Path,
    root: &Path,
    target_dir: &Path,
    build_env: &Environment,
    cache_env: &Environment,
    key: &str,
) -> Result<bool> {
    save_with_options(
        src,
        manifest,
        root,
        target_dir,
        build_env,
        cache_env,
        key,
        false,
        &["+1.95.0"],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn save_with_options(
    src: &Path,
    manifest: &Path,
    root: &Path,
    target_dir: &Path,
    build_env: &Environment,
    cache_env: &Environment,
    key: &str,
    allow_loopback_http: bool,
    cargo_prefix: &[&str],
) -> Result<bool> {
    save_with_endpoints(
        src,
        manifest,
        root,
        target_dir,
        build_env,
        cache_env,
        key,
        "https://api.github.com",
        "https://uploads.github.com",
        allow_loopback_http,
        cargo_prefix,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn save_with_endpoints(
    src: &Path,
    manifest: &Path,
    root: &Path,
    target_dir: &Path,
    build_env: &Environment,
    cache_env: &Environment,
    key: &str,
    github_api_base: &str,
    github_upload_base: &str,
    allow_loopback_http: bool,
    cargo_prefix: &[&str],
) -> Result<bool> {
    let Some(backend) = resolve_cache_backend(
        cache_env,
        github_api_base,
        github_upload_base,
        allow_loopback_http,
    ) else {
        return Ok(false);
    };
    if marker_matches(target_dir, key) {
        return Ok(false);
    }
    let release_dir = target_dir.join("release");
    if !release_dir.is_dir() {
        return Ok(false);
    }
    let local_idents = discover_local_idents(src, manifest, build_env, cargo_prefix)?;
    let work = tempfile::Builder::new()
        .prefix("native-target-save-")
        .tempdir_in(root)
        .map_err(|_| "Native target cache save workspace unavailable")?;
    let staged = work.path().join("tree/release");
    fs::create_dir_all(&staged).map_err(|_| "Cannot create native cache staging root")?;
    let mut files = 0usize;
    let mut bytes = 0u64;
    for sub in ["deps", "build", ".fingerprint"] {
        let sub_dir = release_dir.join(sub);
        if !fs::symlink_metadata(&sub_dir).is_ok_and(|m| m.is_dir() && !guards::reparse(&m)) {
            continue;
        }
        let dst_sub = staged.join(sub);
        fs::create_dir_all(&dst_sub).map_err(|_| "Cannot create native cache staged subdir")?;
        for entry in fs::read_dir(&sub_dir).map_err(|_| "Cannot scan target release subdir")? {
            let entry = entry.map_err(|_| "Cannot inspect target release entry")?;
            let fname = entry.file_name();
            if fname
                .to_str()
                .is_some_and(|s| !is_local_entry(s, &local_idents))
            {
                copy_filtered_tree(&entry.path(), &dst_sub.join(&fname), &mut files, &mut bytes)?;
            }
        }
    }
    if files == 0 {
        return Ok(false);
    }
    if let Ok(mut f) = fs::File::create(staged.join("CACHEDIR.TAG")) {
        let _ = f.write_all(b"Signature: 8a477f597d28d172789f06886806bc55\n");
    }
    let archive = work.path().join("native-target.tar.gz");
    let tar_env = clean_environment(cache_env);
    run_cmd_env(
        work.path(),
        "tar",
        &["-czf", "native-target.tar.gz", "-C", "tree", "."],
        &tar_env,
        300,
    )
    .map_err(|_| "Native target cache compression failed")?;
    sha256_file(&archive, MAX_NATIVE_TARGET_CACHE_BYTES)?;
    match &backend {
        CacheBackend::S3(s3) => {
            s3.put_file_immutable(
                cache_env,
                work.path(),
                key,
                &archive,
                "application/gzip",
                MAX_NATIVE_TARGET_CACHE_BYTES,
            )?;
        }
        CacheBackend::GitHub(gh) => {
            gh.put_file_immutable(
                cache_env,
                work.path(),
                key,
                &archive,
                MAX_NATIVE_TARGET_CACHE_BYTES,
            )?;
        }
    }
    fs::write(target_dir.join(KEY_MARKER_FILE), format!("{key}\n"))
        .map_err(|_| "Cannot write native target cache marker")?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_filtered_tree_enforces_staged_limit_and_skips_ilk() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let dst = dir.path().join("dst");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.rlib"), [1u8; 8]).unwrap();
        fs::write(src.join("ignored.ilk"), [2u8; 64]).unwrap();

        let (mut files, mut bytes) = (0usize, 0u64);
        copy_filtered_tree_with_limit(&src, &dst, &mut files, &mut bytes, 8).unwrap();
        assert_eq!((files, bytes), (1, 8));
        assert!(dst.join("a.rlib").is_file());
        assert!(!dst.join("ignored.ilk").exists());

        let dst_over = dir.path().join("dst-over");
        let (mut files_over, mut bytes_over) = (0usize, 0u64);
        let err =
            copy_filtered_tree_with_limit(&src, &dst_over, &mut files_over, &mut bytes_over, 7)
                .unwrap_err();
        assert_eq!(err, "Staged native target cache exceeds size limit");
    }
}
