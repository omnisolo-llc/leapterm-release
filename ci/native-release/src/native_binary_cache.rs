//! Bounded private cache for the verified `leap-release` bootstrap executable
//! keyed by `(os, arch, profile, source_sha, rustc -Vv)`.
//!
//! Eliminates redundant ~42s workspace recompilation of `tools/release-*` across
//! ~60 parallel `source_ci_gate` shards and intra-job `prebuild-nightly-ci-bins`
//! once `resolve-nightly-source` has compiled `leap-release` for `source_sha`.
use crate::{
    Environment, Result, clean_environment,
    direct_storage::sha256_file,
    guards,
    native_target_cache::{
        CacheBackend, CacheLookup, ResolvedHead, append_field, read_rustc_vv,
        resolve_cache_backend, run_cmd_env,
    },
};
use sha2::{Digest, Sha256};
use std::{fs, path::Path};

pub const MAX_NATIVE_BINARY_CACHE_BYTES: u64 = 512 * 1024 * 1024;
pub const BINARY_KEY_MARKER_FILE: &str = ".native-binary-release.key";

pub fn compute_key_with_rustc(source_sha: &str, rustc_vv: &[u8]) -> Result<String> {
    if source_sha.len() != 40
        || !source_sha
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err("Invalid source SHA for native binary cache key");
    }
    let mut hasher = Sha256::new();
    append_field(&mut hasher, "schema", b"native-binary-cache-v1");
    append_field(&mut hasher, "os", std::env::consts::OS.as_bytes());
    append_field(&mut hasher, "arch", std::env::consts::ARCH.as_bytes());
    append_field(&mut hasher, "profile", b"opt0-cgu256-stripnone");
    append_field(&mut hasher, "source_sha", source_sha.as_bytes());
    append_field(&mut hasher, "rustc_vv", rustc_vv);
    Ok(format!(
        "native-binary-cache/v1/{}-{}/leap-release/{:x}.tar.gz",
        std::env::consts::OS,
        std::env::consts::ARCH,
        hasher.finalize()
    ))
}

fn local_binary_matches(target_dir: &Path, binary: &Path, expected_key: &str) -> bool {
    let marker = target_dir.join(BINARY_KEY_MARKER_FILE);
    if !fs::symlink_metadata(&marker)
        .is_ok_and(|m| m.is_file() && !guards::reparse(&m) && m.len() <= 512)
    {
        return false;
    }
    let Ok(raw) = fs::read_to_string(&marker) else {
        return false;
    };
    let mut lines = raw.lines();
    let Some(saved_key) = lines.next().map(str::trim) else {
        return false;
    };
    let Some(saved_sha) = lines.next().map(str::trim) else {
        return false;
    };
    if saved_key != expected_key || saved_sha.len() != 64 {
        return false;
    }
    if !fs::symlink_metadata(binary).is_ok_and(|m| m.is_file() && !guards::reparse(&m)) {
        return false;
    }
    sha256_file(binary, MAX_NATIVE_BINARY_CACHE_BYTES)
        .is_ok_and(|(actual, _)| actual.eq_ignore_ascii_case(saved_sha))
}

fn write_local_marker(target_dir: &Path, key: &str, binary_sha256: &str) -> Result<()> {
    fs::write(
        target_dir.join(BINARY_KEY_MARKER_FILE),
        format!("{key}\n{binary_sha256}\n"),
    )
    .map_err(|_| "Cannot write native binary cache marker")
}

pub fn restore(
    src: &Path,
    root: &Path,
    target_dir: &Path,
    binary: &Path,
    source_sha: &str,
    build_env: &Environment,
    cache_env: &Environment,
) -> Result<CacheLookup> {
    restore_with_endpoints(
        src,
        root,
        target_dir,
        binary,
        source_sha,
        build_env,
        cache_env,
        "https://api.github.com",
        "https://uploads.github.com",
        false,
        &["+1.95.0"],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn restore_with_endpoints(
    src: &Path,
    root: &Path,
    target_dir: &Path,
    binary: &Path,
    source_sha: &str,
    build_env: &Environment,
    cache_env: &Environment,
    github_api_base: &str,
    github_upload_base: &str,
    allow_loopback_http: bool,
    cargo_prefix: &[&str],
) -> Result<CacheLookup> {
    let mut rustc_args = cargo_prefix.to_vec();
    rustc_args.push("-Vv");
    let vv = read_rustc_vv(src, build_env, &rustc_args)?;
    let key = compute_key_with_rustc(source_sha, &vv)?;
    if local_binary_matches(target_dir, binary, &key) {
        return Ok(CacheLookup::Hit(key));
    }
    let Some(backend) = resolve_cache_backend(
        cache_env,
        github_api_base,
        github_upload_base,
        allow_loopback_http,
    ) else {
        return Ok(CacheLookup::Unavailable);
    };
    let work = tempfile::Builder::new()
        .prefix("native-binary-restore-")
        .tempdir_in(root)
        .map_err(|_| "Native binary cache restore workspace unavailable")?;
    let head = match &backend {
        CacheBackend::S3(s3) => s3
            .head_bounded(cache_env, work.path(), &key, MAX_NATIVE_BINARY_CACHE_BYTES)?
            .map(|(_, sha)| ResolvedHead::S3(sha)),
        CacheBackend::GitHub(gh) => gh
            .head_bounded(cache_env, work.path(), &key, MAX_NATIVE_BINARY_CACHE_BYTES)?
            .map(ResolvedHead::GitHub),
    };
    let Some(head) = head else {
        return Ok(CacheLookup::Miss(key));
    };
    let archive = work.path().join("native-binary.tar.gz");
    match (&backend, head) {
        (CacheBackend::S3(s3), ResolvedHead::S3(expected_sha)) => {
            s3.get_file_to_path(
                cache_env,
                work.path(),
                &key,
                &archive,
                Some(&expected_sha),
                MAX_NATIVE_BINARY_CACHE_BYTES,
            )?;
        }
        (CacheBackend::GitHub(gh), ResolvedHead::GitHub(asset)) => {
            gh.get_file_to_path(
                cache_env,
                work.path(),
                &asset,
                &archive,
                MAX_NATIVE_BINARY_CACHE_BYTES,
            )?;
        }
        _ => return Err("Native binary cache backend mismatch"),
    }
    let tree = work.path().join("tree");
    fs::create_dir(&tree).map_err(|_| "Cannot create binary extraction staging directory")?;
    let tar_env = clean_environment(cache_env);
    run_cmd_env(
        work.path(),
        "tar",
        &["-xzf", "native-binary.tar.gz", "-C", "tree"],
        &tar_env,
        120,
    )
    .map_err(|_| "Native binary cache extraction failed")?;
    let expected_name = binary
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("Invalid native binary filename")?;
    let mut entries = Vec::new();
    for entry in fs::read_dir(&tree).map_err(|_| "Cannot inspect extracted native binary")? {
        let entry = entry.map_err(|_| "Cannot read extracted native binary entry")?;
        entries.push(entry.path());
    }
    if entries.len() != 1 || entries[0].file_name().and_then(|n| n.to_str()) != Some(expected_name)
    {
        return Err("Unexpected contents in native binary cache archive");
    }
    let extracted = &entries[0];
    let meta = fs::symlink_metadata(extracted).map_err(|_| "Unsafe extracted native binary")?;
    if !meta.is_file()
        || guards::reparse(&meta)
        || meta.len() == 0
        || meta.len() > MAX_NATIVE_BINARY_CACHE_BYTES
    {
        return Err("Invalid extracted native binary");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(extracted, fs::Permissions::from_mode(0o755))
            .map_err(|_| "Cannot mark restored native binary executable")?;
    }
    if let Some(parent) = binary.parent() {
        fs::create_dir_all(parent).map_err(|_| "Cannot create native binary target directory")?;
    }
    let _ = fs::remove_file(binary);
    if fs::rename(extracted, binary).is_err() {
        fs::copy(extracted, binary).map_err(|_| "Cannot install restored native binary")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(binary, fs::Permissions::from_mode(0o755));
        }
    }
    let (binary_sha, _) = sha256_file(binary, MAX_NATIVE_BINARY_CACHE_BYTES)?;
    write_local_marker(target_dir, &key, &binary_sha)?;
    Ok(CacheLookup::Hit(key))
}

pub fn save(
    root: &Path,
    target_dir: &Path,
    binary: &Path,
    cache_env: &Environment,
    key: &str,
) -> Result<bool> {
    save_with_endpoints(
        root,
        target_dir,
        binary,
        cache_env,
        key,
        "https://api.github.com",
        "https://uploads.github.com",
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn save_with_endpoints(
    root: &Path,
    target_dir: &Path,
    binary: &Path,
    cache_env: &Environment,
    key: &str,
    github_api_base: &str,
    github_upload_base: &str,
    allow_loopback_http: bool,
) -> Result<bool> {
    if !fs::symlink_metadata(binary).is_ok_and(|m| m.is_file() && !guards::reparse(&m)) {
        return Ok(false);
    }
    let (binary_sha, _) = sha256_file(binary, MAX_NATIVE_BINARY_CACHE_BYTES)?;
    if local_binary_matches(target_dir, binary, key) {
        return Ok(false);
    }
    let Some(backend) = resolve_cache_backend(
        cache_env,
        github_api_base,
        github_upload_base,
        allow_loopback_http,
    ) else {
        write_local_marker(target_dir, key, &binary_sha)?;
        return Ok(false);
    };
    let work = tempfile::Builder::new()
        .prefix("native-binary-save-")
        .tempdir_in(root)
        .map_err(|_| "Native binary cache save workspace unavailable")?;
    let bin_name = binary
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("Invalid native binary filename")?;
    let bin_parent = binary.parent().ok_or("Invalid native binary parent")?;
    let archive = work.path().join("native-binary.tar.gz");
    let tar_env = clean_environment(cache_env);
    run_cmd_env(
        work.path(),
        "tar",
        &[
            "-czf",
            "native-binary.tar.gz",
            "-C",
            &bin_parent.to_string_lossy(),
            bin_name,
        ],
        &tar_env,
        180,
    )
    .map_err(|_| "Native binary cache compression failed")?;
    sha256_file(&archive, MAX_NATIVE_BINARY_CACHE_BYTES)?;
    match &backend {
        CacheBackend::S3(s3) => {
            s3.put_file_immutable(
                cache_env,
                work.path(),
                key,
                &archive,
                "application/gzip",
                MAX_NATIVE_BINARY_CACHE_BYTES,
            )?;
        }
        CacheBackend::GitHub(gh) => {
            gh.put_file_immutable(
                cache_env,
                work.path(),
                key,
                &archive,
                MAX_NATIVE_BINARY_CACHE_BYTES,
            )?;
        }
    }
    write_local_marker(target_dir, key, &binary_sha)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_key_validates_source_sha_and_is_deterministic() {
        let sha = "a".repeat(40);
        let k1 = compute_key_with_rustc(&sha, b"rustc 1.95.0").unwrap();
        let k2 = compute_key_with_rustc(&sha, b"rustc 1.95.0").unwrap();
        assert_eq!(k1, k2);
        assert!(k1.starts_with("native-binary-cache/v1/"));
        let k3 = compute_key_with_rustc(&"b".repeat(40), b"rustc 1.95.0").unwrap();
        assert_ne!(k1, k3);
        assert!(compute_key_with_rustc("short", b"rustc 1.95.0").is_err());
    }

    #[test]
    fn local_binary_marker_verifies_sha256_and_rejects_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let release = target.join("release");
        fs::create_dir_all(&release).unwrap();
        let bin = release.join("leap-release");
        fs::write(&bin, b"#!/bin/sh\necho ok\n").unwrap();
        let key = compute_key_with_rustc(&"a".repeat(40), b"rustc 1.95.0").unwrap();
        let (sha, _) = sha256_file(&bin, MAX_NATIVE_BINARY_CACHE_BYTES).unwrap();
        write_local_marker(&target, &key, &sha).unwrap();
        assert!(local_binary_matches(&target, &bin, &key));
        fs::write(&bin, b"tampered").unwrap();
        assert!(!local_binary_matches(&target, &bin, &key));
    }
}
