//! Direct private-storage retention for encrypted `diagnostics.sealed` payloads.
//! Wire-compatible with both S3/R2 SigV4 and GitHub private draft-release
//! storage without cloning private source or compiling the private release CLI.
use crate::{
    Environment, Result, clean_environment, direct_storage_github, direct_storage_s3, guards,
    process,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const MAX_DIAGNOSTICS: u64 = 32 * 1024 * 1024;
const MAX_RECEIPT: usize = 64 * 1024;

pub fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(crate) fn sha256_file(path: &Path, max: u64) -> Result<(String, u64)> {
    let mut file = guards::open_regular(path, max)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|_| "Retained file unreadable")?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or("Retained file exceeds bound")?;
        if total > max {
            return Err("Retained file exceeds bound");
        }
        hasher.update(&buf[..n]);
    }
    Ok((format!("{:x}", hasher.finalize()), total))
}

/// Compact sorted-key JSON with ASCII escapes matching the private release core.
pub fn canonical_json(value: &Value, max_bytes: usize) -> Result<Vec<u8>> {
    fn quoted(text: &str, out: &mut Vec<u8>) -> Result<()> {
        let encoded = serde_json::to_string(text).map_err(|_| "Canonical JSON encoding failed")?;
        for c in encoded.chars() {
            if c.is_ascii() {
                out.push(c as u8);
            } else {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.extend_from_slice(format!("\\u{unit:04x}").as_bytes());
                }
            }
        }
        Ok(())
    }
    fn encode(value: &Value, out: &mut Vec<u8>, max: usize, depth: usize) -> Result<()> {
        if depth > 128 || out.len() > max {
            return Err("Canonical JSON exceeds bound");
        }
        match value {
            Value::Object(map) => {
                out.push(b'{');
                let sorted: BTreeMap<_, _> = map.iter().collect();
                for (i, (k, v)) in sorted.into_iter().enumerate() {
                    if i != 0 {
                        out.push(b',');
                    }
                    quoted(k, out)?;
                    out.push(b':');
                    encode(v, out, max, depth + 1)?;
                }
                out.push(b'}');
            }
            Value::Array(items) => {
                out.push(b'[');
                for (i, item) in items.iter().enumerate() {
                    if i != 0 {
                        out.push(b',');
                    }
                    encode(item, out, max, depth + 1)?;
                }
                out.push(b']');
            }
            Value::String(s) => quoted(s, out)?,
            _ => out.extend_from_slice(
                serde_json::to_string(value)
                    .map_err(|_| "Canonical JSON encoding failed")?
                    .as_bytes(),
            ),
        }
        if out.len() > max {
            return Err("Canonical JSON exceeds bound");
        }
        Ok(())
    }
    let mut out = Vec::new();
    encode(value, &mut out, max_bytes, 0)?;
    Ok(out)
}

pub(crate) fn valid_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn key_parts(key: &str) -> Result<Vec<&str>> {
    if key.len() > 1024 || key.contains(['\\', '?', '#']) || key.chars().any(char::is_control) {
        return Err("Invalid private storage object key");
    }
    let parts: Vec<_> = key.split('/').collect();
    if parts.is_empty() || parts.iter().any(|p| matches!(*p, "" | "." | "..")) {
        return Err("Invalid private storage object key");
    }
    Ok(parts)
}

pub(crate) struct CurlResponse {
    pub(crate) status: u16,
    pub(crate) headers: BTreeMap<String, Vec<String>>,
    pub(crate) body: Vec<u8>,
}

fn curl_escape(value: &str) -> Result<String> {
    if value.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err("Unsafe HTTP header value");
    }
    Ok(value.replace('\\', "\\\\").replace('"', "\\\""))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn curl_request(
    env: &Environment,
    work: &Path,
    method: &str,
    url: &str,
    headers: &BTreeMap<String, String>,
    upload_file: Option<&Path>,
    post_file: Option<&Path>,
    max_body: usize,
) -> Result<CurlResponse> {
    curl_request_inner(
        env,
        work,
        method,
        url,
        headers,
        upload_file,
        post_file,
        None,
        max_body as u64,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn curl_request_to_file(
    env: &Environment,
    work: &Path,
    method: &str,
    url: &str,
    headers: &BTreeMap<String, String>,
    output_file: &Path,
    max_body: u64,
) -> Result<CurlResponse> {
    curl_request_inner(
        env,
        work,
        method,
        url,
        headers,
        None,
        None,
        Some(output_file),
        max_body,
    )
}

#[allow(clippy::too_many_arguments)]
fn curl_request_inner(
    env: &Environment,
    work: &Path,
    method: &str,
    url: &str,
    headers: &BTreeMap<String, String>,
    upload_file: Option<&Path>,
    post_file: Option<&Path>,
    output_file: Option<&Path>,
    max_body: u64,
) -> Result<CurlResponse> {
    let cfg_file =
        tempfile::NamedTempFile::new_in(work).map_err(|_| "HTTP transport scratch unavailable")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(cfg_file.path(), fs::Permissions::from_mode(0o600));
    }
    let mut cfg = String::new();
    for (name, value) in headers {
        let escaped = curl_escape(&format!("{name}: {value}"))?;
        cfg.push_str(&format!("header = \"{escaped}\"\n"));
    }
    if upload_file.is_some() || post_file.is_some() {
        cfg.push_str("header = \"Expect:\"\n");
    }
    fs::write(cfg_file.path(), cfg.as_bytes()).map_err(|_| "HTTP config write failed")?;

    let hdr_file =
        tempfile::NamedTempFile::new_in(work).map_err(|_| "HTTP header capture unavailable")?;
    let body_file =
        tempfile::NamedTempFile::new_in(work).map_err(|_| "HTTP body capture unavailable")?;
    let large_transfer = max_body > MAX_DIAGNOSTICS
        || upload_file
            .and_then(|p| fs::metadata(p).ok())
            .is_some_and(|m| m.len() > MAX_DIAGNOSTICS);
    let max_time_arg = if large_transfer { "240" } else { "120" };
    let process_timeout = Duration::from_secs(if large_transfer { 270 } else { 150 });

    let mut args = vec![
        "-sS".into(),
        "--noproxy".into(),
        "*".into(),
        "--max-redirs".into(),
        "0".into(),
        "--connect-timeout".into(),
        "15".into(),
        "--max-time".into(),
        max_time_arg.into(),
        "-K".into(),
        cfg_file.path().to_string_lossy().into_owned(),
        "-D".into(),
        hdr_file.path().to_string_lossy().into_owned(),
        "-o".into(),
        body_file.path().to_string_lossy().into_owned(),
        "-w".into(),
        "%{http_code}".into(),
    ];
    if method == "HEAD" {
        args.push("-I".into());
    } else {
        args.extend(["-X".into(), method.into()]);
    }
    if let Some(path) = upload_file {
        args.extend(["--upload-file".into(), path.to_string_lossy().into_owned()]);
    }
    if let Some(path) = post_file {
        args.extend([
            "--data-binary".into(),
            format!("@{}", path.to_string_lossy()),
        ]);
    }
    args.push(url.into());

    let safe = clean_environment(env);
    let out = process::run(Path::new("curl"), &args, work, &safe, process_timeout, None)
        .map_err(|_| "Private storage HTTP request failed")?;
    let status = std::str::from_utf8(&out)
        .map_err(|_| "Invalid HTTP status output")?
        .trim()
        .parse::<u16>()
        .map_err(|_| "Invalid HTTP status code")?;

    let raw_headers =
        fs::read_to_string(hdr_file.path()).map_err(|_| "HTTP response headers unreadable")?;
    let mut parsed_headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in raw_headers.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() || trimmed.starts_with("HTTP/") {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            parsed_headers
                .entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_owned());
        }
    }
    let meta = fs::metadata(body_file.path()).map_err(|_| "HTTP response body unreadable")?;
    if meta.len() > max_body {
        return Err("Private storage response exceeds bound");
    }
    let body = if let Some(dest) = output_file {
        if let Some(parent) = dest.parent()
            && !parent.exists()
        {
            return Err("Private storage output directory unavailable");
        }
        if status == 200 {
            let mut src_file =
                fs::File::open(body_file.path()).map_err(|_| "HTTP response body unreadable")?;
            let mut dst_file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(dest)
                .map_err(|_| "Private storage output write failed")?;
            std::io::copy(&mut src_file, &mut dst_file)
                .map_err(|_| "Private storage output write failed")?;
            dst_file
                .sync_all()
                .map_err(|_| "Private storage output sync failed")?;
        }
        Vec::new()
    } else {
        fs::read(body_file.path()).map_err(|_| "HTTP response body unreadable")?
    };
    Ok(CurlResponse {
        status,
        headers: parsed_headers,
        body,
    })
}

pub(crate) fn single_header<'a>(
    headers: &'a BTreeMap<String, Vec<String>>,
    name: &str,
) -> Result<&'a str> {
    let values = headers
        .get(name)
        .ok_or("Missing required storage metadata header")?;
    if values.len() != 1 {
        return Err("Ambiguous storage metadata header");
    }
    Ok(values[0].as_str())
}

fn check_base64_bounds(val: &Value, min: usize, max: usize) -> Result<()> {
    let text = val
        .as_str()
        .ok_or("Invalid encrypted diagnostic envelope field")?;
    if text.len() > max.saturating_mul(2).saturating_add(8) {
        return Err("Encrypted diagnostic envelope field exceeds bound");
    }
    let decoded = STANDARD
        .decode(text)
        .map_err(|_| "Invalid encrypted diagnostic base64")?;
    if decoded.len() < min || decoded.len() > max || STANDARD.encode(&decoded) != text {
        return Err("Non-canonical encrypted diagnostic envelope field");
    }
    Ok(())
}

pub fn inspect_diagnostics_envelope(file: &mut fs::File, size: u64) -> Result<()> {
    if size == 0 || size > MAX_DIAGNOSTICS {
        return Err("Encrypted diagnostic size out of bounds");
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|_| "Encrypted diagnostic unreadable")?;
    let mut raw = Vec::new();
    std::io::Read::by_ref(file)
        .take(MAX_DIAGNOSTICS + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "Encrypted diagnostic unreadable")?;
    if raw.len() as u64 != size {
        return Err("Encrypted diagnostic changed during inspection");
    }
    let envelope = crate::json::parse(&raw)?;
    let fields = envelope
        .as_object()
        .ok_or("Encrypted diagnostic envelope must be an object")?;
    if fields.len() != 5
        || envelope["version"] != 1
        || !["version", "key", "iv", "tag", "data"]
            .iter()
            .all(|k| fields.contains_key(*k))
    {
        return Err("Encrypted diagnostic envelope schema invalid");
    }
    check_base64_bounds(&envelope["key"], 384, 2048)?;
    check_base64_bounds(&envelope["iv"], 12, 12)?;
    check_base64_bounds(&envelope["tag"], 16, 16)?;
    check_base64_bounds(&envelope["data"], 1, MAX_DIAGNOSTICS as usize)?;
    Ok(())
}

pub fn immutable_lifetime(
    template: Value,
    existing: Option<&Value>,
    now: u64,
    days: u64,
) -> Result<Value> {
    let expected = template
        .as_object()
        .ok_or("Invalid retention receipt template")?;
    if now == 0
        || ![1, 7].contains(&days)
        || expected.contains_key("retained_at_epoch")
        || expected.contains_key("expires_at_epoch")
    {
        return Err("Invalid retention lifetime parameters");
    }
    let duration = days
        .checked_mul(86400)
        .ok_or("Retention duration overflow")?;
    if let Some(existing) = existing {
        let fields = existing
            .as_object()
            .ok_or("Existing retention receipt invalid")?;
        let retained = existing["retained_at_epoch"]
            .as_u64()
            .ok_or("Existing receipt missing retained_at_epoch")?;
        let expires = existing["expires_at_epoch"]
            .as_u64()
            .ok_or("Existing receipt missing expires_at_epoch")?;
        if fields.len() != expected.len() + 2
            || expected.iter().any(|(k, v)| fields.get(k) != Some(v))
            || retained == 0
            || retained > now
            || retained.checked_add(duration) != Some(expires)
            || expires <= now
        {
            return Err("Existing retention receipt conflict or expired");
        }
        return Ok(existing.clone());
    }
    let mut out = template;
    out["retained_at_epoch"] = now.into();
    out["expires_at_epoch"] = now
        .checked_add(duration)
        .ok_or("Retention expiry overflow")?
        .into();
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub fn retain_diagnostics_with_endpoints(
    env: &Environment,
    runner: &Path,
    sealed_path: &Path,
    identity: &Value,
    pipeline_kind: &str,
    job_scope: &str,
    storage_config_raw: &str,
    github_api_base: &str,
    github_upload_base: &str,
    allow_loopback_http: bool,
) -> Result<Value> {
    if !["application", "agent", "nightly-ci"].contains(&pipeline_kind) {
        return Err("Unsupported diagnostic retention pipeline kind");
    }
    if job_scope.is_empty()
        || job_scope.len() > 64
        || !job_scope.as_bytes()[0].is_ascii_lowercase()
        || !job_scope
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err("Invalid private diagnostic retention scope");
    }
    let mut file = guards::open_regular(sealed_path, MAX_DIAGNOSTICS)?;
    let before = file
        .metadata()
        .map_err(|_| "Encrypted diagnostic metadata unavailable")?;
    inspect_diagnostics_envelope(&mut file, before.len())?;
    let work = tempfile::Builder::new()
        .prefix("direct-retain-diag-")
        .tempdir_in(runner)
        .map_err(|_| "Direct retention workspace unavailable")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(work.path(), fs::Permissions::from_mode(0o700));
    }
    let frozen_path = work.path().join("payload.sealed");
    let mut frozen = crate::launch::private_file(&frozen_path, b"")?;
    file.seek(SeekFrom::Start(0))
        .map_err(|_| "Encrypted diagnostic rewind failed")?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut size = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|_| "Encrypted diagnostic read failed")?;
        if n == 0 {
            break;
        }
        size = size
            .checked_add(n as u64)
            .ok_or("Encrypted diagnostic size overflow")?;
        if size > MAX_DIAGNOSTICS {
            return Err("Encrypted diagnostic exceeds bound");
        }
        hasher.update(&buf[..n]);
        frozen
            .write_all(&buf[..n])
            .map_err(|_| "Encrypted diagnostic snapshot write failed")?;
    }
    frozen
        .sync_all()
        .map_err(|_| "Encrypted diagnostic snapshot sync failed")?;
    drop(frozen);
    guards::unchanged(&file, sealed_path)?;
    if size != before.len()
        || !guards::same(
            &before,
            &file
                .metadata()
                .map_err(|_| "Encrypted diagnostic metadata unavailable")?,
        )
    {
        return Err("Encrypted diagnostic changed during snapshot");
    }

    let hash = format!("{:x}", hasher.finalize());
    let builder_sha = identity["builder_sha"]
        .as_str()
        .ok_or("Missing builder_sha in identity")?;
    let source_sha = identity["source_sha"]
        .as_str()
        .ok_or("Missing source_sha in identity")?;
    let run_id = identity["run_id"]
        .as_str()
        .ok_or("Missing run_id in identity")?;
    let attempt = identity["attempt"]
        .as_str()
        .ok_or("Missing attempt in identity")?;
    let prefix =
        format!("retained/diagnostics/{builder_sha}/{source_sha}/{run_id}/{attempt}/{job_scope}");
    let payload_key = format!("{prefix}/{hash}.sealed");
    let receipt_key = format!("{prefix}/{hash}.json");
    let scope_key = format!("{prefix}/scope.json");
    let retained_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "System clock unavailable")?
        .as_secs();
    let template = json!({
        "schema": 1, "purpose": "private-build-artifact-retention", "identity": identity,
        "pipeline_kind": pipeline_kind, "kind": "diagnostics", "scope": job_scope,
        "payload": {"key": payload_key, "sha256": hash, "size": size}, "content": Value::Null, "retention_days": 1,
    });
    let config = crate::json::parse(storage_config_raw.as_bytes())?;
    let storage_kind = if pipeline_kind == "nightly-ci" {
        "application"
    } else {
        pipeline_kind
    };
    let receipt_path = work.path().join("receipt.json");
    let scope_path = work.path().join("scope.json");

    let store_all = |existing: Option<Value>,
                     put: &dyn Fn(&str, &Path, &str) -> Result<String>|
     -> Result<()> {
        let receipt = immutable_lifetime(template.clone(), existing.as_ref(), retained_at, 1)?;
        let receipt_bytes = canonical_json(&receipt, MAX_RECEIPT)?;
        let receipt_hash = sha256_hex(&receipt_bytes);
        crate::launch::private_file(&receipt_path, &receipt_bytes)?;
        if put(&payload_key, &frozen_path, "application/octet-stream")? != hash {
            return Err("Private diagnostic payload hash mismatch");
        }
        if put(&receipt_key, &receipt_path, "application/json")? != receipt_hash {
            return Err("Private diagnostic receipt hash mismatch");
        }
        let reference = json!({
            "schema": 1, "purpose": "native-encrypted-diagnostic-reference", "identity": identity,
            "pipeline_kind": pipeline_kind, "kind": "diagnostics", "scope": job_scope,
            "receipt": {"key": receipt_key, "bytes": receipt_bytes.len() as u64, "sha256": receipt_hash},
        });
        let scope_bytes = canonical_json(&reference, MAX_RECEIPT)?;
        let scope_hash = sha256_hex(&scope_bytes);
        crate::launch::private_file(&scope_path, &scope_bytes)?;
        if put(&scope_key, &scope_path, "application/json")? != scope_hash {
            return Err("Private diagnostic scope reference hash mismatch");
        }
        Ok(())
    };

    if config.get("backend").is_some() {
        let gh = direct_storage_github::GitHubAssetClient::from_config(
            &config,
            identity,
            storage_kind,
            github_api_base,
            github_upload_base,
            allow_loopback_http,
        )?;
        let existing = gh
            .head_and_get_if_present(env, work.path(), &receipt_key, MAX_RECEIPT)?
            .map(|raw| crate::json::parse(&raw))
            .transpose()?;
        store_all(existing, &|k, p, ct| {
            gh.put_immutable(env, work.path(), k, p, ct)
        })?;
    } else {
        let s3 = direct_storage_s3::S3Client::from_config(&config, allow_loopback_http)?;
        let existing = if s3.head(env, work.path(), &receipt_key)?.is_some() {
            Some(crate::json::parse(&s3.get_bytes(
                env,
                work.path(),
                &receipt_key,
                MAX_RECEIPT,
            )?)?)
        } else {
            None
        };
        store_all(existing, &|k, p, ct| {
            s3.put_immutable(env, work.path(), k, p, ct)
        })?;
    }
    Ok(
        json!({"kind": "diagnostics", "scope": job_scope, "receipt_key": receipt_key, "sha256": hash, "size": size}),
    )
}

pub fn retain_diagnostics(
    env: &Environment,
    runner: &Path,
    sealed_path: &Path,
    identity: &Value,
    pipeline_kind: &str,
    job_scope: &str,
    storage_config_raw: &str,
) -> Result<Value> {
    retain_diagnostics_with_endpoints(
        env,
        runner,
        sealed_path,
        identity,
        pipeline_kind,
        job_scope,
        storage_config_raw,
        "https://api.github.com",
        "https://uploads.github.com",
        false,
    )
}
