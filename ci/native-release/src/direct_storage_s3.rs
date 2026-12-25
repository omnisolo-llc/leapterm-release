//! SigV4 S3/R2 private-storage client for direct encrypted diagnostic retention.
//! Wire-compatible with the private release S3 storage backend.
use crate::{
    Environment, Result,
    direct_storage::{
        CurlResponse, MAX_DIAGNOSTICS, curl_request, curl_request_to_file, key_parts, sha256_file,
        sha256_hex, single_header, valid_hex64,
    },
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let (mut ipad, mut opad) = ([0x36u8; 64], [0x5cu8; 64]);
    for ((pad_in, pad_out), byte) in ipad.iter_mut().zip(opad.iter_mut()).zip(block) {
        *pad_in ^= byte;
        *pad_out ^= byte;
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

fn format_amz_timestamps(epoch_secs: u64) -> (String, String) {
    let days = (epoch_secs / 86400) as i64;
    let rem = epoch_secs % 86400;
    let (hour, min, sec) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{min:02}{sec:02}Z");
    (date_stamp, amz_date)
}

fn percent_encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for b in segment.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn valid_bucket_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (3..=63).contains(&bytes.len())
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && !name.contains("..")
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
}

fn parse_endpoint(raw: &str, allow_loopback_http: bool) -> Result<(String, String)> {
    let trimmed = raw.trim_end_matches('/');
    let rest = if let Some(rest) = trimmed.strip_prefix("https://") {
        rest
    } else if allow_loopback_http && trimmed.starts_with("http://127.0.0.1:") {
        trimmed.strip_prefix("http://").unwrap_or("")
    } else {
        return Err("Private storage endpoint must use HTTPS");
    };
    if rest.is_empty()
        || rest.contains(['/', '?', '#', '@', '\\'])
        || rest.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("Invalid private storage endpoint");
    }
    Ok((trimmed.to_owned(), rest.to_owned()))
}

pub(crate) struct S3Client {
    endpoint: String,
    host: String,
    region: String,
    private_bucket: String,
    access_key_id: String,
    secret_access_key: String,
}

impl S3Client {
    pub(crate) fn from_config(config: &Value, allow_loopback_http: bool) -> Result<Self> {
        let obj = config
            .as_object()
            .ok_or("Invalid S3 storage configuration")?;
        let allowed = [
            "S3_ENDPOINT",
            "S3_REGION",
            "S3_BUCKET",
            "S3_PRIVATE_BUCKET",
            "S3_ACCESS_KEY_ID",
            "S3_SECRET_ACCESS_KEY",
            "PUBLIC_DOWNLOAD_BASE",
            "PRIVATE_BUCKET_POLICY_REVIEWED",
        ];
        if obj.keys().any(|k| !allowed.contains(&k.as_str()))
            || obj
                .get("PRIVATE_BUCKET_POLICY_REVIEWED")
                .and_then(Value::as_bool)
                != Some(true)
        {
            return Err("Invalid S3 storage policy configuration");
        }
        let get_str = |key: &str| -> Result<String> {
            let v = obj
                .get(key)
                .and_then(Value::as_str)
                .ok_or("Missing S3 storage configuration field")?;
            if v.is_empty()
                || v.len() > 8192
                || v.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err("Invalid S3 storage configuration field");
            }
            Ok(v.to_owned())
        };
        let (endpoint, host) = parse_endpoint(&get_str("S3_ENDPOINT")?, allow_loopback_http)?;
        let private_bucket = get_str("S3_PRIVATE_BUCKET")?;
        let public_bucket = obj
            .get("S3_BUCKET")
            .map(|_| get_str("S3_BUCKET"))
            .transpose()?;
        if !valid_bucket_name(&private_bucket)
            || public_bucket
                .as_ref()
                .is_some_and(|b| !valid_bucket_name(b) || b == &private_bucket)
        {
            return Err("Invalid S3 bucket configuration");
        }
        let region = get_str("S3_REGION")?;
        if region.len() > 64
            || !region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("Invalid S3 region");
        }
        let has_public_base = obj.contains_key("PUBLIC_DOWNLOAD_BASE");
        if public_bucket.is_some() != has_public_base {
            return Err("Incomplete S3 public bucket configuration");
        }
        if has_public_base && !get_str("PUBLIC_DOWNLOAD_BASE")?.starts_with("https://") {
            return Err("Invalid PUBLIC_DOWNLOAD_BASE");
        }
        Ok(Self {
            endpoint,
            host,
            region,
            private_bucket,
            access_key_id: get_str("S3_ACCESS_KEY_ID")?,
            secret_access_key: get_str("S3_SECRET_ACCESS_KEY")?,
        })
    }

    fn canonical_uri_and_url(&self, key: &str) -> Result<(String, String)> {
        let parts = key_parts(key)?;
        let mut uri = format!("/{}", percent_encode_segment(&self.private_bucket));
        for part in parts {
            uri.push('/');
            uri.push_str(&percent_encode_segment(part));
        }
        Ok((uri.clone(), format!("{}{uri}", self.endpoint)))
    }

    fn sign(
        &self,
        method: &str,
        canonical_uri: &str,
        extra: &BTreeMap<String, String>,
        payload_sha256: &str,
    ) -> Result<BTreeMap<String, String>> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "System clock unavailable")?
            .as_secs();
        let (date_stamp, amz_date) = format_amz_timestamps(now);
        let mut signed_map = BTreeMap::from([
            ("host".into(), self.host.clone()),
            ("x-amz-content-sha256".into(), payload_sha256.to_owned()),
            ("x-amz-date".into(), amz_date.clone()),
        ]);
        for (k, v) in extra {
            let lk = k.to_ascii_lowercase();
            if matches!(
                lk.as_str(),
                "authorization" | "x-amz-date" | "x-amz-security-token"
            ) {
                return Err("Forbidden SigV4 caller header");
            }
            signed_map.insert(lk, v.trim().to_owned());
        }
        let mut canonical_headers = String::new();
        let mut signed_names = Vec::with_capacity(signed_map.len());
        for (k, v) in &signed_map {
            canonical_headers.push_str(&format!("{k}:{v}\n"));
            signed_names.push(k.as_str());
        }
        let signed_headers = signed_names.join(";");
        let canonical_request = format!(
            "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_sha256}"
        );
        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );
        let k_date = hmac_sha256(
            format!("AWS4{}", self.secret_access_key).as_bytes(),
            date_stamp.as_bytes(),
        );
        let k_region = hmac_sha256(&k_date, self.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let sig_hex: String = hmac_sha256(&k_signing, string_to_sign.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut out: BTreeMap<String, String> = signed_map
            .into_iter()
            .filter(|(k, _)| k != "host")
            .collect();
        out.insert(
            "authorization".into(),
            format!(
                "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={sig_hex}",
                self.access_key_id
            ),
        );
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn send(
        &self,
        env: &Environment,
        work: &Path,
        method: &str,
        key: &str,
        extra: &BTreeMap<String, String>,
        upload_file: Option<&Path>,
        payload_sha256: &str,
        max_body: usize,
    ) -> Result<CurlResponse> {
        self.send_with_output(
            env,
            work,
            method,
            key,
            extra,
            upload_file,
            payload_sha256,
            None,
            max_body as u64,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn send_with_output(
        &self,
        env: &Environment,
        work: &Path,
        method: &str,
        key: &str,
        extra: &BTreeMap<String, String>,
        upload_file: Option<&Path>,
        payload_sha256: &str,
        output_file: Option<&Path>,
        max_body: u64,
    ) -> Result<CurlResponse> {
        let (uri, url) = self.canonical_uri_and_url(key)?;
        for attempt in 0..3u64 {
            let headers = self.sign(method, &uri, extra, payload_sha256)?;
            let outcome = if let Some(dest) = output_file {
                curl_request_to_file(env, work, method, &url, &headers, dest, max_body)
            } else {
                curl_request(
                    env,
                    work,
                    method,
                    &url,
                    &headers,
                    upload_file,
                    None,
                    usize::try_from(max_body).map_err(|_| "Private S3 response bound invalid")?,
                )
            };
            match outcome {
                Ok(resp) => {
                    if (resp.status >= 500 || resp.status == 429) && attempt < 2 {
                        std::thread::sleep(Duration::from_millis(150 * (attempt + 1)));
                        continue;
                    }
                    if (300..400).contains(&resp.status) {
                        return Err("Unexpected redirect from S3 storage");
                    }
                    return Ok(resp);
                }
                Err(_) if attempt < 2 => {
                    std::thread::sleep(Duration::from_millis(150 * (attempt + 1)))
                }
                Err(err) => return Err(err),
            }
        }
        Err("Private S3 storage request failed")
    }

    fn parse_meta(headers: &BTreeMap<String, Vec<String>>) -> Result<(u64, String)> {
        Self::parse_meta_bounded(headers, MAX_DIAGNOSTICS)
    }

    fn parse_meta_bounded(
        headers: &BTreeMap<String, Vec<String>>,
        max_bytes: u64,
    ) -> Result<(u64, String)> {
        let len_str = single_header(headers, "content-length")?;
        if len_str.is_empty() || !len_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err("Invalid S3 content-length header");
        }
        let len = len_str
            .parse::<u64>()
            .map_err(|_| "Invalid S3 content-length header")?;
        let hash = single_header(headers, "x-amz-meta-sha256")?;
        if len > max_bytes || !valid_hex64(hash) {
            return Err("Invalid S3 object metadata");
        }
        Ok((len, hash.to_owned()))
    }

    pub(crate) fn head(
        &self,
        env: &Environment,
        work: &Path,
        key: &str,
    ) -> Result<Option<(u64, String)>> {
        self.head_bounded(env, work, key, MAX_DIAGNOSTICS)
    }

    pub(crate) fn head_bounded(
        &self,
        env: &Environment,
        work: &Path,
        key: &str,
        max_bytes: u64,
    ) -> Result<Option<(u64, String)>> {
        let empty = sha256_hex(&[]);
        let resp = self.send(env, work, "HEAD", key, &BTreeMap::new(), None, &empty, 4096)?;
        if resp.status == 404 {
            return Ok(None);
        }
        if resp.status != 200 {
            return Err("Private S3 HEAD failed");
        }
        Ok(Some(Self::parse_meta_bounded(&resp.headers, max_bytes)?))
    }

    pub(crate) fn get_bytes(
        &self,
        env: &Environment,
        work: &Path,
        key: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>> {
        let empty = sha256_hex(&[]);
        let resp = self.send(
            env,
            work,
            "GET",
            key,
            &BTreeMap::new(),
            None,
            &empty,
            max_bytes,
        )?;
        if resp.status != 200 {
            return Err("Private S3 GET failed");
        }
        let (len, expected_hash) = Self::parse_meta(&resp.headers)?;
        if resp.body.len() as u64 != len
            || resp.body.len() > max_bytes
            || sha256_hex(&resp.body) != expected_hash
        {
            return Err("Private S3 object verification failed");
        }
        Ok(resp.body)
    }

    pub(crate) fn get_file_to_path(
        &self,
        env: &Environment,
        work: &Path,
        key: &str,
        dest: &Path,
        expected_sha256: Option<&str>,
        max_bytes: u64,
    ) -> Result<(u64, String)> {
        let empty = sha256_hex(&[]);
        let resp = self.send_with_output(
            env,
            work,
            "GET",
            key,
            &BTreeMap::new(),
            None,
            &empty,
            Some(dest),
            max_bytes,
        )?;
        if resp.status != 200 {
            let _ = std::fs::remove_file(dest);
            return Err("Private S3 GET failed");
        }
        let Ok((len, meta_hash)) = Self::parse_meta_bounded(&resp.headers, max_bytes) else {
            let _ = std::fs::remove_file(dest);
            return Err("Invalid S3 object metadata");
        };
        if expected_sha256.is_some_and(|want| want != meta_hash) {
            let _ = std::fs::remove_file(dest);
            return Err("Private S3 object verification failed");
        }
        let Ok((actual_hash, actual_len)) = sha256_file(dest, max_bytes) else {
            let _ = std::fs::remove_file(dest);
            return Err("Private S3 object verification failed");
        };
        if actual_len != len || actual_hash != meta_hash {
            let _ = std::fs::remove_file(dest);
            return Err("Private S3 object verification failed");
        }
        Ok((actual_len, actual_hash))
    }

    pub(crate) fn put_immutable(
        &self,
        env: &Environment,
        work: &Path,
        key: &str,
        path: &Path,
        content_type: &str,
    ) -> Result<String> {
        let (hash, size) = sha256_file(path, MAX_DIAGNOSTICS)?;
        if let Some((existing_len, existing_hash)) = self.head(env, work, key)? {
            if existing_len != size || existing_hash != hash {
                return Err("Conflicting immutable S3 object exists");
            }
            let body = self.get_bytes(env, work, key, size as usize)?;
            if body.len() as u64 != size || sha256_hex(&body) != hash {
                return Err("Immutable S3 readback mismatch");
            }
            return Ok(hash);
        }
        let extra = BTreeMap::from([
            ("cache-control".into(), "no-store".into()),
            ("content-length".into(), size.to_string()),
            ("content-type".into(), content_type.into()),
            ("if-none-match".into(), "*".into()),
            ("x-amz-meta-sha256".into(), hash.clone()),
        ]);
        let resp = self.send(env, work, "PUT", key, &extra, Some(path), &hash, 65536)?;
        if !((200..300).contains(&resp.status) || resp.status == 412) {
            return Err("Private S3 PUT failed");
        }
        let Some((head_len, head_hash)) = self.head(env, work, key)? else {
            return Err("Private S3 upload missing on readback");
        };
        if head_len != size || head_hash != hash {
            return Err("Private S3 upload metadata mismatch");
        }
        let body = self.get_bytes(env, work, key, size as usize)?;
        if body.len() as u64 != size || sha256_hex(&body) != hash {
            return Err("Private S3 upload readback mismatch");
        }
        Ok(hash)
    }

    pub(crate) fn put_file_immutable(
        &self,
        env: &Environment,
        work: &Path,
        key: &str,
        path: &Path,
        content_type: &str,
        max_bytes: u64,
    ) -> Result<String> {
        let (hash, size) = sha256_file(path, max_bytes)?;
        if let Some((existing_len, existing_hash)) = self.head_bounded(env, work, key, max_bytes)? {
            if existing_len != size || existing_hash != hash {
                return Err("Conflicting immutable S3 object exists");
            }
            let readback = tempfile::NamedTempFile::new_in(work)
                .map_err(|_| "Private S3 readback scratch unavailable")?;
            let (rb_len, rb_hash) =
                self.get_file_to_path(env, work, key, readback.path(), Some(&hash), max_bytes)?;
            if rb_len != size || rb_hash != hash {
                return Err("Immutable S3 readback mismatch");
            }
            return Ok(hash);
        }
        let extra = BTreeMap::from([
            ("cache-control".into(), "no-store".into()),
            ("content-length".into(), size.to_string()),
            ("content-type".into(), content_type.into()),
            ("if-none-match".into(), "*".into()),
            ("x-amz-meta-sha256".into(), hash.clone()),
        ]);
        let resp = self.send(env, work, "PUT", key, &extra, Some(path), &hash, 65536)?;
        if !((200..300).contains(&resp.status) || resp.status == 412) {
            return Err("Private S3 PUT failed");
        }
        let Some((head_len, head_hash)) = self.head_bounded(env, work, key, max_bytes)? else {
            return Err("Private S3 upload missing on readback");
        };
        if head_len != size || head_hash != hash {
            return Err("Private S3 upload metadata mismatch");
        }
        let readback = tempfile::NamedTempFile::new_in(work)
            .map_err(|_| "Private S3 readback scratch unavailable")?;
        let (rb_len, rb_hash) =
            self.get_file_to_path(env, work, key, readback.path(), Some(&hash), max_bytes)?;
        if rb_len != size || rb_hash != hash {
            return Err("Private S3 upload readback mismatch");
        }
        Ok(hash)
    }
}
