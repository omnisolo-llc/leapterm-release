//! GitHub private draft-release asset storage client for direct encrypted
//! diagnostic retention. Wire-compatible with the private release store backend.
use crate::{
    Environment, Result,
    direct_storage::{
        MAX_DIAGNOSTICS, curl_request, key_parts, sha256_file, sha256_hex, single_header,
        valid_hex64,
    },
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    time::Duration,
};

const MAX_METADATA: usize = 16 * 1024 * 1024;
const GITHUB_BACKEND: &str = "github-release-assets";
const GITHUB_API_VERSION: &str = "2022-11-28";

pub(crate) struct GitHubAssetClient {
    source_repo: String,
    kind: String,
    token: String,
    identity: Value,
    api_base: String,
    upload_base: String,
    allow_loopback_http: bool,
}

impl GitHubAssetClient {
    pub(crate) fn from_config(
        config: &Value,
        identity: &Value,
        storage_kind: &str,
        api_base: &str,
        upload_base: &str,
        allow_loopback_http: bool,
    ) -> Result<Self> {
        let obj = config
            .as_object()
            .ok_or("Invalid GitHub storage configuration")?;
        if config["backend"] != GITHUB_BACKEND
            || config["kind"] != storage_kind
            || !["backend", "kind", "token"]
                .iter()
                .all(|k| obj.contains_key(*k))
            || obj
                .keys()
                .any(|k| !["backend", "kind", "token", "identity"].contains(&k.as_str()))
            || config
                .get("identity")
                .is_some_and(|configured| configured != identity)
        {
            return Err("Invalid GitHub storage binding");
        }
        let token = config["token"]
            .as_str()
            .filter(|v| !v.is_empty() && v.len() <= 8192 && v.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or("Invalid GitHub storage token")?;
        let source_repo = identity["source_repository"]
            .as_str()
            .filter(|v| crate::input::valid_repo_slug(v))
            .ok_or("Invalid source repository identity")?;
        Ok(Self {
            source_repo: source_repo.to_owned(),
            kind: storage_kind.to_owned(),
            token: token.to_owned(),
            identity: identity.clone(),
            api_base: api_base.trim_end_matches('/').to_owned(),
            upload_base: upload_base.trim_end_matches('/').to_owned(),
            allow_loopback_http,
        })
    }

    fn candidate_tag(&self) -> String {
        format!(
            "ci-stage/{}-{}-{}",
            self.kind,
            self.identity["run_id"].as_str().unwrap_or(""),
            self.identity["attempt"].as_str().unwrap_or("")
        )
    }

    fn marker(&self) -> Value {
        json!({"schema": 1, "purpose": "private-stage-handoff", "kind": self.kind, "identity": self.identity})
    }

    fn object_name(key: &str) -> Result<String> {
        key_parts(key)?;
        Ok(format!("object-{}.bin", sha256_hex(key.as_bytes())))
    }

    fn auth_headers(&self, accept: &str) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("Authorization".into(), format!("Bearer {}", self.token)),
            ("User-Agent".into(), "leapterm-private-stage-store".into()),
            ("X-GitHub-Api-Version".into(), GITHUB_API_VERSION.into()),
            ("Accept".into(), accept.into()),
        ])
    }

    fn get_json(&self, env: &Environment, work: &Path, path: &str) -> Result<(u16, Value)> {
        let url = format!("{}/repos/{}{path}", self.api_base, self.source_repo);
        let headers = self.auth_headers("application/vnd.github+json");
        let mut last_err = "GitHub storage metadata request failed";
        for attempt in 0..5u64 {
            let backoff_ms = if self.is_live_github() {
                500u64.saturating_mul(1u64 << attempt.min(3))
            } else {
                150 * (attempt + 1)
            };
            let resp =
                match curl_request(env, work, "GET", &url, &headers, None, None, MAX_METADATA) {
                    Ok(resp) => resp,
                    Err(err) => {
                        last_err = err;
                        if attempt < 4 {
                            std::thread::sleep(Duration::from_millis(backoff_ms));
                            continue;
                        }
                        return Err(last_err);
                    }
                };
            if matches!(resp.status, 429 | 500 | 502 | 503 | 504) && attempt < 4 {
                std::thread::sleep(Duration::from_millis(backoff_ms));
                continue;
            }
            if (300..400).contains(&resp.status) {
                return Err("Unexpected redirect from GitHub storage API");
            }
            let val = if resp.body.is_empty() {
                Value::Null
            } else {
                crate::json::parse(&resp.body)?
            };
            return Ok((resp.status, val));
        }
        Err(last_err)
    }

    fn require_private(&self, env: &Environment, work: &Path) -> Result<()> {
        let (status, val) = self.get_json(env, work, "")?;
        if status != 200
            || val["full_name"].as_str() != Some(self.source_repo.as_str())
            || val["private"] != Value::Bool(true)
        {
            return Err("Private storage repository verification failed");
        }
        Ok(())
    }

    fn validate_release(&self, val: &Value) -> Result<u64> {
        let id = val["id"]
            .as_u64()
            .filter(|v| *v > 0)
            .ok_or("Invalid candidate draft release")?;
        let body = val["body"]
            .as_str()
            .filter(|v| v.len() <= 4096)
            .ok_or("Invalid candidate draft body")?;
        if val["draft"] != Value::Bool(true)
            || val["prerelease"] != Value::Bool(true)
            || val["tag_name"].as_str() != Some(self.candidate_tag().as_str())
            || val["target_commitish"] != self.identity["source_sha"]
            || crate::json::parse(body.as_bytes())? != self.marker()
        {
            return Err("Candidate draft identity mismatch");
        }
        Ok(id)
    }

    fn list_matching_releases(&self, env: &Environment, work: &Path) -> Result<Vec<u64>> {
        self.require_private(env, work)?;
        let tag = self.candidate_tag();
        crate::release_pages::matching_ids(
            |page| {
                let (status, val) =
                    self.get_json(env, work, &format!("/releases?per_page=100&page={page}"))?;
                if status != 200 {
                    return Err("Failed listing private candidate releases");
                }
                Ok(val)
            },
            |row| {
                (row["tag_name"].as_str() == Some(tag.as_str()))
                    .then(|| self.validate_release(row))
                    .transpose()
            },
        )
    }

    fn is_live_github(&self) -> bool {
        !self.allow_loopback_http && self.api_base.starts_with("https://api.github.com")
    }

    fn find_release(&self, env: &Environment, work: &Path) -> Result<Option<u64>> {
        let attempts = if self.is_live_github() { 6 } else { 2 };
        for attempt in 0..attempts {
            let candidates = self.list_matching_releases(env, work)?;
            match candidates.as_slice() {
                [] => return Ok(None),
                [id] => return Ok(Some(*id)),
                _ if attempt + 1 < attempts => {
                    std::thread::sleep(Duration::from_millis(250));
                }
                _ => return Err("Duplicate private candidate draft releases"),
            }
        }
        Err("Duplicate private candidate draft releases")
    }

    fn delete_empty_duplicate_draft(
        &self,
        env: &Environment,
        work: &Path,
        release_id: u64,
    ) -> Result<()> {
        let (status, val) = self.get_json(env, work, &format!("/releases/{release_id}"))?;
        if status == 404 {
            return Ok(());
        }
        if status != 200 || self.validate_release(&val)? != release_id {
            return Err("Duplicate draft verification failed");
        }
        if val["assets"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
        {
            return Err("Duplicate private candidate draft release is non-empty");
        }
        let (asset_status, asset_val) = self.get_json(
            env,
            work,
            &format!("/releases/{release_id}/assets?per_page=100&page=1"),
        )?;
        if asset_status == 404 {
            return Ok(());
        }
        if asset_status != 200 || asset_val.as_array().is_none_or(|rows| !rows.is_empty()) {
            return Err("Duplicate private candidate draft release is non-empty");
        }
        let url = format!(
            "{}/repos/{}/releases/{release_id}",
            self.api_base, self.source_repo
        );
        let headers = self.auth_headers("application/vnd.github+json");
        let resp = curl_request(
            env,
            work,
            "DELETE",
            &url,
            &headers,
            None,
            None,
            MAX_METADATA,
        )?;
        if !matches!(resp.status, 204 | 404) {
            return Err("Failed cleaning duplicate empty draft release");
        }
        Ok(())
    }

    fn reconcile_release(&self, env: &Environment, work: &Path) -> Result<u64> {
        for attempt in 0..5 {
            let unique: BTreeSet<u64> = self
                .list_matching_releases(env, work)?
                .into_iter()
                .collect();
            let Some(&winner) = unique.iter().next() else {
                if attempt + 1 < 5 {
                    std::thread::sleep(Duration::from_millis(250));
                    continue;
                }
                return Err("Created candidate draft release missing on readback");
            };
            if unique.len() == 1 {
                return Ok(winner);
            }
            for &dup in unique.iter().skip(1) {
                self.delete_empty_duplicate_draft(env, work, dup)?;
            }
            if self.list_matching_releases(env, work)?.as_slice() == [winner] {
                return Ok(winner);
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        Err("Could not reconcile private candidate draft release")
    }

    fn ensure_release(&self, env: &Environment, work: &Path) -> Result<u64> {
        if let Some(id) = self.find_release(env, work)? {
            return Ok(id);
        }
        let body_bytes = serde_json::to_vec(&json!({
            "tag_name": self.candidate_tag(),
            "target_commitish": self.identity["source_sha"],
            "draft": true,
            "prerelease": true,
            "name": "Private pipeline candidate",
            "body": serde_json::to_string(&self.marker()).map_err(|_| "Marker encode failed")?,
        }))
        .map_err(|_| "Release create encode failed")?;
        let payload_file = tempfile::NamedTempFile::new_in(work)
            .map_err(|_| "Release create scratch unavailable")?;
        fs::write(payload_file.path(), &body_bytes).map_err(|_| "Release create write failed")?;
        let mut headers = self.auth_headers("application/vnd.github+json");
        headers.insert("Content-Type".into(), "application/json".into());
        let url = format!("{}/repos/{}/releases", self.api_base, self.source_repo);
        let _ = curl_request(
            env,
            work,
            "POST",
            &url,
            &headers,
            None,
            Some(payload_file.path()),
            MAX_METADATA,
        );
        self.reconcile_release(env, work)
    }

    fn parse_asset(row: &Value) -> Result<(u64, String, u64, String)> {
        let id = row["id"]
            .as_u64()
            .filter(|v| *v > 0)
            .ok_or("Invalid asset id")?;
        let name = row["name"]
            .as_str()
            .filter(|v| !v.is_empty())
            .ok_or("Invalid asset name")?;
        let size = row["size"]
            .as_u64()
            .filter(|v| *v > 0 && *v <= MAX_DIAGNOSTICS)
            .ok_or("Invalid asset size")?;
        if row["state"].as_str() != Some("uploaded") {
            return Err("Asset is not uploaded");
        }
        let label = row["label"]
            .as_str()
            .ok_or("Missing asset integrity label")?;
        let parts: Vec<_> = label.split(':').collect();
        if parts.len() != 3
            || parts[0] != "v1"
            || !valid_hex64(parts[1])
            || parts[2] != size.to_string()
        {
            return Err("Invalid asset integrity label");
        }
        Ok((id, name.to_owned(), size, parts[1].to_owned()))
    }

    fn find_asset(
        &self,
        env: &Environment,
        work: &Path,
        release_id: u64,
        key: &str,
        wait_for_upload: bool,
    ) -> Result<Option<(u64, u64, String)>> {
        let target = Self::object_name(key)?;
        let attempts = if !wait_for_upload {
            1
        } else if self.is_live_github() {
            12
        } else {
            3
        };
        'retry: for attempt in 0..attempts {
            for page in 1..=11 {
                let (status, val) = self.get_json(
                    env,
                    work,
                    &format!("/releases/{release_id}/assets?per_page=100&page={page}"),
                )?;
                if status != 200 {
                    if attempt + 1 < attempts && matches!(status, 404 | 429 | 500 | 502 | 503 | 504)
                    {
                        std::thread::sleep(Duration::from_millis(300));
                        continue 'retry;
                    }
                    return Err("Failed listing private candidate assets");
                }
                let rows = val
                    .as_array()
                    .filter(|r| r.len() <= 100)
                    .ok_or("Invalid private asset list")?;
                for row in rows {
                    if row["name"].as_str() == Some(target.as_str()) {
                        if row["state"].as_str() == Some("starter") && attempt + 1 < attempts {
                            std::thread::sleep(Duration::from_millis(300));
                            continue 'retry;
                        }
                        let (id, _, size, sha) = Self::parse_asset(row)?;
                        return Ok(Some((id, size, sha)));
                    }
                }
                if rows.len() < 100 {
                    if wait_for_upload && attempt + 1 < attempts {
                        std::thread::sleep(Duration::from_millis(300));
                        continue 'retry;
                    }
                    return Ok(None);
                }
            }
            return Err("Private asset pagination exceeded");
        }
        Ok(None)
    }

    fn download_asset(
        &self,
        env: &Environment,
        work: &Path,
        asset_id: u64,
        expected_size: u64,
        expected_hash: &str,
    ) -> Result<Vec<u8>> {
        let url = format!(
            "{}/repos/{}/releases/assets/{asset_id}",
            self.api_base, self.source_repo
        );
        let headers = self.auth_headers("application/octet-stream");
        let resp = curl_request(
            env,
            work,
            "GET",
            &url,
            &headers,
            None,
            None,
            expected_size as usize,
        )?;
        let final_resp = if resp.status == 302 {
            let loc = single_header(&resp.headers, "location")?;
            let allowed_redirect = (self.allow_loopback_http
                && loc.starts_with("http://127.0.0.1:"))
                || loc.starts_with("https://release-assets.githubusercontent.com/")
                || loc.starts_with("https://objects.githubusercontent.com/");
            if !allowed_redirect || loc.len() > 16384 || loc.contains(['@', '#']) {
                return Err("Untrusted GitHub asset redirect location");
            }
            let cdn_headers =
                BTreeMap::from([("User-Agent".into(), "leapterm-private-stage-store".into())]);
            curl_request(
                env,
                work,
                "GET",
                loc,
                &cdn_headers,
                None,
                None,
                expected_size as usize,
            )?
        } else {
            resp
        };
        if final_resp.status != 200
            || final_resp.body.len() as u64 != expected_size
            || sha256_hex(&final_resp.body) != expected_hash
        {
            return Err("Private GitHub asset download verification failed");
        }
        Ok(final_resp.body)
    }

    pub(crate) fn head_and_get_if_present(
        &self,
        env: &Environment,
        work: &Path,
        key: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>> {
        let Some(release_id) = self.find_release(env, work)? else {
            return Ok(None);
        };
        let Some((asset_id, size, sha)) = self.find_asset(env, work, release_id, key, false)?
        else {
            return Ok(None);
        };
        if size as usize > max_bytes {
            return Err("Existing private receipt exceeds bound");
        }
        Ok(Some(self.download_asset(env, work, asset_id, size, &sha)?))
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
        let release_id = self.ensure_release(env, work)?;
        if let Some((asset_id, existing_size, existing_sha)) =
            self.find_asset(env, work, release_id, key, false)?
        {
            if existing_size != size || existing_sha != hash {
                return Err("Conflicting immutable GitHub asset exists");
            }
            self.download_asset(env, work, asset_id, size, &hash)?;
            return Ok(hash);
        }
        self.require_private(env, work)?;
        let name = Self::object_name(key)?;
        let label = crate::source_api::encode(&format!("v1:{hash}:{size}"));
        let url = format!(
            "{}/repos/{}/releases/{release_id}/assets?name={name}&label={label}",
            self.upload_base, self.source_repo
        );
        let mut headers = self.auth_headers("application/vnd.github+json");
        headers.insert("Content-Type".into(), content_type.into());
        let resp = curl_request(
            env,
            work,
            "POST",
            &url,
            &headers,
            None,
            Some(path),
            MAX_METADATA,
        )?;
        if !matches!(resp.status, 200 | 201) {
            let Some((asset_id, found_size, found_sha)) =
                self.find_asset(env, work, release_id, key, false)?
            else {
                return Err("Private GitHub asset upload failed");
            };
            if found_size != size || found_sha != hash {
                return Err("Private GitHub asset upload mismatch");
            }
            self.download_asset(env, work, asset_id, size, &hash)?;
            return Ok(hash);
        }
        let Some((asset_id, found_size, found_sha)) =
            self.find_asset(env, work, release_id, key, true)?
        else {
            return Err("Private GitHub asset missing on readback");
        };
        if found_size != size || found_sha != hash {
            return Err("Private GitHub asset readback mismatch");
        }
        self.download_asset(env, work, asset_id, size, &hash)?;
        Ok(hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        thread,
    };

    #[test]
    fn get_json_retries_transient_curl_transport_failure_over_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let server_hits = Arc::clone(&hits);
        let handle = thread::spawn(move || {
            for attempt in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                server_hits.fetch_add(1, Ordering::SeqCst);
                let mut req = [0u8; 2048];
                let _ = stream.read(&mut req);
                if attempt == 0 {
                    // Close immediately with no HTTP status line so curl fails with transport error.
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    drop(stream);
                    continue;
                }
                let body = r#"{"full_name":"example/private","private":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).unwrap();
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        });

        let client = GitHubAssetClient {
            source_repo: "example/private".into(),
            kind: "diagnostics".into(),
            token: "synthetic_test_token_value".into(),
            identity: json!({"run_id": "1"}),
            api_base: format!("http://{addr}"),
            upload_base: format!("http://{addr}"),
            allow_loopback_http: true,
        };
        let work = tempfile::tempdir().unwrap();
        let env = crate::clean_environment(&std::env::vars().collect());
        let (status, payload) = client
            .get_json(&env, work.path(), "")
            .expect("get_json must retry and recover after transient curl transport failure");
        assert_eq!(status, 200);
        assert_eq!(payload["full_name"].as_str(), Some("example/private"));
        assert_eq!(payload["private"].as_bool(), Some(true));
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        handle.join().unwrap();
    }
}
