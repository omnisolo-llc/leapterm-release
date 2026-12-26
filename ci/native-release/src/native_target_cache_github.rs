//! GitHub draft-release asset storage backend for bounded native target caches.
//! Wire-compatible with `ci-build-cache/v1-native-target` and `STORAGE_CONFIG`.
use crate::{
    Environment, Result,
    direct_storage::{
        curl_request, curl_request_to_file, sha256_file, sha256_hex, single_header, valid_hex64,
    },
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, path::Path, time::Duration};

const MAX_METADATA: usize = 16 * 1024 * 1024;
const GITHUB_BACKEND: &str = "github-release-assets";
const GITHUB_API_VERSION: &str = "2022-11-28";
const CACHE_KIND: &str = "native-target";
const CACHE_RELEASE_TAG: &str = "ci-build-cache/v1-native-target";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GitHubCachedAsset {
    pub release_id: u64,
    pub asset_id: u64,
    pub size: u64,
    pub sha256: String,
    pub state: String,
}

pub(crate) struct GitHubBuildCacheClient {
    source_repo: String,
    token: String,
    api_base: String,
    upload_base: String,
    allow_loopback_http: bool,
}

impl GitHubBuildCacheClient {
    pub(crate) fn from_env(
        cache_env: &Environment,
        api_base: &str,
        upload_base: &str,
        allow_loopback_http: bool,
    ) -> Option<Self> {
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
            if cfg.get("backend").and_then(Value::as_str) != Some(GITHUB_BACKEND) {
                continue;
            }
            if let Some(kind) = cfg.get("kind").and_then(Value::as_str)
                && (kind.is_empty()
                    || kind.len() > 64
                    || !kind
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
            {
                continue;
            }
            let Some(token) = cfg.get("token").and_then(Value::as_str).filter(|v| {
                !v.is_empty() && v.len() <= 8192 && v.bytes().all(|b| b.is_ascii_graphic())
            }) else {
                continue;
            };
            let repo = cache_env
                .get("SOURCE_REPOSITORY")
                .map(String::as_str)
                .or_else(|| cfg.get("repository").and_then(Value::as_str))
                .or_else(|| cfg.get("source_repository").and_then(Value::as_str))
                .map(str::trim)
                .filter(|v| crate::input::valid_repo_slug(v))?;
            return Some(Self {
                source_repo: repo.to_owned(),
                token: token.to_owned(),
                api_base: api_base.trim_end_matches('/').to_owned(),
                upload_base: upload_base.trim_end_matches('/').to_owned(),
                allow_loopback_http,
            });
        }
        None
    }

    pub(crate) fn asset_name(key: &str) -> String {
        format!("{}.tar.gz", &sha256_hex(key.as_bytes())[..32])
    }

    fn marker() -> Value {
        json!({
            "schema": 1,
            "purpose": "private-build-cache",
            "kind": CACHE_KIND,
        })
    }

    fn auth_headers(&self, accept: &str) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("Authorization".into(), format!("Bearer {}", self.token)),
            ("User-Agent".into(), "leapterm-native-target-cache".into()),
            ("X-GitHub-Api-Version".into(), GITHUB_API_VERSION.into()),
            ("Accept".into(), accept.into()),
        ])
    }

    fn is_live_github(&self) -> bool {
        !self.allow_loopback_http && self.api_base.starts_with("https://api.github.com")
    }

    fn request_json(
        &self,
        env: &Environment,
        work: &Path,
        method: &str,
        url: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value)> {
        let mut headers = self.auth_headers("application/vnd.github+json");
        let post_temp = if let Some(val) = body {
            headers.insert("Content-Type".into(), "application/json".into());
            let bytes = serde_json::to_vec(val).map_err(|_| "Cannot encode cache JSON request")?;
            let f = tempfile::NamedTempFile::new_in(work)
                .map_err(|_| "Cache JSON request workspace unavailable")?;
            fs::write(f.path(), &bytes).map_err(|_| "Cache JSON request write failed")?;
            Some(f)
        } else {
            None
        };
        let post_path = post_temp.as_ref().map(|f| f.path());
        for attempt in 0..5u64 {
            let resp = curl_request(
                env,
                work,
                method,
                url,
                &headers,
                None,
                post_path,
                MAX_METADATA,
            )?;
            if matches!(resp.status, 429 | 500 | 502 | 503 | 504) && attempt < 4 {
                std::thread::sleep(Duration::from_millis(300 * (attempt + 1)));
                continue;
            }
            if (300..400).contains(&resp.status) {
                return Err("Unexpected redirect from GitHub build cache API");
            }
            let parsed = if resp.body.is_empty() {
                Value::Null
            } else {
                crate::json::parse(&resp.body)?
            };
            return Ok((resp.status, parsed));
        }
        Err("GitHub build cache metadata request failed")
    }

    fn require_private(&self, env: &Environment, work: &Path) -> Result<()> {
        let url = format!("{}/repos/{}", self.api_base, self.source_repo);
        let (status, val) = self.request_json(env, work, "GET", &url, None)?;
        if status != 200
            || val["full_name"].as_str() != Some(self.source_repo.as_str())
            || val["private"] != Value::Bool(true)
        {
            return Err("Native target cache repository must be private");
        }
        Ok(())
    }

    fn validate_release(val: &Value) -> Result<u64> {
        let id = val["id"]
            .as_u64()
            .filter(|v| *v > 0)
            .ok_or("Invalid build cache draft release id")?;
        let body = val["body"]
            .as_str()
            .filter(|v| v.len() <= 4096)
            .ok_or("Invalid build cache draft release body")?;
        if val["draft"] != Value::Bool(true)
            || val["prerelease"] != Value::Bool(true)
            || val["tag_name"].as_str() != Some(CACHE_RELEASE_TAG)
            || crate::json::parse(body.as_bytes())? != Self::marker()
        {
            return Err("Native target cache draft identity mismatch");
        }
        Ok(id)
    }

    fn list_matching_releases(&self, env: &Environment, work: &Path) -> Result<Vec<u64>> {
        self.require_private(env, work)?;
        let api_base = &self.api_base;
        let repo = &self.source_repo;
        crate::release_pages::matching_ids(
            |page| {
                let url = format!("{api_base}/repos/{repo}/releases?per_page=100&page={page}");
                let (status, val) = self.request_json(env, work, "GET", &url, None)?;
                if status != 200 {
                    return Err("Failed listing native target cache releases");
                }
                Ok(val)
            },
            |row| {
                (row["tag_name"].as_str() == Some(CACHE_RELEASE_TAG))
                    .then(|| Self::validate_release(row))
                    .transpose()
            },
        )
    }

    fn parse_label(label: &str) -> Option<(String, u64)> {
        let rest = label.strip_prefix("v1:")?;
        let (sha, size_raw) = rest.split_once(':')?;
        if !valid_hex64(sha) {
            return None;
        }
        let size = size_raw.parse::<u64>().ok().filter(|s| *s > 0)?;
        Some((sha.to_owned(), size))
    }

    fn find_asset_in_release(
        &self,
        env: &Environment,
        work: &Path,
        release_id: u64,
        asset_name: &str,
        max_bytes: u64,
    ) -> Result<Option<GitHubCachedAsset>> {
        for page in 1..=20usize {
            let url = format!(
                "{}/repos/{}/releases/{release_id}/assets?per_page=100&page={page}",
                self.api_base, self.source_repo
            );
            let (status, val) = self.request_json(env, work, "GET", &url, None)?;
            if status == 404 {
                return Ok(None);
            }
            if status != 200 {
                return Err("Failed listing native target cache assets");
            }
            let rows = val
                .as_array()
                .ok_or("Invalid native target cache asset list")?;
            for row in rows {
                if row["name"].as_str() != Some(asset_name) {
                    continue;
                }
                let asset_id = row["id"]
                    .as_u64()
                    .filter(|v| *v > 0)
                    .ok_or("Invalid native target cache asset id")?;
                let state = row["state"].as_str().unwrap_or("").to_owned();
                let size = row["size"].as_u64().unwrap_or(0);
                let Some((sha256, label_size)) = row["label"].as_str().and_then(Self::parse_label)
                else {
                    return Ok(Some(GitHubCachedAsset {
                        release_id,
                        asset_id,
                        size,
                        sha256: String::new(),
                        state: "invalid".into(),
                    }));
                };
                if size != label_size || size > max_bytes {
                    return Ok(Some(GitHubCachedAsset {
                        release_id,
                        asset_id,
                        size,
                        sha256: String::new(),
                        state: "invalid".into(),
                    }));
                }
                if let Some(digest) = row["digest"].as_str()
                    && digest != format!("sha256:{sha256}")
                {
                    return Ok(Some(GitHubCachedAsset {
                        release_id,
                        asset_id,
                        size,
                        sha256: String::new(),
                        state: "invalid".into(),
                    }));
                }
                return Ok(Some(GitHubCachedAsset {
                    release_id,
                    asset_id,
                    size,
                    sha256,
                    state,
                }));
            }
            if rows.len() < 100 {
                break;
            }
        }
        Ok(None)
    }

    pub(crate) fn head_bounded(
        &self,
        env: &Environment,
        work: &Path,
        key: &str,
        max_bytes: u64,
    ) -> Result<Option<GitHubCachedAsset>> {
        let name = Self::asset_name(key);
        let drafts = self.list_matching_releases(env, work)?;
        for release_id in drafts {
            if let Some(asset) =
                self.find_asset_in_release(env, work, release_id, &name, max_bytes)?
                && asset.state == "uploaded"
                && !asset.sha256.is_empty()
            {
                return Ok(Some(asset));
            }
        }
        Ok(None)
    }

    fn valid_redirect_destination(&self, location: &str) -> Result<String> {
        if location.len() > 16384 || location.chars().any(char::is_control) {
            return Err("Invalid native target cache redirect URL");
        }
        if self.is_live_github() {
            if !(location.starts_with("https://release-assets.githubusercontent.com/")
                || location.starts_with("https://objects.githubusercontent.com/"))
                || location.contains('#')
            {
                return Err("Untrusted GitHub cache download redirect");
            }
            return Ok(location.to_owned());
        }
        if !location.starts_with("http://127.0.0.1:") || location.contains('#') {
            return Err("Untrusted loopback cache download redirect");
        }
        Ok(location.to_owned())
    }

    pub(crate) fn get_file_to_path(
        &self,
        env: &Environment,
        work: &Path,
        asset: &GitHubCachedAsset,
        dest: &Path,
        max_bytes: u64,
    ) -> Result<()> {
        let asset_url = format!(
            "{}/repos/{}/releases/assets/{}",
            self.api_base, self.source_repo, asset.asset_id
        );
        let headers = self.auth_headers("application/octet-stream");
        let mut redirect = None;
        for attempt in 0..4u64 {
            let resp = curl_request(
                env,
                work,
                "GET",
                &asset_url,
                &headers,
                None,
                None,
                MAX_METADATA,
            )?;
            if matches!(resp.status, 429 | 500 | 502 | 503 | 504) && attempt < 3 {
                std::thread::sleep(Duration::from_millis(300 * (attempt + 1)));
                continue;
            }
            if !matches!(resp.status, 301 | 302 | 307 | 308) {
                return Err("Unexpected status resolving GitHub build cache asset URL");
            }
            let location = single_header(&resp.headers, "location")?;
            redirect = Some(self.valid_redirect_destination(location)?);
            break;
        }
        let target_url = redirect.ok_or("Missing GitHub build cache asset redirect")?;
        let dl_headers = BTreeMap::from([("Accept".into(), "application/octet-stream".into())]);
        let mut dl_ok = false;
        for attempt in 0..4u64 {
            let resp =
                curl_request_to_file(env, work, "GET", &target_url, &dl_headers, dest, max_bytes)?;
            if matches!(resp.status, 429 | 500 | 502 | 503 | 504) && attempt < 3 {
                std::thread::sleep(Duration::from_millis(300 * (attempt + 1)));
                continue;
            }
            if resp.status != 200 {
                let _ = fs::remove_file(dest);
                return Err("Native target cache asset download failed");
            }
            dl_ok = true;
            break;
        }
        if !dl_ok {
            let _ = fs::remove_file(dest);
            return Err("Native target cache asset download exhausted retries");
        }
        let meta = fs::metadata(dest).map_err(|_| "Downloaded native target cache unreadable")?;
        if meta.len() != asset.size || meta.len() > max_bytes {
            let _ = fs::remove_file(dest);
            return Err("Downloaded native target cache size mismatch");
        }
        let (actual_sha, _) = match sha256_file(dest, max_bytes) {
            Ok(pair) => pair,
            Err(err) => {
                let _ = fs::remove_file(dest);
                return Err(err);
            }
        };
        if actual_sha != asset.sha256 {
            let _ = fs::remove_file(dest);
            return Err("Downloaded native target cache SHA-256 mismatch");
        }
        Ok(())
    }

    fn delete_release(&self, env: &Environment, work: &Path, release_id: u64) {
        let url = format!(
            "{}/repos/{}/releases/{release_id}",
            self.api_base, self.source_repo
        );
        let _ = self.request_json(env, work, "DELETE", &url, None);
    }

    fn delete_asset(&self, env: &Environment, work: &Path, asset_id: u64) {
        let url = format!(
            "{}/repos/{}/releases/assets/{asset_id}",
            self.api_base, self.source_repo
        );
        let _ = self.request_json(env, work, "DELETE", &url, None);
    }

    fn release_has_assets(&self, env: &Environment, work: &Path, release_id: u64) -> Result<bool> {
        let url = format!(
            "{}/repos/{}/releases/{release_id}/assets?per_page=1&page=1",
            self.api_base, self.source_repo
        );
        let (status, val) = self.request_json(env, work, "GET", &url, None)?;
        if status != 200 {
            return Err("Failed checking native target cache draft assets");
        }
        Ok(val.as_array().is_some_and(|rows| !rows.is_empty()))
    }

    fn ensure_draft(&self, env: &Environment, work: &Path) -> Result<u64> {
        let mut drafts = self.list_matching_releases(env, work)?;
        if drafts.is_empty() {
            let body_json = serde_json::to_string(&Self::marker())
                .map_err(|_| "Cannot encode native cache release body")?;
            let create_url = format!("{}/repos/{}/releases", self.api_base, self.source_repo);
            let payload = json!({
                "tag_name": CACHE_RELEASE_TAG,
                "name": CACHE_RELEASE_TAG,
                "body": body_json,
                "draft": true,
                "prerelease": true,
            });
            let (status, created) =
                self.request_json(env, work, "POST", &create_url, Some(&payload))?;
            if matches!(status, 200 | 201) {
                let id = Self::validate_release(&created)?;
                let all = self.list_matching_releases(env, work)?;
                if all.len() <= 1 {
                    return Ok(id);
                }
                drafts = all;
            } else {
                drafts = self.list_matching_releases(env, work)?;
            }
        }
        drafts.sort_unstable();
        if drafts.is_empty() {
            return Err("Unable to resolve or create native target cache draft release");
        }
        let mut chosen = drafts[0];
        let mut keep_checked = Vec::with_capacity(drafts.len());
        for &id in &drafts {
            let has_assets = self.release_has_assets(env, work, id)?;
            keep_checked.push((id, has_assets));
        }
        if let Some((with_assets, _)) = keep_checked.iter().find(|(_, has)| *has) {
            chosen = *with_assets;
        }
        for (id, has_assets) in keep_checked {
            if id != chosen && !has_assets {
                self.delete_release(env, work, id);
            }
        }
        Ok(chosen)
    }

    pub(crate) fn put_file_immutable(
        &self,
        env: &Environment,
        work: &Path,
        key: &str,
        file: &Path,
        max_bytes: u64,
    ) -> Result<()> {
        let (sha, size) = sha256_file(file, max_bytes)?;
        if size == 0 || size > max_bytes {
            return Err("Native target cache archive size out of bounds");
        }
        let name = Self::asset_name(key);
        let release_id = self.ensure_draft(env, work)?;
        // Tarballs built for the same key on concurrent runners differ in file
        // mtimes/gzip bytes; keep any already-verified uploaded asset rather
        // than deleting and racing another writer or reader.
        let already_uploaded = |existing: &GitHubCachedAsset| {
            existing.state == "uploaded" && !existing.sha256.is_empty()
        };
        if let Some(existing) =
            self.find_asset_in_release(env, work, release_id, &name, max_bytes)?
        {
            if already_uploaded(&existing) {
                return Ok(());
            }
            self.delete_asset(env, work, existing.asset_id);
        }
        let label = format!("v1%3A{sha}%3A{size}");
        let upload_url = format!(
            "{}/repos/{}/releases/{release_id}/assets?name={name}&label={label}",
            self.upload_base, self.source_repo
        );
        let mut headers = self.auth_headers("application/vnd.github+json");
        headers.insert("Content-Type".into(), "application/gzip".into());
        for attempt in 0..4u64 {
            let resp = curl_request(
                env,
                work,
                "POST",
                &upload_url,
                &headers,
                Some(file),
                None,
                MAX_METADATA,
            )?;
            if matches!(resp.status, 200 | 201) {
                let uploaded = crate::json::parse(&resp.body)?;
                if uploaded["state"].as_str() == Some("uploaded") {
                    return Ok(());
                }
            }
            if resp.status == 422 {
                if let Some(existing) =
                    self.find_asset_in_release(env, work, release_id, &name, max_bytes)?
                {
                    if already_uploaded(&existing) {
                        return Ok(());
                    }
                    self.delete_asset(env, work, existing.asset_id);
                }
            } else if matches!(resp.status, 429 | 500 | 502 | 503 | 504) && attempt < 3 {
                if let Some(existing) =
                    self.find_asset_in_release(env, work, release_id, &name, max_bytes)?
                {
                    if already_uploaded(&existing) {
                        return Ok(());
                    }
                    self.delete_asset(env, work, existing.asset_id);
                }
                std::thread::sleep(Duration::from_millis(300 * (attempt + 1)));
                continue;
            } else if resp.status != 422 {
                return Err("Native target cache upload failed");
            }
        }
        Err("Native target cache upload failed after retries")
    }
}
