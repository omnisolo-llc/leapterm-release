#!/usr/bin/env node
/**
 * Storage & R2 upload backends for publish-agent-repo.mjs.
 * Supports S3/R2 SigV4 config selection, private GitHub draft-release staging,
 * signed repo tarball archival, and Cloudflare R2 REST API / Wrangler upload.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import path from 'node:path';

const REPO_SLUG_RE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;
const ALLOWED_GITHUB_HOSTS = new Set(['api.github.com', 'uploads.github.com', '127.0.0.1']);

export function maskSecret(value) {
  const s = String(value ?? '').trim();
  if (s.length >= 4 && process.env.GITHUB_ACTIONS === 'true') {
    process.stdout.write(`::add-mask::${s}\n`);
  }
}

export function sha256Hex(bufferOrString) {
  return crypto.createHash('sha256').update(bufferOrString).digest('hex');
}

export function encodeS3Path(key) {
  return String(key || '')
    .split('/')
    .filter(Boolean)
    .map(seg =>
      encodeURIComponent(seg).replace(/[!'()*]/g, c => `%${c.charCodeAt(0).toString(16).toUpperCase()}`),
    )
    .join('/');
}

export function tryParseJsonObject(rawJson) {
  const trimmed = String(rawJson || '').trim();
  if (!trimmed) return null;
  let cfg;
  try {
    cfg = JSON.parse(trimmed);
  } catch {
    throw new Error('STORAGE_CONFIG must be valid JSON');
  }
  if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) {
    throw new Error('STORAGE_CONFIG must be a JSON object');
  }
  return cfg;
}

export function parseS3StorageConfig(rawJson) {
  const cfg = tryParseJsonObject(rawJson);
  if (!cfg) {
    throw new Error('STORAGE_CONFIG must be valid JSON');
  }
  const endpoint = String(cfg.S3_ENDPOINT || '').trim().replace(/\/+$/, '');
  const region = String(cfg.S3_REGION || 'auto').trim() || 'auto';
  const publicBucket = String(cfg.S3_BUCKET || '').trim();
  const privateBucket = String(cfg.S3_PRIVATE_BUCKET || '').trim();
  const accessKeyId = String(cfg.S3_ACCESS_KEY_ID || '').trim();
  const secretAccessKey = String(cfg.S3_SECRET_ACCESS_KEY || '').trim();
  const publicDownloadBase = String(cfg.PUBLIC_DOWNLOAD_BASE || '').trim().replace(/\/+$/, '');
  if (!endpoint.startsWith('https://') && !endpoint.startsWith('http://127.0.0.1:')) {
    throw new Error('STORAGE_CONFIG.S3_ENDPOINT must be an HTTPS URL');
  }
  if (!accessKeyId || !secretAccessKey) {
    throw new Error('STORAGE_CONFIG requires S3_ACCESS_KEY_ID and S3_SECRET_ACCESS_KEY');
  }
  maskSecret(accessKeyId);
  maskSecret(secretAccessKey);
  return {
    backend: 's3',
    endpoint,
    region,
    publicBucket,
    privateBucket,
    accessKeyId,
    secretAccessKey,
    publicDownloadBase,
  };
}

function tryParseS3Candidate(rawJson) {
  const cfg = tryParseJsonObject(rawJson);
  if (!cfg || !String(cfg.S3_ENDPOINT || '').trim()) return null;
  return parseS3StorageConfig(rawJson);
}

function normalizeApiBase(value, fallback, expectedHost) {
  const base = String(value || fallback).trim().replace(/\/+$/, '');
  let parsed;
  try {
    parsed = new URL(base);
  } catch {
    throw new Error(`Invalid API base URL: ${base}`);
  }
  const isLoopback = parsed.protocol === 'http:' && parsed.hostname === '127.0.0.1';
  if (parsed.protocol !== 'https:' && !isLoopback) {
    throw new Error(`API base URL must use HTTPS: ${base}`);
  }
  if (!isLoopback && expectedHost && !expectedHost.has(parsed.hostname)) {
    throw new Error(`Unexpected API host: ${parsed.hostname}`);
  }
  return base;
}

export function resolveStageBackend(env = process.env) {
  for (const raw of [env.AGENT_STORAGE_CONFIG, env.STORAGE_CONFIG]) {
    const s3 = tryParseS3Candidate(raw);
    if (s3 && s3.privateBucket) {
      return s3;
    }
  }
  let ghToken = '';
  let ghRepo = '';
  for (const raw of [env.AGENT_STORAGE_CONFIG, env.STORAGE_CONFIG]) {
    const cfg = tryParseJsonObject(raw);
    if (cfg && cfg.backend === 'github-release-assets') {
      if (!ghToken && typeof cfg.token === 'string') ghToken = cfg.token.trim();
      if (!ghRepo && typeof cfg.identity?.source_repository === 'string') {
        ghRepo = cfg.identity.source_repository.trim();
      }
    }
  }
  const fallbackToken = String(env.PRIVATE_RELEASE_TOKEN || '').trim();
  if (!ghToken) ghToken = fallbackToken;
  if (!ghRepo) ghRepo = String(env.SOURCE_REPOSITORY || '').trim();
  if (ghToken && ghRepo) {
    if (!REPO_SLUG_RE.test(ghRepo)) {
      throw new Error('SOURCE_REPOSITORY must be a valid owner/repo slug');
    }
    maskSecret(ghToken);
    if (fallbackToken) maskSecret(fallbackToken);
    const publicDownloadBase = String(env.PUBLIC_DOWNLOAD_BASE || 'https://download.leapterm.com')
      .trim()
      .replace(/\/+$/, '');
    return {
      backend: 'github-release-assets',
      token: ghToken,
      fallbackToken: fallbackToken && fallbackToken !== ghToken ? fallbackToken : '',
      repository: ghRepo,
      apiBase: normalizeApiBase(env.GITHUB_API_BASE, 'https://api.github.com', ALLOWED_GITHUB_HOSTS),
      uploadBase: normalizeApiBase(env.GITHUB_UPLOAD_BASE, 'https://uploads.github.com', ALLOWED_GITHUB_HOSTS),
      publicDownloadBase,
    };
  }
  throw new Error(
    'No candidate staging storage configured: provide S3_ENDPOINT/S3_PRIVATE_BUCKET or github-release-assets STORAGE_CONFIG',
  );
}

export function resolveR2PublishBackend(env = process.env) {
  for (const raw of [env.AGENT_STORAGE_CONFIG, env.STORAGE_CONFIG]) {
    const s3 = tryParseS3Candidate(raw);
    if (s3 && s3.publicBucket) {
      return s3;
    }
  }
  const cfToken = String(env.CLOUDFLARE_API_TOKEN || '').trim();
  const cfAccount = String(env.CLOUDFLARE_ACCOUNT_ID || '').trim();
  if (cfToken && cfAccount) {
    maskSecret(cfToken);
    const bucket = String(env.R2_BUCKET || 'leapterm-release').trim();
    const publicDownloadBase = String(env.PUBLIC_DOWNLOAD_BASE || 'https://download.leapterm.com')
      .trim()
      .replace(/\/+$/, '');
    const apiBase = normalizeApiBase(
      env.CLOUDFLARE_API_BASE,
      'https://api.cloudflare.com',
      new Set(['api.cloudflare.com']),
    );
    return {
      backend: 'cloudflare-r2-api',
      token: cfToken,
      accountId: cfAccount,
      bucket,
      apiBase,
      publicDownloadBase,
    };
  }
  return null;
}

export async function fetchWithRetry(url, init, attempts = 3) {
  let lastErr;
  for (let i = 0; i < attempts; i += 1) {
    try {
      const res = await fetch(url, init);
      if (i + 1 < attempts && [429, 500, 502, 503, 504].includes(res.status)) {
        await res.arrayBuffer();
        await new Promise(r => setTimeout(r, 400 * (2 ** i)));
        continue;
      }
      return res;
    } catch (err) {
      lastErr = err;
      if (i + 1 < attempts) {
        await new Promise(r => setTimeout(r, 400 * (2 ** i)));
      }
    }
  }
  throw lastErr;
}

export async function r2ApiPutObject(r2Writer, key, body, { contentType, cacheControl } = {}) {
  const cleanKey = String(key || '').replace(/^\/+/, '');
  const encodedKey = encodeS3Path(cleanKey);
  const url = `${r2Writer.apiBase}/client/v4/accounts/${encodeURIComponent(r2Writer.accountId)}/r2/buckets/${encodeURIComponent(r2Writer.bucket)}/objects/${encodedKey}`;
  const headers = {
    Authorization: `Bearer ${r2Writer.token}`,
    'Content-Type': contentType || 'application/octet-stream',
  };
  if (cacheControl) headers['Cache-Control'] = cacheControl;
  const res = await fetchWithRetry(url, {
    method: 'PUT',
    headers,
    body,
    redirect: 'error',
  });
  if (!res.ok) {
    const detail = await res.text().catch(() => '');
    throw new Error(`Cloudflare R2 PUT ${cleanKey} failed (${res.status}): ${detail.slice(0, 300)}`);
  }
}

export function wranglerR2PutObject(bucket, key, filePath, { contentType, cacheControl } = {}) {
  const cleanKey = String(key || '').replace(/^\/+/, '');
  const args = ['wrangler', 'r2', 'object', 'put', `${bucket}/${cleanKey}`, '--file', filePath, '--remote'];
  if (contentType) args.push('--content-type', contentType);
  if (cacheControl) args.push('--cache-control', cacheControl);
  execFileSync('npx', args, { stdio: 'inherit' });
}

function repoApiPrefix(stage) {
  const [owner, repo] = stage.repository.split('/');
  return `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
}

async function ghRequest(stage, pathname, { method = 'GET', body, accept = 'application/vnd.github+json', upload = false, extraHeaders = {} } = {}) {
  const base = upload ? stage.uploadBase : stage.apiBase;
  const url = `${base}${pathname}`;
  const headers = {
    Authorization: `Bearer ${stage.token}`,
    Accept: accept,
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'leapterm-agent-repo-publisher',
    ...extraHeaders,
  };
  if (body !== undefined && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  return fetchWithRetry(url, {
    method,
    headers,
    body: typeof body === 'object' && !Buffer.isBuffer(body) ? JSON.stringify(body) : body,
    redirect: 'manual',
  });
}

export async function ensurePrivateGitHubRepo(stage) {
  const check = async candidateStage => {
    const res = await ghRequest(candidateStage, repoApiPrefix(candidateStage));
    if (res.status !== 200) {
      const detail = await res.text().catch(() => '');
      return { ok: false, status: res.status, detail };
    }
    const repo = await res.json();
    if (repo.full_name !== candidateStage.repository || repo.private !== true) {
      throw new Error('Refusing GitHub staging against non-private or mismatched repository');
    }
    return { ok: true };
  };
  const first = await check(stage);
  if (first.ok) return stage;
  if (stage.fallbackToken) {
    const fallbackStage = { ...stage, token: stage.fallbackToken, fallbackToken: '' };
    const second = await check(fallbackStage);
    if (second.ok) return fallbackStage;
  }
  throw new Error(`GitHub repository check failed (${first.status}): ${String(first.detail || '').slice(0, 300)}`);
}

export async function findDraftRelease(stage, tagName) {
  const prefix = repoApiPrefix(stage);
  for (let page = 1; page <= 3; page += 1) {
    const res = await ghRequest(stage, `${prefix}/releases?per_page=100&page=${page}`);
    if (!res.ok) {
      const detail = await res.text().catch(() => '');
      throw new Error(`GitHub list releases failed (${res.status}): ${detail.slice(0, 300)}`);
    }
    const items = await res.json();
    if (!Array.isArray(items) || items.length === 0) break;
    const found = items.find(r => r.tag_name === tagName && r.draft === true);
    if (found) return found;
    if (items.length < 100) break;
  }
  return null;
}

export async function ensureDraftRelease(stage, tagName, bodyText = '') {
  const verifiedStage = await ensurePrivateGitHubRepo(stage);
  const existing = await findDraftRelease(verifiedStage, tagName);
  if (existing) return { stage: verifiedStage, release: existing };
  const prefix = repoApiPrefix(verifiedStage);
  const res = await ghRequest(verifiedStage, `${prefix}/releases`, {
    method: 'POST',
    body: {
      tag_name: tagName,
      name: tagName,
      body: bodyText || `Temporary candidate staging for ${tagName}`,
      draft: true,
      prerelease: true,
    },
  });
  if (res.status !== 201) {
    const detail = await res.text().catch(() => '');
    throw new Error(`GitHub create draft release ${tagName} failed (${res.status}): ${detail.slice(0, 300)}`);
  }
  const created = await res.json();
  if (created.draft !== true) {
    throw new Error(`Refusing non-draft GitHub release ${tagName}`);
  }
  return { stage: verifiedStage, release: created };
}

export async function uploadDraftAsset(stage, release, assetName, bytes, contentType = 'application/octet-stream') {
  const prefix = repoApiPrefix(stage);
  const existing = (release.assets || []).find(a => a.name === assetName);
  if (existing) {
    const del = await ghRequest(stage, `${prefix}/releases/assets/${existing.id}`, { method: 'DELETE' });
    if (!del.ok && del.status !== 404) {
      throw new Error(`Failed deleting stale draft asset ${assetName} (${del.status})`);
    }
  }
  const res = await ghRequest(stage, `${prefix}/releases/${release.id}/assets?name=${encodeURIComponent(assetName)}`, {
    method: 'POST',
    upload: true,
    body: bytes,
    extraHeaders: { 'Content-Type': contentType },
  });
  if (res.status !== 201) {
    const detail = await res.text().catch(() => '');
    throw new Error(`GitHub draft asset upload ${assetName} failed (${res.status}): ${detail.slice(0, 300)}`);
  }
  return res.json();
}

export async function downloadDraftAsset(stage, release, assetName) {
  const asset = (release.assets || []).find(a => a.name === assetName);
  if (!asset) {
    throw new Error(`Missing asset ${assetName} in draft release ${release.tag_name}`);
  }
  const prefix = repoApiPrefix(stage);
  const res = await ghRequest(stage, `${prefix}/releases/assets/${asset.id}`, {
    accept: 'application/octet-stream',
  });
  if (res.status === 200) {
    return Buffer.from(await res.arrayBuffer());
  }
  if (res.status >= 300 && res.status < 400) {
    const loc = res.headers.get('location') || '';
    const locUrl = new URL(loc);
    if (locUrl.protocol !== 'https:' && locUrl.hostname !== '127.0.0.1') {
      throw new Error(`Unsafe asset redirect target: ${loc}`);
    }
    const cdnRes = await fetchWithRetry(locUrl.toString(), { method: 'GET', redirect: 'error' });
    if (!cdnRes.ok) {
      throw new Error(`GitHub redirected asset fetch ${assetName} failed (${cdnRes.status})`);
    }
    return Buffer.from(await cdnRes.arrayBuffer());
  }
  const detail = await res.text().catch(() => '');
  throw new Error(`GitHub asset download ${assetName} failed (${res.status}): ${detail.slice(0, 300)}`);
}

export async function deleteDraftRelease(stage, releaseId) {
  const prefix = repoApiPrefix(stage);
  await ghRequest(stage, `${prefix}/releases/${releaseId}`, { method: 'DELETE' }).catch(() => {});
}

export function archiveSignedRepoPlan({ bundlePath, workDir, plan }) {
  const bundleRoot = path.join(workDir, 'signed-bundle-root');
  fs.mkdirSync(bundleRoot, { recursive: true });
  const records = [];
  for (const item of plan) {
    const relPath = path.posix.join('payload', ...item.key.split('/').filter(Boolean));
    const dest = path.join(bundleRoot, ...relPath.split('/'));
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    const bytes = fs.readFileSync(item.filePath);
    fs.writeFileSync(dest, bytes);
    records.push({
      key: item.key,
      relPath,
      sha256: sha256Hex(bytes),
      size: bytes.length,
      contentType: item.contentType,
      cacheControl: item.cacheControl,
    });
  }
  fs.writeFileSync(
    path.join(bundleRoot, 'upload-plan.json'),
    `${JSON.stringify({ schema: 1, files: records }, null, 2)}\n`,
  );
  const fd = fs.openSync(bundlePath, 'w');
  try {
    execFileSync('tar', ['-cz', '-f', '-', '.'], {
      cwd: bundleRoot,
      stdio: ['ignore', fd, 'pipe'],
    });
  } finally {
    fs.closeSync(fd);
  }
  return records;
}

export function loadSignedRepoBundle({ bundlePath, extractDir }) {
  fs.mkdirSync(extractDir, { recursive: true });
  const fd = fs.openSync(bundlePath, 'r');
  try {
    execFileSync('tar', ['-xz', '-f', '-'], {
      cwd: extractDir,
      stdio: [fd, 'ignore', 'pipe'],
    });
  } finally {
    fs.closeSync(fd);
  }
  const manifest = JSON.parse(fs.readFileSync(path.join(extractDir, 'upload-plan.json'), 'utf8'));
  if (manifest.schema !== 1 || !Array.isArray(manifest.files) || manifest.files.length === 0) {
    throw new Error('Invalid signed repository bundle manifest');
  }
  return manifest.files.map(entry => {
    const rel = String(entry.relPath || '');
    if (!rel.startsWith('payload/') || rel.includes('..') || path.isAbsolute(rel)) {
      throw new Error(`Unsafe bundle entry path: ${rel}`);
    }
    const filePath = path.join(extractDir, rel);
    const bytes = fs.readFileSync(filePath);
    if (bytes.length !== entry.size || sha256Hex(bytes) !== entry.sha256) {
      throw new Error(`Digest mismatch inside signed bundle for ${entry.key}`);
    }
    return { ...entry, filePath };
  });
}
