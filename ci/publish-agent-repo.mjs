#!/usr/bin/env node
/**
 * Multi-arch GPG-signed APT/RPM + release.json publisher for leap-agent on S3-compatible R2 storage.
 * Zero external dependencies: uses Node 24 built-ins (crypto, fs, child_process, fetch).
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  archiveSignedRepoPlan,
  deleteDraftRelease,
  downloadDraftAsset,
  encodeS3Path,
  ensureDraftRelease,
  ensurePrivateGitHubRepo,
  findDraftRelease,
  loadSignedRepoBundle,
  maskSecret,
  parseS3StorageConfig,
  r2ApiPutObject,
  resolveR2PublishBackend,
  resolveStageBackend,
  sha256Hex,
  uploadDraftAsset,
  wranglerR2PutObject,
} from './agent-repo-backends.mjs';

export { maskSecret, parseS3StorageConfig as parseStorageConfig, resolveR2PublishBackend, resolveStageBackend, sha256Hex };

const SEMVER_RE = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const RUN_ID_RE = /^[1-9]\d{0,31}$/;
const ARCH_TO_PLATFORM = Object.freeze({
  amd64: { platform: 'linux-x86_64', debArch: 'amd64', rpmArch: 'x86_64' },
  arm64: { platform: 'linux-aarch64', debArch: 'arm64', rpmArch: 'aarch64' },
});
const PLATFORM_TO_ARCH = Object.freeze({
  'linux-x86_64': ARCH_TO_PLATFORM.amd64,
  'linux-aarch64': ARCH_TO_PLATFORM.arm64,
});

export function parseSigningConfig(rawJson) {
  let cfg;
  try {
    cfg = JSON.parse(String(rawJson || ''));
  } catch {
    throw new Error('PACKAGE_SIGNING_CONFIG must be valid JSON');
  }
  if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) {
    throw new Error('PACKAGE_SIGNING_CONFIG must be a JSON object');
  }
  const privateKeyBase64 = String(
    cfg.PACKAGE_SIGNING_PRIVATE_KEY_BASE64 || cfg.gpg_private_key_base64 || '',
  ).trim();
  const passphrase = String(
    cfg.PACKAGE_SIGNING_PASSPHRASE || cfg.gpg_passphrase || '',
  );
  const fingerprint = String(
    cfg.PACKAGE_SIGNER_FINGERPRINT || cfg.gpg_key_id || '',
  ).trim().toUpperCase().replace(/\s+/g, '');
  if (!privateKeyBase64) {
    throw new Error('PACKAGE_SIGNING_CONFIG missing GPG private key');
  }
  maskSecret(privateKeyBase64);
  if (passphrase) maskSecret(passphrase);
  return { privateKeyBase64, passphrase, fingerprint };
}

function hmacSha256(key, data) {
  return crypto.createHmac('sha256', key).update(data).digest();
}

export function buildSigV4Request({
  method,
  endpoint,
  region,
  bucket,
  key,
  accessKeyId,
  secretAccessKey,
  body = Buffer.alloc(0),
  extraHeaders = {},
  now = new Date(),
}) {
  const cleanKey = key.replace(/^\/+/, '');
  const encodedPath = `/${encodeURIComponent(bucket)}/${encodeS3Path(cleanKey)}`;
  const targetUrl = new URL(`${endpoint}${encodedPath}`);
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256Hex(body);

  const normalizedHeaders = new Map();
  normalizedHeaders.set('host', targetUrl.host);
  normalizedHeaders.set('x-amz-content-sha256', payloadHash);
  normalizedHeaders.set('x-amz-date', amzDate);
  for (const [k, v] of Object.entries(extraHeaders)) {
    if (v !== undefined && v !== null && String(v).length > 0) {
      normalizedHeaders.set(k.toLowerCase(), String(v).trim());
    }
  }
  const sortedNames = [...normalizedHeaders.keys()].sort();
  const canonicalHeaders = sortedNames.map(k => `${k}:${normalizedHeaders.get(k)}\n`).join('');
  const signedHeaders = sortedNames.join(';');
  const canonicalRequest = [
    method.toUpperCase(),
    targetUrl.pathname,
    targetUrl.searchParams.toString(),
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const credentialScope = `${dateStamp}/${region}/s3/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join('\n');

  const kDate = hmacSha256(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, 's3');
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = crypto.createHmac('sha256', kSigning).update(stringToSign).digest('hex');

  const headers = {};
  for (const [k, v] of normalizedHeaders.entries()) {
    if (k !== 'host') headers[k] = v;
  }
  headers.authorization =
    `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  return { url: targetUrl.toString(), headers };
}

export async function s3PutObject(storage, bucket, key, body, { contentType, cacheControl } = {}) {
  if (!bucket) throw new Error(`Missing target S3 bucket for key ${key}`);
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
  const extraHeaders = {};
  if (contentType) extraHeaders['content-type'] = contentType;
  if (cacheControl) extraHeaders['cache-control'] = cacheControl;

  let lastErr;
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    const req = buildSigV4Request({
      method: 'PUT',
      endpoint: storage.endpoint,
      region: storage.region,
      bucket,
      key,
      accessKeyId: storage.accessKeyId,
      secretAccessKey: storage.secretAccessKey,
      body: buf,
      extraHeaders,
    });
    try {
      const res = await fetch(req.url, { method: 'PUT', headers: req.headers, body: buf });
      if (res.ok) return { key, size: buf.length, sha256: sha256Hex(buf) };
      const text = (await res.text().catch(() => '')).slice(0, 200);
      lastErr = new Error(`S3 PUT ${key} failed (${res.status}): ${text}`);
      if (res.status < 500 && res.status !== 429) throw lastErr;
    } catch (err) {
      lastErr = err;
      if (attempt === 3) throw lastErr;
    }
    await new Promise(resolve => setTimeout(resolve, attempt * 1000));
  }
  throw lastErr;
}

export async function s3GetObject(storage, bucket, key) {
  if (!bucket) throw new Error(`Missing source S3 bucket for key ${key}`);
  let lastErr;
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    const req = buildSigV4Request({
      method: 'GET',
      endpoint: storage.endpoint,
      region: storage.region,
      bucket,
      key,
      accessKeyId: storage.accessKeyId,
      secretAccessKey: storage.secretAccessKey,
    });
    try {
      const res = await fetch(req.url, { method: 'GET', headers: req.headers });
      if (res.ok) return Buffer.from(await res.arrayBuffer());
      lastErr = new Error(`S3 GET ${key} failed (${res.status})`);
      if (res.status < 500 && res.status !== 429) throw lastErr;
    } catch (err) {
      lastErr = err;
      if (attempt === 3) throw lastErr;
    }
    await new Promise(resolve => setTimeout(resolve, attempt * 1000));
  }
  throw lastErr;
}

export function parseArchitectures(spec) {
  const parts = String(spec || 'amd64,arm64')
    .split(/[,\s]+/)
    .map(s => s.trim())
    .filter(Boolean);
  const seen = new Set();
  const out = [];
  for (const arch of parts) {
    if (!Object.prototype.hasOwnProperty.call(ARCH_TO_PLATFORM, arch)) {
      throw new Error(`Unsupported architecture: ${arch}`);
    }
    if (!seen.has(arch)) {
      seen.add(arch);
      out.push(arch);
    }
  }
  if (out.length === 0) throw new Error('At least one architecture is required');
  return out;
}

export function expectedFilesForArch(version, arch) {
  if (!SEMVER_RE.test(version)) throw new Error(`Invalid version: ${version}`);
  const info = ARCH_TO_PLATFORM[arch];
  if (!info) throw new Error(`Unsupported architecture: ${arch}`);
  return {
    deb: `leap-agent_${version}_${info.debArch}.deb`,
    rpm: `leap-agent-${version}-1.${info.rpmArch}.rpm`,
    tarball: `leap-agent-v${version}-${info.platform}.tar.gz`,
    platform: info.platform,
    debArch: info.debArch,
    rpmArch: info.rpmArch,
  };
}

export async function runWithConcurrency(items, concurrency, worker) {
  const list = Array.from(items);
  if (list.length === 0) return [];
  const limit = Math.max(1, Math.min(concurrency, list.length));
  const results = new Array(list.length);
  let nextIndex = 0;
  const runners = Array.from({ length: limit }, async () => {
    while (true) {
      const current = nextIndex;
      if (current >= list.length) break;
      nextIndex += 1;
      results[current] = await worker(list[current], current);
    }
  });
  await Promise.all(runners);
  return results;
}

export async function stageCandidate({ dir, version, platform, runId, storage }) {
  if (!SEMVER_RE.test(version)) throw new Error(`Invalid version: ${version}`);
  if (!RUN_ID_RE.test(String(runId))) throw new Error(`Invalid run ID: ${runId}`);
  const info = PLATFORM_TO_ARCH[platform];
  if (!info) throw new Error(`Unsupported Linux platform: ${platform}`);

  const expected = expectedFilesForArch(version, info.debArch);
  const candidateNames = [expected.deb, expected.rpm, expected.tarball];
  const manifestFiles = {};
  const payloads = [];
  for (const name of candidateNames) {
    const filePath = path.join(dir, name);
    if (!fs.existsSync(filePath)) {
      throw new Error(`Missing required build candidate file: ${name}`);
    }
    const bytes = fs.readFileSync(filePath);
    if (bytes.length === 0) throw new Error(`Candidate file is empty: ${name}`);
    manifestFiles[name] = { sha256: sha256Hex(bytes), size: bytes.length };
    payloads.push({ name, bytes });
  }

  const manifest = {
    schema: 1,
    version,
    platform,
    run_id: String(runId),
    files: manifestFiles,
  };
  const manifestBuf = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

  if (storage?.backend === 'github-release-assets') {
    const tag = `agent-repo-stage-${runId}-${platform}`;
    const ensured = await ensureDraftRelease(storage, tag, `Staged candidate ${platform} v${version}`);
    await runWithConcurrency(payloads, 4, async ({ name, bytes }) => {
      await uploadDraftAsset(ensured.stage, ensured.release, name, bytes, 'application/octet-stream');
    });
    await uploadDraftAsset(ensured.stage, ensured.release, 'manifest.json', manifestBuf, 'application/json');
    return manifest;
  }

  if (!storage?.privateBucket) {
    throw new Error('STORAGE_CONFIG.S3_PRIVATE_BUCKET is required for staging');
  }
  const prefix = `staging/leap-agent/${runId}/${platform}`;
  await runWithConcurrency(payloads, 4, async ({ name, bytes }) => {
    await s3PutObject(storage, storage.privateBucket, `${prefix}/${name}`, bytes, {
      contentType: 'application/octet-stream',
      cacheControl: 'no-store',
    });
  });
  await s3PutObject(storage, storage.privateBucket, `${prefix}/manifest.json`, manifestBuf, {
    contentType: 'application/json; charset=utf-8',
    cacheControl: 'no-store',
  });
  return manifest;
}

function importSigningKey(gpgHome, signing) {
  const keyFile = path.join(gpgHome, 'private.key');
  const keyBytes = Buffer.from(signing.privateKeyBase64, 'base64');
  fs.writeFileSync(keyFile, keyBytes, { mode: 0o600 });
  execFileSync('gpg', ['--batch', '--homedir', gpgHome, '--import', keyFile], { stdio: 'pipe' });
  fs.rmSync(keyFile, { force: true });

  const listOut = execFileSync(
    'gpg',
    ['--batch', '--homedir', gpgHome, '--with-colons', '--with-fingerprint', '--list-secret-keys'],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
  );
  const primaryFingerprints = [];
  let inPrimary = false;
  for (const line of listOut.split('\n')) {
    const fields = line.split(':');
    if (fields[0] === 'sec') {
      inPrimary = true;
    } else if (fields[0] === 'ssb') {
      inPrimary = false;
    } else if (fields[0] === 'fpr' && inPrimary && fields[9]) {
      primaryFingerprints.push(fields[9].toUpperCase());
      inPrimary = false;
    }
  }
  if (primaryFingerprints.length === 0) {
    throw new Error('No secret GPG key imported from PACKAGE_SIGNING_CONFIG');
  }
  const activeFingerprint = signing.fingerprint
    ? primaryFingerprints.find(fpr => fpr === signing.fingerprint || fpr.endsWith(signing.fingerprint))
    : primaryFingerprints[0];
  if (!activeFingerprint) {
    throw new Error('Imported GPG secret key does not match PACKAGE_SIGNER_FINGERPRINT');
  }

  const publicArmor = execFileSync(
    'gpg',
    ['--batch', '--homedir', gpgHome, '--armor', '--export', activeFingerprint],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
  );
  if (
    !publicArmor.includes('-----BEGIN PGP PUBLIC KEY BLOCK-----') ||
    publicArmor.includes('PRIVATE KEY')
  ) {
    throw new Error('Exported GPG public key failed safety validation');
  }
  return { fingerprint: activeFingerprint, publicArmor };
}

function gpgSignFile(gpgHome, fingerprint, passphrase, inputPath, outputPath, { clearsign = false } = {}) {
  const args = [
    '--batch',
    '--yes',
    '--homedir',
    gpgHome,
    '--pinentry-mode',
    'loopback',
    '--passphrase-fd',
    '0',
    '--local-user',
    fingerprint,
    '--digest-algo',
    'SHA256',
    '--output',
    outputPath,
    ...(clearsign ? ['--clearsign'] : ['--detach-sign', '--armor']),
    inputPath,
  ];
  execFileSync('gpg', args, { input: `${passphrase}\n`, stdio: ['pipe', 'pipe', 'pipe'] });
  const verifyArgs = clearsign
    ? ['--batch', '--homedir', gpgHome, '--verify', outputPath]
    : ['--batch', '--homedir', gpgHome, '--verify', outputPath, inputPath];
  execFileSync('gpg', verifyArgs, { stdio: 'pipe' });
}

export function generateAptReleaseMetadata({ aptRoot, arches, codename = 'stable', now = new Date() }) {
  const archList = parseArchitectures(arches);
  const distDir = path.join(aptRoot, 'dists', codename);
  const files = listFilesRecursive(distDir, distDir).filter(
    item => !['Release', 'Release.gpg', 'InRelease'].includes(item.relPath),
  );
  if (files.length === 0) {
    throw new Error('No APT index files found under dists directory');
  }
  const md5Lines = [];
  const sha256Lines = [];
  const sha512Lines = [];
  for (const item of files) {
    const bytes = fs.readFileSync(item.fullPath);
    const md5 = crypto.createHash('md5').update(bytes).digest('hex');
    const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
    const sha512 = crypto.createHash('sha512').update(bytes).digest('hex');
    md5Lines.push(` ${md5} ${String(bytes.length).padStart(16, ' ')} ${item.relPath}`);
    sha256Lines.push(` ${sha256} ${String(bytes.length).padStart(16, ' ')} ${item.relPath}`);
    sha512Lines.push(` ${sha512} ${String(bytes.length).padStart(16, ' ')} ${item.relPath}`);
  }
  return [
    'Origin: LeapTerm',
    'Label: LeapTerm',
    `Suite: ${codename}`,
    `Codename: ${codename}`,
    `Date: ${now.toUTCString()}`,
    `Architectures: ${archList.join(' ')}`,
    'Components: main stable',
    'MD5Sum:',
    ...md5Lines,
    'SHA256:',
    ...sha256Lines,
    'SHA512:',
    ...sha512Lines,
    '',
  ].join('\n');
}

function hasExecutable(cmd) {
  try {
    execFileSync('which', [cmd], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

export function buildSignedLinuxRepository({
  packagesDir,
  outputDir,
  version,
  arches,
  signing,
  publicDownloadBase = '',
  includeRpm = true,
}) {
  if (!SEMVER_RE.test(version)) throw new Error(`Invalid version: ${version}`);
  const archList = Array.isArray(arches) ? arches : parseArchitectures(arches);
  fs.mkdirSync(outputDir, { recursive: true });

  const gpgHome = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-repo-gpg-'));
  fs.chmodSync(gpgHome, 0o700);
  try {
    const { fingerprint, publicArmor } = importSigningKey(gpgHome, signing);
    const publicKeyPath = path.join(outputDir, 'gpg.key');
    fs.writeFileSync(publicKeyPath, publicArmor, { mode: 0o644 });

    // 1. Build multi-arch APT repository tree
    const aptRoot = path.join(outputDir, 'apt');
    const poolMain = path.join(aptRoot, 'pool', 'main');
    fs.mkdirSync(poolMain, { recursive: true });

    const releaseFiles = {};
    for (const arch of archList) {
      const exp = expectedFilesForArch(version, arch);
      const debSrc = path.join(packagesDir, exp.deb);
      if (!fs.existsSync(debSrc)) {
        throw new Error(`Missing required Debian package for ${arch}: ${exp.deb}`);
      }
      const meta = execFileSync(
        'dpkg-deb',
        ['-f', debSrc, 'Package', 'Version', 'Architecture'],
        { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
      );
      const expectedMeta = `Package: leap-agent\nVersion: ${version}\nArchitecture: ${arch}\n`;
      if (meta !== expectedMeta) {
        throw new Error(`Debian metadata mismatch for ${exp.deb}: got ${JSON.stringify(meta)}`);
      }
      fs.copyFileSync(debSrc, path.join(poolMain, exp.deb));
      const debBytes = fs.readFileSync(debSrc);
      releaseFiles[exp.deb] = {
        sha256: sha256Hex(debBytes),
        size: debBytes.length,
        arch,
        path: `apt/pool/main/${exp.deb}`,
        ...(publicDownloadBase ? { url: `${publicDownloadBase}/linux/ubuntu/pool/main/${exp.deb}` } : {}),
      };

      const tarSrc = path.join(packagesDir, exp.tarball);
      if (fs.existsSync(tarSrc)) {
        const tarBytes = fs.readFileSync(tarSrc);
        releaseFiles[exp.tarball] = {
          sha256: sha256Hex(tarBytes),
          size: tarBytes.length,
          arch,
          path: `releases/v${version}/${exp.tarball}`,
          ...(publicDownloadBase ? { url: `${publicDownloadBase}/leap-agent/releases/v${version}/${exp.tarball}` } : {}),
        };
      }
    }

    for (const arch of archList) {
      const mainBinDir = path.join(aptRoot, 'dists', 'stable', 'main', `binary-${arch}`);
      const legacyBinDir = path.join(aptRoot, 'dists', 'stable', 'stable', `binary-${arch}`);
      fs.mkdirSync(mainBinDir, { recursive: true });
      fs.mkdirSync(legacyBinDir, { recursive: true });

      const packagesText = execFileSync(
        'dpkg-scanpackages',
        ['--multiversion', '-a', arch, 'pool/main', '/dev/null'],
        { cwd: aptRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
      );
      if (!packagesText.includes(`Version: ${version}`)) {
        throw new Error(`dpkg-scanpackages output missing Version: ${version} for ${arch}`);
      }
      const packagesPath = path.join(mainBinDir, 'Packages');
      fs.writeFileSync(packagesPath, packagesText, { mode: 0o644 });
      const gzBytes = execFileSync('gzip', ['-9nc', packagesPath], { stdio: ['ignore', 'pipe', 'pipe'] });
      fs.writeFileSync(path.join(mainBinDir, 'Packages.gz'), gzBytes, { mode: 0o644 });
      fs.writeFileSync(path.join(legacyBinDir, 'Packages'), packagesText, { mode: 0o644 });
      fs.writeFileSync(path.join(legacyBinDir, 'Packages.gz'), gzBytes, { mode: 0o644 });
    }

    const releaseText = hasExecutable('apt-ftparchive')
      ? execFileSync(
          'apt-ftparchive',
          [
            '-o', 'APT::FTPArchive::Release::Origin=LeapTerm',
            '-o', 'APT::FTPArchive::Release::Label=LeapTerm',
            '-o', 'APT::FTPArchive::Release::Suite=stable',
            '-o', 'APT::FTPArchive::Release::Codename=stable',
            '-o', 'APT::FTPArchive::Release::Components=main stable',
            '-o', `APT::FTPArchive::Release::Architectures=${archList.join(' ')}`,
            'release',
            'dists/stable',
          ],
          { cwd: aptRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
        )
      : generateAptReleaseMetadata({ aptRoot, arches: archList });
    const releasePath = path.join(aptRoot, 'dists', 'stable', 'Release');
    const releaseGpgPath = path.join(aptRoot, 'dists', 'stable', 'Release.gpg');
    const inReleasePath = path.join(aptRoot, 'dists', 'stable', 'InRelease');
    fs.writeFileSync(releasePath, releaseText, { mode: 0o644 });
    gpgSignFile(gpgHome, fingerprint, signing.passphrase, releasePath, releaseGpgPath, { clearsign: false });
    gpgSignFile(gpgHome, fingerprint, signing.passphrase, releasePath, inReleasePath, { clearsign: true });

    // 2. Optional RPM repository build & signing
    let hasRpm = false;
    if (includeRpm) {
      const rpmCandidates = archList
        .map(arch => expectedFilesForArch(version, arch))
        .filter(exp => fs.existsSync(path.join(packagesDir, exp.rpm)));
      if (rpmCandidates.length > 0) {
        const rpmRoot = path.join(outputDir, 'rpm');
        fs.mkdirSync(rpmRoot, { recursive: true });
        const rpmDbDir = path.join(gpgHome, 'rpmdb');
        execFileSync('rpm', ['--dbpath', rpmDbDir, '--initdb'], { stdio: 'pipe' });
        execFileSync('rpm', ['--dbpath', rpmDbDir, '--import', publicKeyPath], { stdio: 'pipe' });
        const passFile = path.join(gpgHome, 'rpm-passphrase');
        fs.writeFileSync(passFile, signing.passphrase, { mode: 0o600 });

        for (const exp of rpmCandidates) {
          const destRpm = path.join(rpmRoot, exp.rpm);
          fs.copyFileSync(path.join(packagesDir, exp.rpm), destRpm);
          execFileSync(
            'rpmsign',
            [
              '--dbpath', rpmDbDir,
              '--define', `_gpg_name ${fingerprint}`,
              '--define', '_openpgp_sign gpg',
              '--define', `_gpg_path ${gpgHome}`,
              '--define', `_gpg_sign_cmd_extra_args --no-options --batch --no-tty --pinentry-mode loopback --passphrase-file ${passFile}`,
              '--addsign', destRpm,
            ],
            { stdio: 'pipe' },
          );
          const verifyOut = execFileSync('rpm', ['--dbpath', rpmDbDir, '-Kv', destRpm], {
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'pipe'],
          });
          if (!/signature[^\n]*:\s*OK/i.test(verifyOut)) {
            throw new Error(`RPM signature verification failed for ${exp.rpm}`);
          }
          const rpmBytes = fs.readFileSync(destRpm);
          releaseFiles[exp.rpm] = {
            sha256: sha256Hex(rpmBytes),
            size: rpmBytes.length,
            arch: exp.debArch,
            path: `rpm/${exp.rpm}`,
            ...(publicDownloadBase ? { url: `${publicDownloadBase}/linux/rpm/${exp.rpm}` } : {}),
          };
        }
        execFileSync('createrepo_c', [rpmRoot], { stdio: 'pipe' });
        const repomd = path.join(rpmRoot, 'repodata', 'repomd.xml');
        const repomdAsc = path.join(rpmRoot, 'repodata', 'repomd.xml.asc');
        gpgSignFile(gpgHome, fingerprint, signing.passphrase, repomd, repomdAsc, { clearsign: false });
        hasRpm = true;
      }
    }

    const releaseJson = {
      schema: 1,
      version,
      published_at: new Date().toISOString(),
      architectures: archList,
      gpg_fingerprint: fingerprint,
      files: releaseFiles,
    };
    fs.writeFileSync(
      path.join(outputDir, 'release.json'),
      `${JSON.stringify(releaseJson, null, 2)}\n`,
      { mode: 0o644 },
    );

    return { fingerprint, publicArmor, arches: archList, hasRpm, releaseJson };
  } finally {
    fs.rmSync(gpgHome, { recursive: true, force: true });
  }
}

function listFilesRecursive(rootDir, baseDir = rootDir) {
  if (!fs.existsSync(rootDir)) return [];
  const results = [];
  for (const entry of fs.readdirSync(rootDir, { withFileTypes: true })) {
    const full = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      results.push(...listFilesRecursive(full, baseDir));
    } else if (entry.isFile()) {
      results.push({
        fullPath: full,
        relPath: path.relative(baseDir, full).split(path.sep).join('/'),
      });
    }
  }
  results.sort((a, b) => a.relPath.localeCompare(b.relPath));
  return results;
}

/**
 * Returns deterministic atomic R2 upload plan:
 *   Phase 1: Public GPG keys
 *   Phase 2: Immutable binary blobs (.deb, .rpm, .tar.gz)
 *   Phase 3: Repository package indexes (Packages, Packages.gz, repodata/* except repomd.xml*)
 *   Phase 4: Signed top-level metadata (Release, Release.gpg, InRelease, repomd.xml, repomd.xml.asc, release.json)
 */
export function buildR2UploadPlan({ outputDir, packagesDir, version, arches }) {
  const phase1Keys = [];
  const phase2Blobs = [];
  const phase3Indexes = [];
  const phase4Manifests = [];

  const gpgPath = path.join(outputDir, 'gpg.key');
  phase1Keys.push(
    { phase: 1, filePath: gpgPath, key: 'leap-agent/linux/gpg', contentType: 'application/pgp-keys', cacheControl: 'public, max-age=3600' },
    { phase: 1, filePath: gpgPath, key: 'leap-agent/gpg.key', contentType: 'application/pgp-keys', cacheControl: 'public, max-age=3600' },
  );

  for (const item of listFilesRecursive(path.join(outputDir, 'apt'))) {
    const key = `leap-agent/apt/${item.relPath}`;
    if (item.relPath.startsWith('pool/')) {
      phase2Blobs.push({
        phase: 2,
        filePath: item.fullPath,
        key,
        contentType: 'application/vnd.debian.binary-package',
        cacheControl: 'public, max-age=31536000, immutable',
      });
    } else if (
      item.relPath === 'dists/stable/Release' ||
      item.relPath === 'dists/stable/Release.gpg' ||
      item.relPath === 'dists/stable/InRelease'
    ) {
      phase4Manifests.push({
        phase: 4,
        filePath: item.fullPath,
        key,
        contentType: item.relPath === 'dists/stable/Release'
          ? 'text/plain; charset=utf-8'
          : 'application/pgp-signature',
        cacheControl: 'no-cache',
      });
    } else {
      phase3Indexes.push({
        phase: 3,
        filePath: item.fullPath,
        key,
        contentType: item.relPath.endsWith('.gz') ? 'application/gzip' : 'text/plain; charset=utf-8',
        cacheControl: 'no-cache',
      });
    }
  }

  for (const item of listFilesRecursive(path.join(outputDir, 'rpm'))) {
    const key = `leap-agent/rpm/${item.relPath}`;
    if (item.relPath.endsWith('.rpm')) {
      phase2Blobs.push({
        phase: 2,
        filePath: item.fullPath,
        key,
        contentType: 'application/x-rpm',
        cacheControl: 'public, max-age=31536000, immutable',
      });
    } else if (item.relPath === 'repodata/repomd.xml' || item.relPath === 'repodata/repomd.xml.asc') {
      phase4Manifests.push({
        phase: 4,
        filePath: item.fullPath,
        key,
        contentType: item.relPath.endsWith('.xml')
          ? 'application/xml; charset=utf-8'
          : 'application/pgp-signature',
        cacheControl: 'no-cache',
      });
    } else {
      phase3Indexes.push({
        phase: 3,
        filePath: item.fullPath,
        key,
        contentType: item.relPath.endsWith('.gz') ? 'application/gzip' : 'application/octet-stream',
        cacheControl: 'no-cache',
      });
    }
  }

  for (const arch of parseArchitectures(arches)) {
    const exp = expectedFilesForArch(version, arch);
    for (const fileName of [exp.deb, exp.rpm, exp.tarball]) {
      const fullPath = path.join(packagesDir, fileName);
      if (fs.existsSync(fullPath)) {
        phase2Blobs.push({
          phase: 2,
          filePath: fullPath,
          key: `leap-agent/releases/v${version}/${fileName}`,
          contentType: fileName.endsWith('.deb')
            ? 'application/vnd.debian.binary-package'
            : fileName.endsWith('.rpm')
              ? 'application/x-rpm'
              : 'application/gzip',
          cacheControl: 'public, max-age=31536000, immutable',
        });
      }
    }
  }

  phase4Manifests.push({
    phase: 4,
    filePath: path.join(outputDir, 'release.json'),
    key: 'leap-agent/release.json',
    contentType: 'application/json; charset=utf-8',
    cacheControl: 'no-cache',
  });

  return [...phase1Keys, ...phase2Blobs, ...phase3Indexes, ...phase4Manifests];
}

function assertValidCandidateFileName(fileName) {
  if (!fileName || fileName.includes('/') || fileName.includes('\\') || fileName.includes('..')) {
    throw new Error(`Unsafe staged filename: ${fileName}`);
  }
}

export async function fetchStagedCandidates({ archList, version, runId, stageBackend, resolvedPackagesDir }) {
  if (stageBackend?.backend === 'github-release-assets') {
    const verifiedStage = await ensurePrivateGitHubRepo(stageBackend);
    const archRecords = await runWithConcurrency(archList, 4, async (arch) => {
      const info = ARCH_TO_PLATFORM[arch];
      const tag = `agent-repo-stage-${runId}-${info.platform}`;
      const release = await findDraftRelease(verifiedStage, tag);
      if (!release) {
        throw new Error(`Missing staged GitHub draft release ${tag}`);
      }
      const manifestRaw = await downloadDraftAsset(verifiedStage, release, 'manifest.json');
      const manifest = JSON.parse(manifestRaw.toString('utf8'));
      if (manifest.version !== version || manifest.platform !== info.platform) {
        throw new Error(`Staged manifest mismatch for ${info.platform}`);
      }
      const fileEntries = Object.entries(manifest.files || {}).map(([fileName, meta]) => {
        assertValidCandidateFileName(fileName);
        return { release, fileName, meta };
      });
      return { draftRelease: { stage: verifiedStage, id: release.id }, fileEntries };
    });
    const downloads = archRecords.flatMap(r => r.fileEntries);
    await runWithConcurrency(downloads, 5, async ({ release, fileName, meta }) => {
      const bytes = await downloadDraftAsset(verifiedStage, release, fileName);
      if (bytes.length !== meta.size || sha256Hex(bytes) !== meta.sha256) {
        throw new Error(`SHA-256 verification failed for staged candidate ${fileName}`);
      }
      fs.writeFileSync(path.join(resolvedPackagesDir, fileName), bytes);
    });
    return { draftReleaseIds: archRecords.map(r => r.draftRelease) };
  }

  if (!stageBackend?.privateBucket) {
    throw new Error('STORAGE_CONFIG.S3_PRIVATE_BUCKET is required to download staged candidates');
  }
  const archRecords = await runWithConcurrency(archList, 4, async (arch) => {
    const info = ARCH_TO_PLATFORM[arch];
    const prefix = `staging/leap-agent/${runId}/${info.platform}`;
    const manifestRaw = await s3GetObject(stageBackend, stageBackend.privateBucket, `${prefix}/manifest.json`);
    const manifest = JSON.parse(manifestRaw.toString('utf8'));
    if (manifest.version !== version || manifest.platform !== info.platform) {
      throw new Error(`Staged manifest mismatch for ${info.platform}`);
    }
    return Object.entries(manifest.files || {}).map(([fileName, meta]) => {
      assertValidCandidateFileName(fileName);
      return { prefix, fileName, meta };
    });
  });
  const downloads = archRecords.flat();
  await runWithConcurrency(downloads, 5, async ({ prefix, fileName, meta }) => {
    const bytes = await s3GetObject(stageBackend, stageBackend.privateBucket, `${prefix}/${fileName}`);
    if (bytes.length !== meta.size || sha256Hex(bytes) !== meta.sha256) {
      throw new Error(`SHA-256 verification failed for staged candidate ${fileName}`);
    }
    fs.writeFileSync(path.join(resolvedPackagesDir, fileName), bytes);
  });
  return { draftReleaseIds: [] };
}

function classifyR2UploadPhase(item) {
  if (Number.isInteger(item?.phase) && item.phase >= 1 && item.phase <= 4) {
    return item.phase;
  }
  const key = String(item?.key || '');
  if (key === 'leap-agent/linux/gpg' || key === 'leap-agent/gpg.key') {
    return 1;
  }
  if (
    key.startsWith('leap-agent/apt/pool/') ||
    key.startsWith('leap-agent/releases/') ||
    (key.startsWith('leap-agent/rpm/') && key.endsWith('.rpm'))
  ) {
    return 2;
  }
  if (
    key === 'leap-agent/apt/dists/stable/Release' ||
    key === 'leap-agent/apt/dists/stable/Release.gpg' ||
    key === 'leap-agent/apt/dists/stable/InRelease' ||
    key === 'leap-agent/rpm/repodata/repomd.xml' ||
    key === 'leap-agent/rpm/repodata/repomd.xml.asc' ||
    key === 'leap-agent/release.json'
  ) {
    return 4;
  }
  return 3;
}

async function uploadPlanToR2({ plan, writer, concurrency = 6 }) {
  const byPhase = new Map([
    [1, []],
    [2, []],
    [3, []],
    [4, []],
  ]);
  for (const item of plan) {
    byPhase.get(classifyR2UploadPhase(item)).push(item);
  }
  for (const phase of [1, 2, 3, 4]) {
    const phaseItems = byPhase.get(phase);
    if (!phaseItems || phaseItems.length === 0) continue;
    await runWithConcurrency(phaseItems, concurrency, async (item) => {
      const bytes = fs.readFileSync(item.filePath);
      if (writer.backend === 'cloudflare-r2-api') {
        await r2ApiPutObject(writer, item.key, bytes, {
          contentType: item.contentType,
          cacheControl: item.cacheControl,
        });
      } else if (writer.publicBucket) {
        await s3PutObject(writer, writer.publicBucket, item.key, bytes, {
          contentType: item.contentType,
          cacheControl: item.cacheControl,
        });
      } else {
        throw new Error('STORAGE_CONFIG.S3_BUCKET is required for public repository upload');
      }
    });
  }
}

export async function deliverSignedPlan({
  plan,
  version,
  arches,
  runId = '',
  publicArmor,
  stageBackend,
  publishBackend,
  workDir,
  cleanupReleases = [],
  dryRun = false,
  verifyLive = true,
}) {
  const archList = Array.isArray(arches) ? arches : parseArchitectures(arches);
  const publicDownloadBase =
    publishBackend?.publicDownloadBase || stageBackend?.publicDownloadBase || '';
  if (!dryRun) {
    const preserveFallbackDraft = async () => {
      if (stageBackend?.backend !== 'github-release-assets' || !RUN_ID_RE.test(String(runId))) {
        return '';
      }
      const bundleName = `signed-agent-repo-v${version}-${runId}.tar.gz`;
      const bundlePath = path.join(workDir, bundleName);
      archiveSignedRepoPlan({ bundlePath, workDir, plan });
      const bundleBytes = fs.readFileSync(bundlePath);
      const bundleSha = `${sha256Hex(bundleBytes)}  ${bundleName}\n`;
      const signedBundleReleaseTag = `agent-repo-signed-${runId}`;
      const ensuredSigned = await ensureDraftRelease(
        stageBackend,
        signedBundleReleaseTag,
        `GPG-signed multi-arch agent repository v${version} (run ${runId})`,
      );
      await uploadDraftAsset(ensuredSigned.stage, ensuredSigned.release, bundleName, bundleBytes);
      await uploadDraftAsset(
        ensuredSigned.stage,
        ensuredSigned.release,
        `${bundleName}.sha256`,
        Buffer.from(bundleSha, 'utf8'),
        'text/plain; charset=utf-8',
      );
      return signedBundleReleaseTag;
    };

    if (!publishBackend || (publishBackend.backend !== 'cloudflare-r2-api' && !publishBackend.publicBucket)) {
      const signedBundleReleaseTag = await preserveFallbackDraft();
      const suffix = signedBundleReleaseTag
        ? `; signed repo preserved on private draft release ${signedBundleReleaseTag}`
        : '';
      throw new Error(
        `No public R2 upload credentials configured (set S3_ENDPOINT/S3_BUCKET or CLOUDFLARE_API_TOKEN/CLOUDFLARE_ACCOUNT_ID)${suffix}`,
      );
    }
    try {
      await uploadPlanToR2({ plan, writer: publishBackend });
    } catch (uploadErr) {
      let signedBundleReleaseTag = '';
      try {
        signedBundleReleaseTag = await preserveFallbackDraft();
      } catch {
        // Best-effort fallback preservation; preserve original upload error.
      }
      if (signedBundleReleaseTag) {
        throw new Error(
          `${uploadErr instanceof Error ? uploadErr.message : String(uploadErr)}; signed repo preserved on private draft release ${signedBundleReleaseTag}`,
        );
      }
      throw uploadErr;
    }
    if (verifyLive && publicDownloadBase) {
      await verifyPublishedAptEndpoint({
        publicDownloadBase,
        version,
        arches: archList,
        publicArmor,
      });
    }
    await runWithConcurrency(cleanupReleases, 4, async (rel) => {
      await deleteDraftRelease(rel.stage, rel.id);
    });
  }
}

export async function publishRepo({
  version,
  arches,
  runId = '',
  packagesDir = '',
  storage = null,
  stageBackend = null,
  publishBackend = undefined,
  signing,
  dryRun = false,
  verifyLive = true,
}) {
  const archList = parseArchitectures(arches);
  const effectiveStage = stageBackend || storage;
  const effectiveWriter = publishBackend !== undefined ? publishBackend : storage;
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-publish-repo-'));
  let cleanupReleases = [];
  try {
    let resolvedPackagesDir = packagesDir;
    if (!resolvedPackagesDir) {
      if (!RUN_ID_RE.test(String(runId))) {
        throw new Error('Either --packages-dir or a valid numeric --run-id is required');
      }
      resolvedPackagesDir = path.join(workDir, 'staged');
      fs.mkdirSync(resolvedPackagesDir, { recursive: true });
      const fetched = await fetchStagedCandidates({
        archList,
        version,
        runId,
        stageBackend: effectiveStage,
        resolvedPackagesDir,
      });
      cleanupReleases = fetched.draftReleaseIds;
    }

    const publicDownloadBase =
      effectiveWriter?.publicDownloadBase || effectiveStage?.publicDownloadBase || '';
    const outputDir = path.join(workDir, 'repo');
    const built = buildSignedLinuxRepository({
      packagesDir: resolvedPackagesDir,
      outputDir,
      version,
      arches: archList,
      signing,
      publicDownloadBase,
    });

    const plan = buildR2UploadPlan({
      outputDir,
      packagesDir: resolvedPackagesDir,
      version,
      arches: archList,
    });

    await deliverSignedPlan({
      plan,
      version,
      arches: archList,
      runId,
      publicArmor: built.publicArmor,
      stageBackend: effectiveStage,
      publishBackend: effectiveWriter,
      workDir,
      cleanupReleases,
      dryRun,
      verifyLive,
    });

    return {
      version,
      arches: archList,
      fingerprint: built.fingerprint,
      uploadedCount: plan.length,
      keys: plan.map(p => p.key),
      dryRun,
    };
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

export async function uploadSignedBundle({
  bundlePath,
  version,
  arches = 'amd64,arm64',
  writer = null,
  useWrangler = false,
  bucket = 'leapterm-release',
  publicDownloadBase = 'https://download.leapterm.com',
  verifyLive = true,
}) {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-upload-bundle-'));
  try {
    const entries = loadSignedRepoBundle({ bundlePath, extractDir: workDir });
    if (useWrangler) {
      for (const item of entries) {
        wranglerR2PutObject(bucket, item.key, item.filePath, {
          contentType: item.contentType,
          cacheControl: item.cacheControl,
        });
      }
    } else {
      if (!writer) {
        throw new Error('Missing R2 writer backend for upload-signed-bundle');
      }
      await uploadPlanToR2({ plan: entries, writer });
    }
    const gpgEntry = entries.find(e => e.key === 'leap-agent/linux/gpg');
    if (verifyLive && publicDownloadBase && gpgEntry) {
      await verifyPublishedAptEndpoint({
        publicDownloadBase,
        version,
        arches,
        publicArmor: fs.readFileSync(gpgEntry.filePath, 'utf8'),
      });
    }
    return { uploadedCount: entries.length, keys: entries.map(e => e.key) };
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

export async function verifyPublishedAptEndpoint({ publicDownloadBase, version, arches, publicArmor }) {
  const base = publicDownloadBase.replace(/\/+$/, '');
  const inReleaseRes = await fetch(`${base}/linux/ubuntu/dists/stable/InRelease`, {
    headers: { 'Cache-Control': 'no-cache' },
  });
  if (!inReleaseRes.ok) {
    throw new Error(`Live InRelease fetch failed (${inReleaseRes.status})`);
  }
  const inReleaseText = await inReleaseRes.text();
  const gpgHome = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-verify-live-gpg-'));
  fs.chmodSync(gpgHome, 0o700);
  try {
    const keyPath = path.join(gpgHome, 'pub.asc');
    const inReleasePath = path.join(gpgHome, 'InRelease');
    fs.writeFileSync(keyPath, publicArmor, { mode: 0o644 });
    fs.writeFileSync(inReleasePath, inReleaseText, { mode: 0o644 });
    execFileSync('gpg', ['--batch', '--homedir', gpgHome, '--import', keyPath], { stdio: 'pipe' });
    execFileSync('gpg', ['--batch', '--homedir', gpgHome, '--verify', inReleasePath], { stdio: 'pipe' });
  } finally {
    fs.rmSync(gpgHome, { recursive: true, force: true });
  }

  for (const arch of parseArchitectures(arches)) {
    const pkgRes = await fetch(`${base}/linux/ubuntu/dists/stable/main/binary-${arch}/Packages`, {
      headers: { 'Cache-Control': 'no-cache' },
    });
    if (!pkgRes.ok) {
      throw new Error(`Live Packages (${arch}) fetch failed (${pkgRes.status})`);
    }
    const pkgText = await pkgRes.text();
    if (!pkgText.includes(`Version: ${version}`)) {
      throw new Error(`Live APT Packages (${arch}) does not contain Version: ${version}`);
    }
  }
}

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok.startsWith('--')) {
      const key = tok.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        args[key] = true;
      } else {
        args[key] = next;
        i += 1;
      }
    } else {
      args._.push(tok);
    }
  }
  return args;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0];
  if (cmd === 'stage-candidate') {
    const storage = resolveStageBackend(process.env);
    const manifest = await stageCandidate({
      dir: String(args.dir || ''),
      version: String(args.version || ''),
      platform: String(args.platform || ''),
      runId: String(args['run-id'] || process.env.GITHUB_RUN_ID || ''),
      storage,
    });
    process.stdout.write(`${JSON.stringify({ ok: true, staged: manifest })}\n`);
    return;
  }
  if (cmd === 'publish-repo') {
    const dryRun = args['dry-run'] === true;
    const packagesDir = String(args['packages-dir'] || '');
    const stageBackend = packagesDir ? null : resolveStageBackend(process.env);
    const publishBackend = dryRun ? null : resolveR2PublishBackend(process.env);
    const signing = parseSigningConfig(process.env.PACKAGE_SIGNING_CONFIG);
    const result = await publishRepo({
      version: String(args.version || ''),
      arches: String(args.arches || 'amd64,arm64'),
      runId: String(args['run-id'] || process.env.GITHUB_RUN_ID || ''),
      packagesDir,
      stageBackend,
      publishBackend,
      signing,
      dryRun,
      verifyLive: args['skip-live-verify'] !== true,
    });
    process.stdout.write(`${JSON.stringify({ ok: true, published: result })}\n`);
    return;
  }
  if (cmd === 'upload-signed-bundle') {
    const useWrangler = args.wrangler === true;
    const writer = useWrangler ? null : resolveR2PublishBackend(process.env);
    const result = await uploadSignedBundle({
      bundlePath: String(args.bundle || ''),
      version: String(args.version || ''),
      arches: String(args.arches || 'amd64,arm64'),
      writer,
      useWrangler,
      bucket: String(args.bucket || process.env.R2_BUCKET || 'leapterm-release'),
      publicDownloadBase: String(
        args['public-base'] || process.env.PUBLIC_DOWNLOAD_BASE || 'https://download.leapterm.com',
      ),
      verifyLive: args['skip-live-verify'] !== true,
    });
    process.stdout.write(`${JSON.stringify({ ok: true, uploaded: result })}\n`);
    return;
  }
  throw new Error('Usage: publish-agent-repo.mjs <stage-candidate|publish-repo|upload-signed-bundle> [options]');
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main().catch(err => {
    process.stderr.write(`Error: ${err?.message || String(err)}\n`);
    process.exit(1);
  });
}
