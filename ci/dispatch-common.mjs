import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const PUBLIC_RELEASE_REPO = 'omnisolo-llc/leapterm-release';
export const BASELINE_BUILD_NUMBER = 71;
export const MAX_ACTIVE_RUN_AGE_MS = 6 * 60 * 60 * 1000;
export const ALLOWED_VERIFY_TARGETS = Object.freeze([
  'all',
  'fast',
  'slow',
  'linux',
  'windows',
  'macos',
  'android',
  'web',
  'ios',
]);

const SAFE_GH_ENV_KEYS = Object.freeze([
  'PATH',
  'HOME',
  'TMPDIR',
  'TMP',
  'TEMP',
  'SYSTEMROOT',
  'COMSPEC',
  'USERPROFILE',
  'LANG',
  'LC_ALL',
]);

export function trimEnv(env, key) {
  return String(env?.[key] ?? '').trim();
}

export function resolveGithubToken(env = process.env, { preferPrivate = false } = {}) {
  if (preferPrivate) {
    return (
      trimEnv(env, 'PRIVATE_RELEASE_TOKEN') ||
      trimEnv(env, 'GH_TOKEN') ||
      trimEnv(env, 'GITHUB_TOKEN')
    );
  }
  return (
    trimEnv(env, 'GH_TOKEN') ||
    trimEnv(env, 'PRIVATE_RELEASE_TOKEN') ||
    trimEnv(env, 'GITHUB_TOKEN')
  );
}

export function isValidHex(value, length) {
  return (
    typeof value === 'string' &&
    value.length === length &&
    /^[0-9a-f]+$/i.test(value)
  );
}

export function parseSemverTag(rawTag) {
  if (!rawTag || typeof rawTag !== 'string') {
    return null;
  }
  const trimmed = rawTag.trim().replace(/^refs\/tags\//, '');
  if (!trimmed || trimmed.startsWith('ci-stage/')) {
    return null;
  }
  const match = trimmed.match(
    /^v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})(?:-(?:fast|slow|(?:b|build)?(\d{1,4})))?$/i,
  );
  if (!match) {
    return null;
  }
  const parts = [Number(match[1]), Number(match[2]), Number(match[3])];
  if (parts.some((n) => !Number.isSafeInteger(n) || n < 0)) {
    return null;
  }
  const buildNumber = match[4] ? Number(match[4]) : null;
  return {
    version: `${parts[0]}.${parts[1]}.${parts[2]}`,
    parts,
    buildNumber:
      buildNumber && Number.isSafeInteger(buildNumber) && buildNumber > 0
        ? buildNumber
        : null,
  };
}

export function compareSemver(a, b) {
  const pa = parseSemverTag(a);
  const pb = parseSemverTag(b);
  if (!pa && !pb) return 0;
  if (!pa) return -1;
  if (!pb) return 1;
  for (let i = 0; i < 3; i += 1) {
    if (pa.parts[i] !== pb.parts[i]) {
      return pa.parts[i] - pb.parts[i];
    }
  }
  return 0;
}

export function githubHeaders(token, userAgent = 'leapterm-release-dispatcher') {
  const headers = {
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': userAgent,
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

export function formatRedactedDispatchArgs(args = []) {
  return args.map((arg) =>
    String(arg).replace(/^(source_sha=)[0-9a-f]{40}$/i, '$1[redacted]'),
  );
}

export function buildGhDispatchEnv(env = process.env, explicitToken = undefined) {
  const minimal = {};
  if (explicitToken !== undefined) {
    minimal.GH_TOKEN = explicitToken;
  }
  for (const key of SAFE_GH_ENV_KEYS) {
    if (env?.[key] !== undefined && env[key] !== '') {
      minimal[key] = env[key];
    }
  }
  if (explicitToken === undefined) {
    const token = resolveGithubToken(env);
    if (token) {
      minimal.GH_TOKEN = token;
    }
  }
  return minimal;
}

export async function collectRepoReleaseVersions({
  repoSlug,
  headers,
  fetchImpl = fetch,
  perPage = 100,
  versions = new Set(),
  maxBuildNumber = 0,
}) {
  if (!repoSlug) return maxBuildNumber;
  try {
    const res = await fetchImpl(
      `https://api.github.com/repos/${repoSlug}/releases?per_page=${perPage}`,
      { headers },
    );
    if (!res.ok) return maxBuildNumber;
    const releases = await res.json();
    if (!Array.isArray(releases)) return maxBuildNumber;
    for (const rel of releases) {
      const parsed = parseSemverTag(String(rel?.tag_name || ''));
      if (!parsed) continue;
      versions.add(parsed.version);
      if (parsed.buildNumber && parsed.buildNumber > maxBuildNumber) {
        maxBuildNumber = parsed.buildNumber;
      }
    }
  } catch {
    // Best-effort release discovery across repositories.
  }
  return maxBuildNumber;
}

export function buildReleaseWorkflowArgs({
  publicRepo = PUBLIC_RELEASE_REPO,
  ref = 'main',
  fields = [],
} = {}) {
  const args = [
    'workflow',
    'run',
    'release.yml',
    '-R',
    publicRepo,
    '--ref',
    ref,
    '-f',
    'release_route=option1',
  ];
  for (const field of fields) {
    args.push('-f', field);
  }
  return args;
}

export function isDirectScriptRun(importMetaUrl, argv = process.argv) {
  return (
    Boolean(argv?.[1]) &&
    importMetaUrl === pathToFileURL(path.resolve(argv[1])).href
  );
}
