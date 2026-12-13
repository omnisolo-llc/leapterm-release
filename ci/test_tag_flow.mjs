import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';

const REPO_ROOT = path.resolve(import.meta.dirname, '..');
const WORKFLOW_PATH = path.join(REPO_ROOT, '.github', 'workflows', 'tag-flow.yml');
const BOOTSTRAP_PATH = path.join(REPO_ROOT, 'scripts', 'bootstrap-release.sh');

test('tag-flow.yml delegates to lite bootstrap and omnisolo-release tag dispatch with 100% parity', () => {
  const yml = fs.readFileSync(WORKFLOW_PATH, 'utf8');
  assert.match(yml, /tags:\s*\n\s*-\s*'v\*'\s*\n\s*-\s*'track-\*'/);
  assert.match(yml, /environment:\s*release-source-approval/);
  assert.match(yml, /github\.actor != 'github-actions\[bot\]'/);
  assert.match(yml, /github\.actor != 'dependabot\[bot\]'/);
  assert.match(yml, /compare\/main\.\.\.\$\{GITHUB_SHA\}/);
  assert.match(yml, /scripts\/bootstrap-release\.sh/);
  assert.match(yml, /RELEASE_LIB_SHA/);
  assert.match(yml, /--sparse-path "\$\{RELEASE_MANIFEST_PATH\}"/);
  assert.match(yml, /unset SOURCE_DEPLOY_KEY SOURCE_KNOWN_HOSTS SOURCE_REPO/);
  assert.match(yml, /--no-source -- tag dispatch/);
  assert.match(yml, /--manifest "\$\{WORK_SRC\}\/\$\{RELEASE_MANIFEST_PATH\}"/);
  assert.match(yml, /--actor "\$\{TAG_ACTOR\}"/);
  assert.doesNotMatch(yml, /tag-flow-dispatch\.mjs/, 'legacy tag-flow-dispatch.mjs must be retired');
  assert.equal(
    fs.existsSync(path.join(REPO_ROOT, 'ci', 'tag-flow-dispatch.mjs')),
    false,
    'ci/tag-flow-dispatch.mjs must not remain in public repo after Batch 1 migration',
  );
});

test('tag-flow.yml pins all actions to 40-hex SHAs and never interpolates expressions in run blocks', () => {
  const yml = fs.readFileSync(WORKFLOW_PATH, 'utf8');
  const usesMatches = [...yml.matchAll(/^\s*-?\s*uses:\s*([^\s#]+)/gm)];
  assert.ok(usesMatches.length >= 1);
  for (const m of usesMatches) {
    const ref = m[1].replace(/^['"]|['"]$/g, '');
    assert.match(ref, /^[^@]+@[0-9a-f]{40}$/, `Unpinned action in tag-flow.yml: ${ref}`);
  }
  let inRun = false;
  let runIndent = 0;
  for (const line of yml.split('\n')) {
    const stripped = line.trimStart();
    const indent = line.length - stripped.length;
    if (stripped.startsWith('run:')) {
      const rest = stripped.slice(4).trim();
      assert.equal(rest.includes('${{'), false, `Expression interpolated in run: ${line}`);
      inRun = ['|', '>', '|-', '>-'].includes(rest);
      runIndent = indent;
      continue;
    }
    if (inRun) {
      if (stripped && indent <= runIndent) {
        inRun = false;
      } else {
        assert.equal(line.includes('${{'), false, `Expression interpolated in run: ${line}`);
      }
    }
  }
});

test('bootstrap-release.sh passes syntax check, dry-run, and fails closed without coordinates', () => {
  const syntax = spawnSync('bash', ['-n', BOOTSTRAP_PATH], { encoding: 'utf8' });
  assert.equal(syntax.status, 0, syntax.stderr);
  const dry = spawnSync('bash', [BOOTSTRAP_PATH, '--dry-run'], {
    env: {
      PATH: process.env.PATH,
      RELEASE_LIB_REPO: 'git@github.com:example-org/release-lib.git',
      RELEASE_LIB_REF: 'v0.1.0',
      RELEASE_LIB_SHA: '0123456789abcdef0123456789abcdef01234567',
      SOURCE_REPO: 'git@github.com:example-org/app-source.git',
    },
    encoding: 'utf8',
  });
  assert.equal(dry.status, 0, dry.stderr);
  const missing = spawnSync('bash', [BOOTSTRAP_PATH, '--', 'tag', 'dispatch'], {
    env: { PATH: process.env.PATH },
    encoding: 'utf8',
  });
  assert.notEqual(missing.status, 0);
});
