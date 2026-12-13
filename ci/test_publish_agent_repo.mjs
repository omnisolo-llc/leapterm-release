import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
test('publish-agent-repo.mjs stages candidates with SigV4, builds multi-arch APT Release metadata, orders R2 uploads atomically, and enforces publish-agent-repo.yml contracts', async () => {
  const pub = await import('./publish-agent-repo.mjs');
  assert.deepEqual(pub.parseArchitectures('amd64,arm64'), ['amd64', 'arm64']);
  assert.deepEqual(pub.parseArchitectures('arm64 amd64 arm64'), ['arm64', 'amd64']);
  assert.throws(() => pub.parseArchitectures('mips64'), /Unsupported architecture/);

  // 1. Real loopback HTTP server verifying SigV4 PUTs from stageCandidate.
  const stored = new Map();
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      assert.match(req.headers.authorization || '', /^AWS4-HMAC-SHA256 Credential=ak-test\/\d{8}\/auto\/s3\/aws4_request,/);
      assert.ok(req.headers['x-amz-date']);
      assert.equal(req.headers['x-amz-content-sha256'], pub.sha256Hex(body));
      if (req.method === 'PUT') {
        stored.set(req.url, { body, headers: req.headers });
        res.writeHead(200);
        res.end();
        return;
      }
      if (req.method === 'GET' && stored.has(req.url)) {
        res.writeHead(200);
        res.end(stored.get(req.url).body);
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-pub-repo-test-'));
  try {
    const candDir = path.join(tmpDir, 'cand');
    fs.mkdirSync(candDir, { recursive: true });
    fs.writeFileSync(path.join(candDir, 'leap-agent_0.1.7_amd64.deb'), Buffer.from('deb-amd64-bytes'));
    fs.writeFileSync(path.join(candDir, 'leap-agent-0.1.7-1.x86_64.rpm'), Buffer.from('rpm-x86_64-bytes'));
    fs.writeFileSync(path.join(candDir, 'leap-agent-v0.1.7-linux-x86_64.tar.gz'), Buffer.from('tar-x86_64-bytes'));

    const storage = pub.parseStorageConfig(JSON.stringify({
      S3_ENDPOINT: `http://127.0.0.1:${port}`,
      S3_REGION: 'auto',
      S3_BUCKET: 'public-r2',
      S3_PRIVATE_BUCKET: 'private-r2',
      S3_ACCESS_KEY_ID: 'ak-test',
      S3_SECRET_ACCESS_KEY: 'sk-test-secret',
      PUBLIC_DOWNLOAD_BASE: 'https://download.leapterm.com',
    }));
    const manifest = await pub.stageCandidate({
      dir: candDir,
      version: '0.1.7',
      platform: 'linux-x86_64',
      runId: '424242',
      storage,
    });
    assert.equal(manifest.version, '0.1.7');
    assert.equal(manifest.platform, 'linux-x86_64');
    assert.ok(stored.has('/private-r2/staging/leap-agent/424242/linux-x86_64/manifest.json'));
    assert.ok(stored.has('/private-r2/staging/leap-agent/424242/linux-x86_64/leap-agent_0.1.7_amd64.deb'));

    // 2. Multi-arch APT Release metadata + atomic 4-phase R2 upload plan ordering.
    const outDir = path.join(tmpDir, 'repo');
    for (const arch of ['amd64', 'arm64']) {
      for (const comp of ['main', 'stable']) {
        const binDir = path.join(outDir, 'apt', 'dists', 'stable', comp, `binary-${arch}`);
        fs.mkdirSync(binDir, { recursive: true });
        fs.writeFileSync(path.join(binDir, 'Packages'), `Package: leap-agent\nVersion: 0.1.7\nArchitecture: ${arch}\n`);
        fs.writeFileSync(path.join(binDir, 'Packages.gz'), Buffer.from([0x1f, 0x8b, 0x08]));
      }
    }
    fs.mkdirSync(path.join(outDir, 'apt', 'pool', 'main'), { recursive: true });
    fs.writeFileSync(path.join(outDir, 'apt', 'pool', 'main', 'leap-agent_0.1.7_amd64.deb'), Buffer.from('deb-amd64'));
    fs.writeFileSync(path.join(outDir, 'apt', 'pool', 'main', 'leap-agent_0.1.7_arm64.deb'), Buffer.from('deb-arm64'));
    fs.writeFileSync(path.join(outDir, 'gpg.key'), '-----BEGIN PGP PUBLIC KEY BLOCK-----\n');
    const releaseText = pub.generateAptReleaseMetadata({ aptRoot: path.join(outDir, 'apt'), arches: ['amd64', 'arm64'] });
    assert.match(releaseText, /^Architectures: amd64 arm64$/m);
    assert.match(releaseText, /main\/binary-amd64\/Packages/);
    assert.match(releaseText, /main\/binary-arm64\/Packages/);
    fs.writeFileSync(path.join(outDir, 'apt', 'dists', 'stable', 'Release'), releaseText);
    fs.writeFileSync(path.join(outDir, 'apt', 'dists', 'stable', 'Release.gpg'), 'sig');
    fs.writeFileSync(path.join(outDir, 'apt', 'dists', 'stable', 'InRelease'), 'clearsig');
    fs.writeFileSync(path.join(outDir, 'release.json'), JSON.stringify({ version: '0.1.7' }));

    const plan = pub.buildR2UploadPlan({
      outputDir: outDir,
      packagesDir: candDir,
      version: '0.1.7',
      arches: ['amd64', 'arm64'],
    });
    const keys = plan.map(p => p.key);
    const idxDeb = keys.indexOf('leap-agent/apt/pool/main/leap-agent_0.1.7_amd64.deb');
    const idxPackages = keys.indexOf('leap-agent/apt/dists/stable/main/binary-amd64/Packages');
    const idxRelease = keys.indexOf('leap-agent/apt/dists/stable/Release');
    const idxInRelease = keys.indexOf('leap-agent/apt/dists/stable/InRelease');
    const idxReleaseJson = keys.indexOf('leap-agent/release.json');
    assert.ok(idxDeb >= 0 && idxPackages > idxDeb && idxRelease > idxPackages && idxInRelease > idxPackages && idxReleaseJson > idxPackages);
    const inReleaseEntry = plan.find(p => p.key === 'leap-agent/apt/dists/stable/InRelease');
    const releaseEntry = plan.find(p => p.key === 'leap-agent/apt/dists/stable/Release');
    assert.equal(inReleaseEntry.contentType, 'application/pgp-signature');
    assert.equal(releaseEntry.contentType, 'text/plain; charset=utf-8');
    assert.equal(inReleaseEntry.cacheControl, 'no-cache');

    // 3. Workflow security contracts for publish-agent-repo.yml.
    const wfPath = path.resolve(import.meta.dirname, '..', '.github', 'workflows', 'publish-agent-repo.yml');
    const wfSrc = fs.readFileSync(wfPath, 'utf8');
    assert.ok(!wfSrc.includes('actions/cache'), 'publish-agent-repo.yml must not use actions/cache');
    assert.ok(!wfSrc.includes('actions/upload-artifact'), 'publish-agent-repo.yml must not use actions/upload-artifact');
    assert.ok(!wfSrc.includes('actions/download-artifact'), 'publish-agent-repo.yml must not use actions/download-artifact');
    assert.ok(wfSrc.includes('environment: downloads'));
    assert.ok(wfSrc.includes('environment: package-signing'));
    assert.ok(wfSrc.includes('apt-get install -y --no-install-recommends'), 'publish-agent-repo.yml must pass --no-install-recommends');
    for (const pkg of ['libcups2-dev', 'binutils', 'musl-tools', 'bubblewrap', 'tmux', 'dpkg-dev', 'rpm', 'cpio']) {
      assert.ok(wfSrc.includes(pkg), `publish-agent-repo.yml must install ${pkg} for FreeRDP and Linux agent builds`);
    }
    for (const dropped of ['xvfb', 'libclang-dev', 'libsecret-1-dev', 'debhelper', 'liblzma-dev']) {
      assert.ok(!wfSrc.includes(dropped), `publish-agent-repo.yml must drop unused apt package ${dropped}`);
    }
    assert.ok(wfSrc.includes('CARGO_BUILD_JOBS=4'), 'publish-agent-repo.yml must pass CARGO_BUILD_JOBS=4');
    assert.ok(wfSrc.includes('LEAP_AGENT_FORMATS=deb,rpm,tar.gz'), 'publish-agent-repo.yml must pass LEAP_AGENT_FORMATS=deb,rpm,tar.gz');
    assert.ok(wfSrc.includes('LEAP_AGENT_SKIP_UNIT_TESTS='), 'publish-agent-repo.yml must wire LEAP_AGENT_SKIP_UNIT_TESTS');
    assert.ok(wfSrc.includes('/etc/apparmor.d/bwrap'), 'publish-agent-repo.yml must install scoped AppArmor bwrap profile');
    assert.ok(!wfSrc.includes('chmod u+s /usr/bin/bwrap'), 'publish-agent-repo.yml must not setuid bwrap');
    assert.ok(!wfSrc.includes('kernel.apparmor_restrict_unprivileged_userns=0'), 'publish-agent-repo.yml must not globally disable AppArmor userns');
    assert.ok(wfSrc.includes('PUBLIC_CI_DISPATCH:'), 'publish-agent-repo.yml must wire PUBLIC_CI_DISPATCH');
    assert.ok(wfSrc.includes('bash "$DISPATCH_BIN" prepare-agent-build --freerdp-prefix "$FREERDP_PREFIX"'), 'publish-agent-repo.yml must invoke opaque private dispatcher for agent build preparation');
    assert.ok(!wfSrc.includes(['core', 'crates'].join('/')), 'publish-agent-repo.yml must not expose private crate paths');
    assert.ok(!wfSrc.includes(['cloud', 'deploy'].join('/')), 'publish-agent-repo.yml must not expose private cloud paths');
    assert.ok(!wfSrc.includes(['api', 'gen'].join('/')), 'publish-agent-repo.yml must not expose private api/gen paths');
    assert.ok(!wfSrc.includes(['scripts', 'release', ''].join('/')), 'publish-agent-repo.yml must not expose private scripts/release paths');
    assert.ok(wfSrc.includes('x86_64-unknown-linux-musl'), 'publish-agent-repo.yml must add x86_64 MUSL target');
    assert.ok(wfSrc.includes('aarch64-unknown-linux-musl'), 'publish-agent-repo.yml must add aarch64 MUSL target');
    assert.ok(wfSrc.includes('LEAP_SKIP_DEMO_SANDBOX_SMOKE=1'), 'publish-agent-repo.yml must skip Docker demo sandbox smoke');
    assert.ok(
      wfSrc.includes('env GITHUB_SHA="$RESOLVED_SHA"'),
      'publish-agent-repo.yml must pass resolved source SHA to private dispatcher',
    );
    assert.ok(
      wfSrc.includes('export TMPDIR="$TMP_DIR"'),
      'publish-agent-repo.yml must export canonical TMPDIR for private dispatcher',
    );
    assert.ok(
      wfSrc.includes('LEAPTERM_VPN_PROVIDER_PUBLIC_KEY: ${{ vars.LEAPTERM_VPN_PROVIDER_PUBLIC_KEY }}'),
      'publish-agent-repo.yml must pass LEAPTERM_VPN_PROVIDER_PUBLIC_KEY repo variable for client_ffi_environment',
    );
    assert.ok(
      wfSrc.includes('AGENT_STORAGE_CONFIG: ${{ secrets.OMNI_AGENT_STORAGE_CONFIG }}'),
      'publish-agent-repo.yml must pass OMNI_AGENT_STORAGE_CONFIG fallback secret',
    );
    assert.ok(
      wfSrc.includes('-u AGENT_STORAGE_CONFIG'),
      'publish-agent-repo.yml must unset AGENT_STORAGE_CONFIG before build-agent-candidate',
    );
    assert.ok(
      wfSrc.includes('CLOUDFLARE_API_TOKEN: ${{ secrets.CLOUDFLARE_API_TOKEN }}') &&
        wfSrc.includes('CLOUDFLARE_ACCOUNT_ID: ${{ secrets.CLOUDFLARE_ACCOUNT_ID }}'),
      'publish-agent-repo.yml publish_linux_repo must accept Cloudflare R2 API credentials',
    );
    assert.match(wfSrc, /^\s*schedule:\s*\n\s*-\s*cron:\s*'[^']+'/m, 'publish-agent-repo.yml must declare a nightly cron schedule');
    assert.match(wfSrc, /concurrency:\s*\n\s*group:\s*publish-agent-repo-\$\{\{\s*github\.ref\s*\}\}/m, 'publish-agent-repo.yml must serialize concurrent runs per ref');
    assert.match(wfSrc, /version:\s*\n\s*description:[^\n]*\n\s*required:\s*false\s*\n\s*default:\s*''/m, 'publish-agent-repo.yml version input must be optional with empty default for nightly schedules');
    assert.ok(wfSrc.includes('resolve-agent-version --expected "$INPUT_VERSION"'), 'publish-agent-repo.yml resolve job must resolve crate version via opaque private dispatcher');
    assert.ok(wfSrc.includes('needs: [resolve]'), 'publish-agent-repo.yml build_linux must depend on resolve');
    assert.ok(wfSrc.includes('needs: [resolve, build_linux]'), 'publish-agent-repo.yml publish_linux_repo must depend on resolve and build_linux');
    assert.ok(wfSrc.includes('${{ needs.resolve.outputs.version }}'), 'publish-agent-repo.yml must propagate resolved crate version to build and R2 publish jobs');
    assert.ok(wfSrc.includes('${{ needs.resolve.outputs.source_sha }}'), 'publish-agent-repo.yml must pin resolved source_sha across build_linux matrix jobs');
  } finally {
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('publish-agent-repo.mjs handles github-release-assets STORAGE_CONFIG without S3_ENDPOINT and preserves signed bundles or publishes via Cloudflare R2 REST API', async () => {
  const pub = await import('./publish-agent-repo.mjs');
  const releases = [];
  const assetsById = new Map();
  const r2Stored = new Map();
  let nextReleaseId = 100;
  let nextAssetId = 1000;
  const workRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-gh-stage-r2-test-'));

  let server;
  server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      const u = new URL(req.url, 'http://127.0.0.1');
      if (u.pathname === '/repos/test-org/private-repo' && req.method === 'GET') {
        assert.equal(req.headers.authorization, 'Bearer gh-stage-tok');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ full_name: 'test-org/private-repo', private: true }));
        return;
      }
      if (u.pathname === '/repos/test-org/private-repo/releases' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(releases));
        return;
      }
      if (u.pathname === '/repos/test-org/private-repo/releases' && req.method === 'POST') {
        const spec = JSON.parse(body.toString('utf8'));
        assert.equal(spec.draft, true);
        const rel = { id: nextReleaseId++, tag_name: spec.tag_name, draft: true, prerelease: true, assets: [] };
        releases.push(rel);
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(rel));
        return;
      }
      const uploadMatch = u.pathname.match(/^\/repos\/test-org\/private-repo\/releases\/(\d+)\/assets$/);
      if (uploadMatch && req.method === 'POST') {
        const rel = releases.find(r => r.id === Number(uploadMatch[1]));
        const assetName = u.searchParams.get('name');
        const asset = { id: nextAssetId++, name: assetName, size: body.length };
        assetsById.set(asset.id, body);
        rel.assets.push(asset);
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(asset));
        return;
      }
      const assetDlMatch = u.pathname.match(/^\/repos\/test-org\/private-repo\/releases\/assets\/(\d+)$/);
      if (assetDlMatch && req.method === 'GET') {
        const assetId = Number(assetDlMatch[1]);
        // Simulate GitHub 302 redirect to CDN asset path without Authorization header.
        res.writeHead(302, { Location: `http://127.0.0.1:${server.address().port}/cdn/${assetId}` });
        res.end();
        return;
      }
      const cdnMatch = u.pathname.match(/^\/cdn\/(\d+)$/);
      if (cdnMatch && req.method === 'GET') {
        assert.equal(req.headers.authorization, undefined);
        const data = assetsById.get(Number(cdnMatch[1]));
        res.writeHead(data ? 200 : 404);
        res.end(data || '');
        return;
      }
      const delRelMatch = u.pathname.match(/^\/repos\/test-org\/private-repo\/releases\/(\d+)$/);
      if (delRelMatch && req.method === 'DELETE') {
        const idx = releases.findIndex(r => r.id === Number(delRelMatch[1]));
        if (idx >= 0) releases.splice(idx, 1);
        res.writeHead(204);
        res.end();
        return;
      }
      const r2Match = u.pathname.match(/^\/client\/v4\/accounts\/acct-test\/r2\/buckets\/leapterm-release\/objects\/(.+)$/);
      if (r2Match && req.method === 'PUT') {
        assert.equal(req.headers.authorization, 'Bearer cf-tok-test');
        r2Stored.set(decodeURIComponent(r2Match[1]), { body, headers: req.headers });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: true }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });

  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    const ghStorageEnv = {
      STORAGE_CONFIG: JSON.stringify({
        backend: 'github-release-assets',
        kind: 'ci',
        token: 'gh-stage-tok',
      }),
      SOURCE_REPOSITORY: 'test-org/private-repo',
      GITHUB_API_BASE: `http://127.0.0.1:${port}`,
      GITHUB_UPLOAD_BASE: `http://127.0.0.1:${port}`,
    };
    const stageBackend = pub.resolveStageBackend(ghStorageEnv);
    assert.equal(stageBackend.backend, 'github-release-assets');

    // Stage both amd64 & arm64 candidates under per-platform draft tags.
    for (const [platform, deb, rpm, tarName] of [
      ['linux-x86_64', 'leap-agent_0.1.7_amd64.deb', 'leap-agent-0.1.7-1.x86_64.rpm', 'leap-agent-v0.1.7-linux-x86_64.tar.gz'],
      ['linux-aarch64', 'leap-agent_0.1.7_arm64.deb', 'leap-agent-0.1.7-1.aarch64.rpm', 'leap-agent-v0.1.7-linux-aarch64.tar.gz'],
    ]) {
      const dir = path.join(workRoot, platform);
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, deb), Buffer.from(`deb-${platform}`));
      fs.writeFileSync(path.join(dir, rpm), Buffer.from(`rpm-${platform}`));
      fs.writeFileSync(path.join(dir, tarName), Buffer.from(`tar-${platform}`));
      await pub.stageCandidate({ dir, version: '0.1.7', platform, runId: '777', storage: stageBackend });
    }
    assert.equal(releases.length, 2);

    // Fetch staged candidates via 302 asset redirect and verify SHA-256 + contents.
    const fetchedDir = path.join(workRoot, 'fetched');
    fs.mkdirSync(fetchedDir, { recursive: true });
    const fetched = await pub.fetchStagedCandidates({
      archList: ['amd64', 'arm64'],
      version: '0.1.7',
      runId: '777',
      stageBackend,
      resolvedPackagesDir: fetchedDir,
    });
    assert.equal(fetched.draftReleaseIds.length, 2);
    assert.equal(fs.readFileSync(path.join(fetchedDir, 'leap-agent_0.1.7_amd64.deb'), 'utf8'), 'deb-linux-x86_64');
    assert.equal(fs.readFileSync(path.join(fetchedDir, 'leap-agent_0.1.7_arm64.deb'), 'utf8'), 'deb-linux-aarch64');

    // Build deterministic APT+RPM file tree for cross-platform delivery test.
    const repoOut = path.join(workRoot, 'repo');
    for (const arch of ['amd64', 'arm64']) {
      for (const comp of ['main', 'stable']) {
        const binDir = path.join(repoOut, 'apt', 'dists', 'stable', comp, `binary-${arch}`);
        fs.mkdirSync(binDir, { recursive: true });
        fs.writeFileSync(path.join(binDir, 'Packages'), `Package: leap-agent\nVersion: 0.1.7\nArchitecture: ${arch}\n`);
        fs.writeFileSync(path.join(binDir, 'Packages.gz'), Buffer.from([0x1f, 0x8b, 0x08]));
      }
    }
    fs.mkdirSync(path.join(repoOut, 'apt', 'pool', 'main'), { recursive: true });
    fs.writeFileSync(path.join(repoOut, 'apt', 'pool', 'main', 'leap-agent_0.1.7_amd64.deb'), Buffer.from('deb-amd64'));
    fs.writeFileSync(path.join(repoOut, 'apt', 'pool', 'main', 'leap-agent_0.1.7_arm64.deb'), Buffer.from('deb-arm64'));
    fs.writeFileSync(path.join(repoOut, 'gpg.key'), '-----BEGIN PGP PUBLIC KEY BLOCK-----\n');
    fs.writeFileSync(path.join(repoOut, 'apt', 'dists', 'stable', 'Release'), 'Origin: LeapTerm\n');
    fs.writeFileSync(path.join(repoOut, 'apt', 'dists', 'stable', 'Release.gpg'), 'sig');
    fs.writeFileSync(path.join(repoOut, 'apt', 'dists', 'stable', 'InRelease'), 'clearsig');
    fs.writeFileSync(path.join(repoOut, 'release.json'), JSON.stringify({ version: '0.1.7' }));
    const plan = pub.buildR2UploadPlan({
      outputDir: repoOut,
      packagesDir: fetchedDir,
      version: '0.1.7',
      arches: ['amd64', 'arm64'],
    });

    // With Cloudflare R2 REST credentials, deliverSignedPlan uploads atomically,
    // skips building/uploading the ~450MB fallback agent-repo-signed-* tarball, and cleans up stage drafts.
    const deliveryWork = path.join(workRoot, 'delivery');
    fs.mkdirSync(deliveryWork, { recursive: true });
    const cfWriter = pub.resolveR2PublishBackend({
      ...ghStorageEnv,
      CLOUDFLARE_API_TOKEN: 'cf-tok-test',
      CLOUDFLARE_ACCOUNT_ID: 'acct-test',
      CLOUDFLARE_API_BASE: `http://127.0.0.1:${port}`,
      R2_BUCKET: 'leapterm-release',
    });
    assert.equal(cfWriter.backend, 'cloudflare-r2-api');
    await pub.deliverSignedPlan({
      plan,
      version: '0.1.7',
      arches: ['amd64', 'arm64'],
      runId: '777',
      publicArmor: '-----BEGIN PGP PUBLIC KEY BLOCK-----\n',
      stageBackend,
      publishBackend: cfWriter,
      workDir: deliveryWork,
      cleanupReleases: fetched.draftReleaseIds,
      verifyLive: false,
    });
    assert.ok(r2Stored.has('leap-agent/linux/gpg'));
    assert.ok(r2Stored.has('leap-agent/apt/dists/stable/InRelease'));
    assert.ok(r2Stored.has('leap-agent/release.json'));
    assert.equal(releases.length, 0);
    assert.ok(
      !fs.existsSync(path.join(deliveryWork, 'signed-agent-repo-v0.1.7-777.tar.gz')),
      'happy-path R2 upload must not build the ~450MB fallback signed tarball',
    );

    // Without R2 credentials, deliverSignedPlan preserves signed bundle on agent-repo-signed-777 before failing.
    await assert.rejects(
      pub.deliverSignedPlan({
        plan,
        version: '0.1.7',
        arches: ['amd64', 'arm64'],
        runId: '777',
        publicArmor: '-----BEGIN PGP PUBLIC KEY BLOCK-----\n',
        stageBackend,
        publishBackend: pub.resolveR2PublishBackend(ghStorageEnv),
        workDir: deliveryWork,
        cleanupReleases: [],
        verifyLive: false,
      }),
      /No public R2 upload credentials configured.*agent-repo-signed-777/,
    );
    const signedRel = releases.find(r => r.tag_name === 'agent-repo-signed-777');
    assert.ok(signedRel && signedRel.assets.some(a => a.name === 'signed-agent-repo-v0.1.7-777.tar.gz'));

    // When R2 upload fails mid-flight, deliverSignedPlan preserves the fallback draft for recovery.
    const failingWriter = pub.resolveR2PublishBackend({
      ...ghStorageEnv,
      CLOUDFLARE_API_TOKEN: 'cf-tok-test',
      CLOUDFLARE_ACCOUNT_ID: 'acct-test',
      CLOUDFLARE_API_BASE: 'http://127.0.0.1:1',
      R2_BUCKET: 'leapterm-release',
    });
    await assert.rejects(
      pub.deliverSignedPlan({
        plan,
        version: '0.1.7',
        arches: ['amd64', 'arm64'],
        runId: '778',
        publicArmor: '-----BEGIN PGP PUBLIC KEY BLOCK-----\n',
        stageBackend,
        publishBackend: failingWriter,
        workDir: deliveryWork,
        cleanupReleases: [],
        verifyLive: false,
      }),
      /agent-repo-signed-778/,
    );
    const failedFallbackRel = releases.find(r => r.tag_name === 'agent-repo-signed-778');
    assert.ok(failedFallbackRel && failedFallbackRel.assets.some(a => a.name === 'signed-agent-repo-v0.1.7-778.tar.gz'));

    // Also verify replay via uploadSignedBundle from archived tarball.
    r2Stored.clear();
    const replayBundle = path.join(workRoot, 'replay.tar.gz');
    const { archiveSignedRepoPlan } = await import('./agent-repo-backends.mjs');
    const replayWork = path.join(workRoot, 'replay-archive');
    fs.mkdirSync(replayWork, { recursive: true });
    archiveSignedRepoPlan({ bundlePath: replayBundle, workDir: replayWork, plan });
    const uploaded = await pub.uploadSignedBundle({
      bundlePath: replayBundle,
      version: '0.1.7',
      arches: 'amd64,arm64',
      writer: cfWriter,
      verifyLive: false,
    });
    assert.equal(uploaded.uploadedCount, plan.length);
    assert.ok(r2Stored.has('leap-agent/apt/dists/stable/InRelease'));
  } finally {
    server.close();
    fs.rmSync(workRoot, { recursive: true, force: true });
  }
});

test('publish-agent-repo.mjs enforces Phase 1->2->3->4 barriers while uploading concurrently within phases', async () => {
  const pub = await import('./publish-agent-repo.mjs');
  const workRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-r2-barriers-'));
  const events = [];
  let inFlight = 0;
  let maxInFlight = 0;

  const server = http.createServer((req, res) => {
    const key = decodeURIComponent(req.url.split('/objects/')[1] || '');
    inFlight += 1;
    if (inFlight > maxInFlight) maxInFlight = inFlight;
    events.push({ type: 'start', key });
    req.on('data', () => {});
    req.on('end', () => {
      // Stagger Phase 2 blob responses so any barrier violation shows up immediately.
      const delay = key.includes('pool/') || key.includes('releases/') ? 25 : 5;
      setTimeout(() => {
        inFlight -= 1;
        events.push({ type: 'end', key });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"success":true}');
      }, delay);
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  try {
    const dummyFile = path.join(workRoot, 'payload.bin');
    fs.writeFileSync(dummyFile, 'payload-bytes');
    const plan = [
      { phase: 1, filePath: dummyFile, key: 'leap-agent/linux/gpg', contentType: 'application/pgp-keys', cacheControl: 'public' },
      { phase: 1, filePath: dummyFile, key: 'leap-agent/gpg.key', contentType: 'application/pgp-keys', cacheControl: 'public' },
      { phase: 2, filePath: dummyFile, key: 'leap-agent/apt/pool/main/a.deb', contentType: 'application/octet-stream', cacheControl: 'immutable' },
      { phase: 2, filePath: dummyFile, key: 'leap-agent/apt/pool/main/b.deb', contentType: 'application/octet-stream', cacheControl: 'immutable' },
      { phase: 2, filePath: dummyFile, key: 'leap-agent/releases/v0.1.9/a.tar.gz', contentType: 'application/gzip', cacheControl: 'immutable' },
      { phase: 3, filePath: dummyFile, key: 'leap-agent/apt/dists/stable/main/binary-amd64/Packages', contentType: 'text/plain', cacheControl: 'no-cache' },
      { phase: 3, filePath: dummyFile, key: 'leap-agent/apt/dists/stable/main/binary-arm64/Packages', contentType: 'text/plain', cacheControl: 'no-cache' },
      { phase: 4, filePath: dummyFile, key: 'leap-agent/apt/dists/stable/InRelease', contentType: 'application/pgp-signature', cacheControl: 'no-cache' },
      { phase: 4, filePath: dummyFile, key: 'leap-agent/release.json', contentType: 'application/json', cacheControl: 'no-cache' },
    ];
    const writer = pub.resolveR2PublishBackend({
      CLOUDFLARE_API_TOKEN: 'cf-tok',
      CLOUDFLARE_ACCOUNT_ID: 'cf-acct',
      CLOUDFLARE_API_BASE: `http://127.0.0.1:${port}`,
      R2_BUCKET: 'leapterm-release',
    });
    await pub.deliverSignedPlan({
      plan,
      version: '0.1.9',
      arches: ['amd64', 'arm64'],
      runId: '999',
      publicArmor: '-----BEGIN PGP PUBLIC KEY BLOCK-----\n',
      stageBackend: null,
      publishBackend: writer,
      workDir: workRoot,
      cleanupReleases: [],
      verifyLive: false,
    });

    assert.ok(maxInFlight >= 2, `expected concurrent within-phase R2 uploads, observed maxInFlight=${maxInFlight}`);
    const phaseOf = new Map(plan.map((p) => [p.key, p.phase]));
    const lastEndByPhase = new Map();
    const firstStartByPhase = new Map();
    events.forEach((ev, idx) => {
      const ph = phaseOf.get(ev.key);
      if (ev.type === 'start' && !firstStartByPhase.has(ph)) {
        firstStartByPhase.set(ph, idx);
      }
      if (ev.type === 'end') {
        lastEndByPhase.set(ph, idx);
      }
    });
    for (const ph of [1, 2, 3]) {
      assert.ok(
        lastEndByPhase.get(ph) < firstStartByPhase.get(ph + 1),
        `Phase ${ph} must completely finish before Phase ${ph + 1} starts (end=${lastEndByPhase.get(ph)}, nextStart=${firstStartByPhase.get(ph + 1)})`,
      );
    }
  } finally {
    server.close();
    fs.rmSync(workRoot, { recursive: true, force: true });
  }
});
