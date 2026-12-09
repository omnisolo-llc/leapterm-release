import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import zlib from 'node:zlib';

import {
  GHCR_CONTAINER_REGISTRY,
  LEGACY_KEYRING_ASSET,
  PRIVATE_CI_DISPATCH_PATH_SHA256,
  PRIVATE_INSTALL_SCRIPT_PATH_SHA256S,
  fetchSourceInstallScript,
  matchPathsBySha256,
  resolveCheckoutDispatcher,
  resolveInstallScriptCandidatePaths,
  PINNED_WRANGLER_VERSION,
  PRIMARY_CONTAINER_REGISTRY,
  PRIMARY_KEYRING_ASSET,
  PUBLIC_REPOSITORY,
  PUBLIC_TARGETS,
  FORBIDDEN_ASSET_PATTERNS,
  FORBIDDEN_PRIVATE_TARGETS,
  assertNoPrivateLeakInPublicMetadata,
  assertStoreTrackIsolation,
  buildMacosAppStoreEntitlementsPlist,
  buildMacosSandboxInheritEntitlementsPlist,
  buildEnvironmentRolloutPlan,
  buildPrivateIosStorageKeys,
  buildPublicReleaseBody,
  buildPublicSha256Sums,
  buildRolloutBaseEnv,
  buildWranglerEnv,
  canonicalJson,
  collectMacosNestedSigningTargets,
  createAppStoreConnectJwt,
  createZipBuffer,
  deployCompiledWebCdnAssets,
  executeEnvironmentRollout,
  filterPublicDownloadLinks,
  filterPublicProvenance,
  ipaHasShebangFlutterAssetTxt,
  isExpiredPlayEditError,
  loadStoreListings,
  maskSensitiveJsonObject,
  mergeAppleSigningConfig,
  mergeWaveStagingMetadata,
  normalizeStoreListings,
  parseInternalTesterEmails,
  promoteAndroidToPlayStore,
  promoteIosToAppStoreConnect,
  promoteMacosToAppStoreConnect,
  promoteRelease,
  pruneGithubReleases,
  pruneSupersededPagesDeployments,
  resolveGpgSigningCredentials,
  resolveMacosStoreAssetName,
  resolvePrivateStageRelease,
  resolveRolloutEnvironment,
  resolveStagingKeyringAssetName,
  sanitizeMacosBundleForAppStore,
  sanitizePublicLogText,
  scanBufferForLeaks,
  scanDirectoryForLeaks,
  scanSelfHostedZipForLeaks,
  sha256Hex,
  stageCompiledWebCdnAssets,
  syncAppleInternalTesters,
  validateStoreListings,
  verifyAllReleaseBuildsReady,
  verifyAppleStoreAccess,
  verifyGooglePlayStoreAccess,
} from './promote-release.mjs';

delete process.env.GITHUB_ACTOR;

const TEST_STORE_LISTINGS_RAW = {
  ios: {
    locale: 'en-US',
    name: 'LeapTerm: SSH, SFTP & AI',
    subtitle: 'Terminal & Cloud Mesh',
    promotionalText: 'Mobile SSH terminal, dual-pane SFTP, live server telemetry, and hardware-backed key security.',
    keywords: 'ssh,terminal,sftp,devops,shell,tmux,linux,server,ai,cloud',
    supportUrl: 'https://example.invalid/support',
    privacyPolicyUrl: 'https://example.invalid/privacy',
    description: [
      'Manage servers, containers, and cloud workloads cleanly from iPhone and iPad.',
      'LeapTerm pairs a fast terminal emulator with dual-pane SFTP, live host telemetry, and hardware-backed cryptographic custody.',
    ],
    whatsNew: [
      '• Refined adaptive navigation and voice-to-shell workflow updates.',
      '• Safe-area layout improvements across modern displays.',
    ],
  },
  macos: {
    locale: 'en-US',
    name: 'LeapTerm: SSH Terminal',
    subtitle: 'Terminal & SFTP Workspace',
    promotionalText: 'Native macOS terminal workstation with dual-pane SFTP, visual diffs, live telemetry, and supervised tasks.',
    keywords: 'ssh,terminal,sftp,devops,shell,tmux,linux,server,ai,client',
    supportUrl: 'https://example.invalid/support',
    privacyPolicyUrl: 'https://example.invalid/privacy',
    description: [
      'The modern terminal workstation for cloud infrastructure and edge fleets.',
      'LeapTerm combines native macOS terminal performance with integrated dual-pane SFTP, live server telemetry, and supervised command workflows.',
    ],
    whatsNew: [
      '• Multi-pane Titanium workspace polish and SFTP visual diff speedups.',
      '• Hardware-backed verification for vault and SSH key custody.',
    ],
  },
  android: {
    language: 'en-US',
    title: 'LeapTerm: SSH & SFTP',
    shortDescription: 'Fast SSH terminal, dual-pane SFTP, live server stats, and supervised AI shell.',
    fullDescription: [
      'Manage Linux servers and cloud instances from Android with desktop-grade speed and cryptographic key custody.',
      'Work with 24-bit TrueColor rendering, dual-pane SFTP file browsing, side-by-side visual diffs, and live server telemetry.',
    ],
    releaseNotes: [
      '• Adaptive layout improvements across phones, tablets, and foldables.',
      '• Improved SFTP visual diff viewer and background transfer reliability.',
    ],
  },
  windows: {
    title: 'LeapTerm — SSH Terminal & SFTP Workstation',
    shortDescription: 'Unified SSH terminal, dual-pane SFTP, live server telemetry, and encrypted vaults for Windows.',
    fullDescription: [
      'Manage multi-tab SSH sessions, PowerShell/WSL local shells, port forwarding, and drag-and-drop SFTP transfers in one unified Windows workstation.',
      'Includes built-in visual diff, hex inspection, live host telemetry, and Windows Hello vault protection.',
    ],
  },
  linux: {
    summary: 'Cross-platform SSH terminal, dual-pane SFTP workstation, live telemetry, and supervised shell.',
    highlights: [
      'Native 64-bit Linux desktop client with 24-bit TrueColor workspaces and dual-pane SFTP.',
      'Agentless server telemetry over standard SSH and outbound relay connectivity.',
    ],
  },
};

const TEST_STORE_LISTINGS = normalizeStoreListings(TEST_STORE_LISTINGS_RAW);

const mockRolloutCredentials = {
  CLOUDFLARE_API_TOKEN: 'mock-cloudflare-rollout-token',
  CLOUDFLARE_ACCOUNT_ID: 'a'.repeat(32),
  KUBECONFIG: 'apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n',
  LEAP_GATEWAY_SOURCE_IMAGE: `leapterm/gateway@sha256:${'b'.repeat(64)}`,
};

const mockRolloutConfig = {
  SOURCE_REPOSITORY: 'example-org/private-source',
  PROMOTE_CONTAINER_REGISTRY: 'example-registry/private',
  PROMOTE_GHCR_REGISTRY: 'ghcr.io/example-org/private-cloud',
  PROMOTE_API_ORIGIN: 'https://api.example.test',
  PROMOTE_STAGING_API_ORIGIN: 'https://api.staging.example.test',
  PROMOTE_CLOUD_ORIGIN: 'https://cloud.example.test',
  PROMOTE_STAGING_CLOUD_ORIGIN: 'https://cloud.staging.example.test',
  PROMOTE_ROLLOUT_SCRIPT: 'scripts/rollout.sh',
  PROMOTE_PRUNE_SCRIPT: 'scripts/prune-fixture.mjs',
  PROMOTE_K3S_NAMESPACE: 'example-ns',
  PROMOTE_K3S_DEPLOYMENT: 'example-app',
  PROMOTE_K3S_STAGING_DEPLOYMENT: 'example-app-staging',
  DOCKER_HUB_USERNAME: 'example-user',
};

test.beforeEach((t) => {
  const previous = {};
  for (const [name, value] of Object.entries({ ...mockRolloutCredentials, ...mockRolloutConfig })) {
    previous[name] = process.env[name];
    process.env[name] = value;
  }
  t.after(() => {
    for (const [name, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });
});

function makeStagingFixtures(version = '0.1.1') {
  const allTargets = [
    ['windows', `leapterm-${version}-windows-x64.zip`],
    ['linux', `leapterm-${version}-linux-x64.tar.gz`],
    ['macos', `leapterm-${version}-macos-arm64.zip`],
    ['android', `leapterm-${version}-android-universal.apk`],
    ['android-arm', `leapterm-${version}-android-armeabi-v7a.apk`],
    ['android-arm64', `leapterm-${version}-android-arm64-v8a.apk`],
    ['android-x64', `leapterm-${version}-android-x86_64.apk`],
    ['android-aab', `leapterm-${version}-android.aab`],
    ['services-linux', `leapterm-${version}-services-linux-x64.tar.gz`],
    ['services-windows', `leapterm-${version}-services-windows-x64.zip`],
    ['services-macos', `leapterm-${version}-services-macos-arm64.tar.gz`],
    ['agent-deb', `leapterm-${version}-agent-linux-amd64.deb`],
    ['agent-rpm', `leapterm-${version}-agent-linux-x86_64.rpm`],
    ['flutter-web', `leapterm-${version}-flutter-web.tar.gz`],
    ['workstation-web', `leapterm-${version}-workstation-web.tar.gz`],
  ];

  const stagingLinks = {
    version,
    build_number: 18,
    tag: `v${version}`,
    downloads: allTargets.map(([target, name], idx) => ({
      target,
      name,
      bytes: 1000 + idx,
      sha256: `${String(idx).padStart(2, '0')}${'a'.repeat(62)}`,
      url: `https://github.com/example-org/private-source/releases/download/v${version}/${name}`,
      checksum_url: `https://github.com/example-org/private-source/releases/download/v${version}/${name}.sha256`,
      signature_url: `https://github.com/example-org/private-source/releases/download/v${version}/${name}.sha256.sig`,
    })),
    self_hosted: {
      name: `leapterm-${version}-self-hosted.zip`,
      bytes: 4096,
      sha256: 'f'.repeat(64),
      url: `https://github.com/example-org/private-source/releases/download/v${version}/leapterm-${version}-self-hosted.zip`,
      sha256_url: `https://github.com/example-org/private-source/releases/download/v${version}/leapterm-${version}-self-hosted.zip.sha256`,
      signature_url: `https://github.com/example-org/private-source/releases/download/v${version}/leapterm-${version}-self-hosted.zip.sha256.sig`,
    },
    ios_delivery: {
      action: 'upload',
      artifact: `leapterm-${version}-ios-private.ipa`,
      url: `https://github.com/example-org/private-source/releases/download/v${version}/leapterm-${version}-ios-private.ipa`,
    },
  };

  const stagingProvenance = {
    schema_version: 1,
    canonicalization: 'json-sort-keys-compact-utf8-v1',
    source_sha: '1111111111111111111111111111111111111111',
    builder_sha: '2222222222222222222222222222222222222222',
    version,
    build_number: '18',
    run_id: '100',
    attempt: '1',
    proof: 'option1',
    release_route: 'option1',
    ios_action: 'upload',
    automatic_release: false,
    include_selfhost: true,
    managed_vpn: true,
    signer_fingerprint: 'ABCD'.repeat(10),
    public_key_bytes: 1234,
    public_key_sha256: 'c'.repeat(64),
    inventory_scope: 'catalog-application-artifacts',
    artifacts: stagingLinks.downloads.map((a) => ({
      target: a.target,
      name: a.name,
      bytes: a.bytes,
      sha256: a.sha256,
    })),
  };

  return { stagingLinks, stagingProvenance };
}

test('filterPublicDownloadLinks strips all private targets and rewrites URLs to public repo', () => {
  const { stagingLinks } = makeStagingFixtures('0.1.1');
  const pubLinks = filterPublicDownloadLinks(stagingLinks);

  assert.equal(pubLinks.artifacts.length, PUBLIC_TARGETS.length);
  assert.equal(pubLinks.downloads.length, PUBLIC_TARGETS.length);
  assert.equal(pubLinks.self_hosted, undefined);
  assert.deepEqual(
    pubLinks.artifacts.map((a) => a.target),
    PUBLIC_TARGETS,
  );
  for (const forbidden of FORBIDDEN_PRIVATE_TARGETS) {
    assert.ok(!pubLinks.artifacts.some((a) => a.target === forbidden));
  }
  const serialized = JSON.stringify(pubLinks);
  assertNoPrivateLeakInPublicMetadata('download-links.json', serialized);
  assert.ok(!serialized.includes('example-org/private-source/releases'));
  assert.ok(!serialized.includes('self-hosted.zip'));
  assert.ok(
    serialized.includes(
      'omnisolo-llc/leapterm-release/releases/download/v0.1.1/',
    ),
  );
  assert.throws(
    () =>
      filterPublicDownloadLinks(stagingLinks, undefined, {
        name: 'leapterm-0.1.1-self-hosted.zip',
        bytes: 4096,
        sha256: 'f'.repeat(64),
      }),
    /Self-hosted package releases are permanently disabled/,
  );
  for (const name of [
    'leapterm-0.1.1-self-hosted.zip',
    'leapterm-0.1.1-self-hosted.zip.sha256',
    'leapterm-0.1.1-self-hosted.zip.sha256.sig',
    'leapterm-0.1.1-self-hosted.tar.gz',
    'leapterm-0.1.1-self-hosted.tgz',
  ]) {
    assert.ok(
      FORBIDDEN_ASSET_PATTERNS.some((rx) => rx.test(name)),
      `expected FORBIDDEN_ASSET_PATTERNS to reject ${name}`,
    );
  }
});

test('filterPublicProvenance strips private targets and masks private source_sha', () => {
  const { stagingProvenance } = makeStagingFixtures('0.1.1');
  stagingProvenance.managed_vpn = {
    supported_platforms: ['linux', 'windows', 'macos', 'android', 'ios'],
    schema_version: 1,
  };
  const pubProv = filterPublicProvenance(stagingProvenance);

  assert.equal(pubProv.inventory_scope, 'public-application-artifacts');
  assert.equal(pubProv.source_sha, stagingProvenance.builder_sha);
  assert.notEqual(pubProv.source_sha, stagingProvenance.source_sha);
  assert.equal(pubProv.artifacts.length, PUBLIC_TARGETS.length);
  assert.equal(pubProv.include_selfhost, false);
  assert.equal(pubProv.ios_action, undefined);
  assert.deepEqual(pubProv.managed_vpn.supported_platforms, [
    'linux',
    'windows',
    'macos',
    'android',
  ]);

  const serialized = canonicalJson(pubProv);
  assertNoPrivateLeakInPublicMetadata(
    'leapterm-0.1.1-release-provenance.json',
    serialized,
  );
  assert.ok(!serialized.includes(stagingProvenance.source_sha));
});

test('resolveGpgSigningCredentials supports both PACKAGE_SIGNING_* and gpg_* keys', () => {
  const c1 = resolveGpgSigningCredentials({
    PACKAGE_SIGNING_PRIVATE_KEY_BASE64: 'YWJj',
    PACKAGE_SIGNING_PASSPHRASE: 'secret',
    PACKAGE_SIGNER_FINGERPRINT: '1234ABCD',
  });
  assert.equal(c1.privateKeyBase64, 'YWJj');
  assert.equal(c1.passphrase, 'secret');
  assert.equal(c1.keyId, '1234ABCD');

  const c2 = resolveGpgSigningCredentials({
    gpg_private_key_base64: 'ZGVm',
    gpg_passphrase: 'pass',
    gpg_key_id: '5678EF00',
  });
  assert.equal(c2.privateKeyBase64, 'ZGVm');
  assert.equal(c2.passphrase, 'pass');
  assert.equal(c2.keyId, '5678EF00');
});

test('promoteIosToAppStoreConnect and promoteMacosToAppStoreConnect support testflight and app-store', async () => {
  const { privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const appleSigningConfigJson = JSON.stringify({
    APP_STORE_CONNECT_KEY_ID: 'ABC1234567',
    APP_STORE_CONNECT_ISSUER_ID: '11111111-2222-3333-4444-555555555555',
    APP_STORE_CONNECT_API_KEY_BASE64: Buffer.from(pem, 'utf8').toString(
      'base64',
    ),
  });

  const jwt = createAppStoreConnectJwt({
    keyId: 'ABC1234567',
    issuerId: '11111111-2222-3333-4444-555555555555',
    privateKeyBase64: Buffer.from(pem, 'utf8').toString('base64'),
    nowSeconds: 1700000000,
  });
  assert.equal(jwt.split('.').length, 3);

  const verifyRes = await verifyAppleStoreAccess({
    appleSigningConfigJson,
    fetchImpl: async () =>
      new Response(JSON.stringify({ data: [{ id: 'app-1', type: 'apps' }] }), {
        status: 200,
      }),
  });
  assert.equal(verifyRes.status, 'verified');
  assert.equal(verifyRes.bundleId, 'com.leapterm.app');
  assert.equal(verifyRes.ascAppId, undefined);
  assert.equal(verifyRes.recentBuilds, undefined);

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-apple-promote-'));
  try {
    const ipaPath = path.join(tempDir, 'leapterm-0.1.1-ios-private.ipa');
    fs.writeFileSync(ipaPath, 'signed-ipa-fixture');

    let altoolArgs = null;
    const tfRes = await promoteIosToAppStoreConnect({
      version: '0.1.1',
      buildNumber: '18',
      action: 'testflight',
      ipaPath,
      iosSigningConfigJson: appleSigningConfigJson,
      execFileImpl: (cmd, args) => {
        assert.equal(cmd, 'xcrun');
        altoolArgs = args;
      },
    });
    assert.equal(tfRes.status, 'uploaded-to-testflight');
    assert.ok(altoolArgs.includes('--upload-app'));
    assert.ok(altoolArgs.includes('ios'));

    const macPkgPath = path.join(tempDir, 'leapterm-0.1.1-macos.pkg');
    fs.writeFileSync(macPkgPath, 'signed-pkg-fixture');
    let macAltoolArgs = null;
    const macTfRes = await promoteMacosToAppStoreConnect({
      version: '0.1.1',
      buildNumber: '18',
      action: 'testflight',
      packagePath: macPkgPath,
      macosSigningConfigJson: appleSigningConfigJson,
      execFileImpl: (cmd, args) => {
        assert.equal(cmd, 'xcrun');
        macAltoolArgs = args;
      },
    });
    assert.equal(macTfRes.platform, 'macos');
    assert.equal(macTfRes.status, 'uploaded-to-testflight');
    assert.ok(macAltoolArgs.includes('osx'));

    const macZipPath = path.join(tempDir, 'leapterm-0.1.1-macos-arm64.zip');
    fs.writeFileSync(macZipPath, 'signed-app-zip-fixture');
    await assert.rejects(
      () =>
        promoteMacosToAppStoreConnect({
          version: '0.1.1',
          buildNumber: '18',
          action: 'testflight',
          packagePath: macZipPath,
          macosSigningConfigJson: appleSigningConfigJson,
          execFileImpl: () => {},
        }),
      /MACOS_INSTALLER_IDENTITY/,
    );

    const zipExecCalls = [];
    const macSigningWithInstaller = JSON.stringify({
      ...JSON.parse(appleSigningConfigJson),
      MACOS_INSTALLER_IDENTITY:
        '3rd Party Mac Developer Installer: OmniSolo LLC (TEAM123456)',
      MACOS_INSTALLER_CERTIFICATE_BASE64: Buffer.from(
        'fixture-p12',
        'utf8',
      ).toString('base64'),
      MACOS_INSTALLER_CERTIFICATE_PASSWORD: 'p12-password',
    });
    const macZipTfRes = await promoteMacosToAppStoreConnect({
      version: '0.1.1',
      buildNumber: '18',
      action: 'testflight',
      packagePath: macZipPath,
      macosSigningConfigJson: macSigningWithInstaller,
      execFileImpl: (cmd, args) => {
        zipExecCalls.push({ cmd, args });
        if (cmd === 'ditto') {
          const extractDir = args[3];
          fs.mkdirSync(path.join(extractDir, 'LeapTerm.app'), {
            recursive: true,
          });
        }
      },
    });
    assert.equal(macZipTfRes.status, 'uploaded-to-testflight');
    assert.ok(
      zipExecCalls.some(
        (c) =>
          c.cmd === 'productbuild' &&
          c.args.includes('--sign') &&
          c.args.includes(
            '3rd Party Mac Developer Installer: OmniSolo LLC (TEAM123456)',
          ) &&
          c.args.includes('--keychain'),
      ),
    );
    assert.ok(
      zipExecCalls.some(
        (c) => c.cmd === 'security' && c.args[0] === 'delete-keychain',
      ),
    );

    for (const prefix of [
      'MACOS_INSTALLER',
      'MACOS_DEVELOPER_ID_INSTALLER',
      'MACOS_DEVELOPER_ID',
    ]) {
      let imported = false;
      const certificateBytes = Buffer.from(`fixture-${prefix}`);
      await promoteMacosToAppStoreConnect({
        version: '0.1.1', buildNumber: '18', action: 'testflight',
        packagePath: macZipPath,
        macosSigningConfigJson: JSON.stringify({
          ...JSON.parse(appleSigningConfigJson),
          MACOS_INSTALLER_IDENTITY: 'fixture installer identity',
          MACOS_DEVELOPER_ID_CERTIFICATE_PASSWORD: 'other-certificate-password',
          [`${prefix}_CERTIFICATE_BASE64`]: certificateBytes.toString('base64'),
          [`${prefix}_CERTIFICATE_PASSWORD`]: '',
        }),
        execFileImpl: (cmd, args) => {
          if (cmd === 'ditto') fs.mkdirSync(path.join(args[3], 'LeapTerm.app'));
          if (cmd === 'security' && args[0] === 'import') {
            imported = true;
            assert.equal(args[args.indexOf('-P') + 1], '');
            assert.deepEqual(fs.readFileSync(args[1]), certificateBytes);
            if (process.platform !== 'win32') {
              assert.equal(fs.statSync(args[1]).mode & 0o777, 0o600);
              assert.equal(fs.statSync(path.dirname(args[1])).mode & 0o777, 0o700);
            }
          }
        },
      });
      assert.equal(imported, true);
    }

    for (const failedOperation of [
      'create-keychain', 'unlock-keychain', 'import', 'set-key-partition-list',
    ]) {
      const failureCalls = [];
      let privateDir;
      let keychainPassword;
      await assert.rejects(promoteMacosToAppStoreConnect({
        version: '0.1.1', buildNumber: '18', action: 'testflight',
        packagePath: macZipPath,
        macosSigningConfigJson: macSigningWithInstaller,
        execFileImpl: (cmd, args) => {
          failureCalls.push({ cmd, args });
          if (cmd === 'ditto') {
            privateDir = path.dirname(args[3]);
            fs.mkdirSync(path.join(args[3], 'LeapTerm.app'));
          }
          if (cmd === 'security' && args[0] === 'create-keychain') {
            keychainPassword = args[args.indexOf('-p') + 1];
          }
          if (cmd === 'security' && args[0] === failedOperation) {
            const error = new Error(`command failed: ${args.join(' ')} p12-password`);
            error.stderr = Buffer.from('provider diagnostic p12-password');
            throw error;
          }
        },
      }), (error) => {
        assert.equal(error.message, 'macOS installer certificate import failed');
        assert.equal(error.message.includes('p12-password'), false);
        assert.equal(error.message.includes(keychainPassword), false);
        assert.equal(error.cause, undefined);
        return true;
      });
      assert.equal(fs.existsSync(privateDir), false);
      assert.ok(failureCalls.some(({ cmd, args }) =>
        cmd === 'security' && args[0] === 'delete-keychain'));
      assert.equal(failureCalls.some(({ cmd }) => cmd === 'xcrun'), false);
    }

    const apiCalls = [];
    const storeRes = await promoteMacosToAppStoreConnect({
      version: '0.1.1',
      buildNumber: '18',
      action: 'app-store',
      automaticRelease: false,
      macosSigningConfigJson: appleSigningConfigJson,
      storeListings: TEST_STORE_LISTINGS,
      fetchImpl: async (url, opts = {}) => {
        apiCalls.push({
          url,
          method: opts.method || 'GET',
          body: opts.body ? JSON.parse(opts.body) : null,
        });
        if (url.includes('/v1/apps?')) {
          return new Response(
            JSON.stringify({ data: [{ id: 'app-1', type: 'apps' }] }),
            { status: 200 },
          );
        }
        if (url.includes('/v1/builds?')) {
          assert.ok(url.includes('MAC_OS'));
          return new Response(
            JSON.stringify({
              data: [
                {
                  id: 'build-mac-18',
                  type: 'builds',
                  attributes: { processingState: 'VALID', expired: false },
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (url.includes('/appStoreVersions?')) {
          return new Response(JSON.stringify({ data: [] }), { status: 200 });
        }
        if (url.endsWith('/v1/appStoreVersions') && opts.method === 'POST') {
          return new Response(
            JSON.stringify({
              data: { id: 'ver-mac-011', type: 'appStoreVersions' },
            }),
            { status: 201 },
          );
        }
        if (
          url.endsWith(
            '/v1/appStoreVersions/ver-mac-011/appStoreVersionLocalizations',
          ) &&
          (!opts.method || opts.method === 'GET')
        ) {
          return new Response(
            JSON.stringify({
              data: [
                {
                  id: 'loc-mac-en-us',
                  type: 'appStoreVersionLocalizations',
                  attributes: { locale: 'en-US' },
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (
          url.endsWith('/v1/appStoreVersionLocalizations/loc-mac-en-us') &&
          opts.method === 'PATCH'
        ) {
          return new Response(
            JSON.stringify({
              data: {
                id: 'loc-mac-en-us',
                type: 'appStoreVersionLocalizations',
              },
            }),
            { status: 200 },
          );
        }
        if (url.endsWith('/v1/appStoreVersionSubmissions')) {
          return new Response(
            JSON.stringify({
              data: { id: 'sub-mac-1', type: 'appStoreVersionSubmissions' },
            }),
            { status: 201 },
          );
        }
        throw new Error(`Unexpected URL: ${url}`);
      },
    });
    assert.equal(storeRes.platform, 'macos');
    assert.equal(storeRes.status, 'submitted-for-review');
    assert.equal(storeRes.asc_build_id, 'build-mac-18');
    assert.equal(storeRes.release_type, 'MANUAL');
    assert.equal(apiCalls.length, 7);

    const iosInternalRes = await promoteIosToAppStoreConnect({
      version: '0.1.1',
      buildNumber: '18',
      action: 'internal',
      ipaPath,
      iosSigningConfigJson: appleSigningConfigJson,
      execFileImpl: (cmd, args) => {
        assert.equal(cmd, 'xcrun');
        assert.ok(args.includes('--upload-app'));
        assert.ok(args.includes('ios'));
      },
    });
    assert.equal(iosInternalRes.action, 'internal');
    assert.equal(iosInternalRes.track, 'internal');
    assert.equal(iosInternalRes.status, 'uploaded-to-testflight-internal');

    for (const track of ['alpha', 'beta']) {
      const trackCalls = [];
      const trackRes = await promoteIosToAppStoreConnect({
        version: '0.1.1',
        buildNumber: '18',
        action: track,
        iosSigningConfigJson: appleSigningConfigJson,
        fetchImpl: async (url, opts = {}) => {
          trackCalls.push({ url, method: opts.method || 'GET', body: opts.body ? JSON.parse(opts.body) : null });
          if (url.includes('/v1/apps?')) {
            return new Response(
              JSON.stringify({ data: [{ id: 'app-1', type: 'apps' }] }),
              { status: 200 },
            );
          }
          if (url.includes('/v1/builds?')) {
            return new Response(
              JSON.stringify({
                data: [
                  {
                    id: 'build-ios-18',
                    type: 'builds',
                    attributes: { processingState: 'VALID', expired: false },
                  },
                ],
              }),
              { status: 200 },
            );
          }
          if (url.includes('/betaGroups?')) {
            return new Response(
              JSON.stringify({
                data: [
                  {
                    id: `internal-${track}`,
                    type: 'betaGroups',
                    attributes: { name: track, isInternalGroup: true },
                  },
                  {
                    id: `external-${track}`,
                    type: 'betaGroups',
                    attributes: { name: track.toUpperCase(), isInternalGroup: false },
                  },
                ],
              }),
              { status: 200 },
            );
          }
          if (url.includes('/v1/betaAppReviewSubmissions?')) {
            return new Response(JSON.stringify({ data: [] }), { status: 200 });
          }
          if (url.endsWith('/v1/betaAppReviewSubmissions') && opts.method === 'POST') {
            return new Response(
              JSON.stringify({ data: { id: 'review-1', type: 'betaAppReviewSubmissions' } }),
              { status: 201 },
            );
          }
          if (url.endsWith(`/v1/betaGroups/external-${track}/relationships/builds`) && opts.method === 'POST') {
            return new Response(null, { status: 204 });
          }
          throw new Error(`Unexpected TestFlight ${track} URL: ${url}`);
        },
      });
      assert.equal(trackRes.platform, 'ios');
      assert.equal(trackRes.action, track);
      assert.equal(trackRes.track, track);
      assert.equal(trackRes.asc_beta_group_id, `external-${track}`);
      assert.equal(trackRes.status, `promoted-to-testflight-${track}`);
      assert.equal(trackCalls.length, 6);
      assert.deepEqual(trackCalls.at(-1).body, {
        data: [{ type: 'builds', id: 'build-ios-18' }],
      });
    }
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('promoteAndroidToPlayStore and verifyGooglePlayStoreAccess work with service account JWT', async () => {
  const { privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
  });
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const serviceAccountJson = JSON.stringify({
    type: 'service_account',
    client_email: 'play-publisher@example-project.iam.gserviceaccount.test',
    private_key: pem,
  });

  const probeRes = await verifyGooglePlayStoreAccess({
    serviceAccountJson,
    fetchImpl: async (url, opts = {}) => {
      if (url === 'https://oauth2.googleapis.com/token') {
        return new Response(JSON.stringify({ access_token: 'ya29.fixture' }), {
          status: 200,
        });
      }
      if (url.endsWith('/edits') && opts.method === 'POST') {
        return new Response(JSON.stringify({ id: 'edit-1' }), { status: 200 });
      }
      if (url.endsWith('/edits/edit-1/tracks')) {
        return new Response(
          JSON.stringify({
            tracks: [{ track: 'internal' }, { track: 'production' }],
          }),
          { status: 200 },
        );
      }
      if (url.endsWith('/edits/edit-1') && opts.method === 'DELETE') {
        return new Response('{}', { status: 200 });
      }
      throw new Error(`Unexpected probe URL: ${url}`);
    },
  });
  assert.equal(probeRes.status, 'verified');
  assert.equal(probeRes.serviceAccount, undefined);
  assert.deepEqual(probeRes.tracks, ['internal', 'production']);

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-play-promote-'));
  try {
    const aabPath = path.join(tempDir, 'leapterm-0.1.1-android.aab');
    const aabBytes = Buffer.from('signed-aab-fixture');
    fs.writeFileSync(aabPath, aabBytes);
    const expectedSha = sha256Hex(aabBytes);

    const calls = [];
    const res = await promoteAndroidToPlayStore({
      version: '0.1.1',
      buildNumber: '18',
      track: 'internal',
      aabPath,
      serviceAccountJson,
      storeListings: TEST_STORE_LISTINGS,
      fetchImpl: async (url, opts = {}) => {
        calls.push({ url, method: opts.method || 'GET' });
        if (url === 'https://oauth2.googleapis.com/token') {
          return new Response(
            JSON.stringify({ access_token: 'ya29.fixture' }),
            { status: 200 },
          );
        }
        if (url.endsWith('/edits') && opts.method === 'POST') {
          return new Response(JSON.stringify({ id: 'edit-99' }), {
            status: 200,
          });
        }
        if (url.endsWith('/edits/edit-99/bundles') && opts.method === 'GET') {
          return new Response(JSON.stringify({ bundles: [] }), { status: 200 });
        }
        if (url.includes('/edits/edit-99/bundles?uploadType=media')) {
          return new Response(
            JSON.stringify({ versionCode: 18, sha256: expectedSha }),
            { status: 200 },
          );
        }
        if (
          url.endsWith('/edits/edit-99/listings/en-US') &&
          opts.method === 'PUT'
        ) {
          return new Response(JSON.stringify({ language: 'en-US' }), {
            status: 200,
          });
        }
        if (url.endsWith('/edits/edit-99/tracks/internal')) {
          return new Response(JSON.stringify({ track: 'internal' }), {
            status: 200,
          });
        }
        if (
          url.endsWith('/edits/edit-99:validate') ||
          url.endsWith('/edits/edit-99:commit')
        ) {
          return new Response(JSON.stringify({ id: 'edit-99' }), {
            status: 200,
          });
        }
        throw new Error(`Unexpected Play URL: ${url}`);
      },
    });
    assert.equal(res.status, 'committed');
    assert.equal(res.track, 'internal');
    assert.equal(calls.length, 8);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('self-hosted repository files and zip archive pass leak scanner and reject injected leaks', () => {
  const repoRoot = path.resolve(import.meta.dirname, '..');
  for (const forbidden of [
    'README.md',
    'LICENSE',
    'ci/native-release/README.md',
    'ci/store-listings.json',
  ]) {
    assert.equal(
      fs.existsSync(path.join(repoRoot, forbidden)),
      false,
      `leapterm-release must not contain ${forbidden}`,
    );
  }
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-selfhost-test-'));
  try {
    fs.mkdirSync(path.join(tempDir, 'relay'), { recursive: true });
    fs.writeFileSync(
      path.join(tempDir, 'relay/README.md'),
      '# Self-hosted relay\n',
    );
    fs.writeFileSync(
      path.join(tempDir, 'README.md'),
      '# LeapTerm Self-Hosted Fixture\n',
    );
    fs.writeFileSync(
      path.join(tempDir, 'START-HERE.md'),
      '# Self-host relay kit\n',
    );
    assert.deepEqual(scanDirectoryForLeaks(tempDir), []);

    const zipPath = path.join(tempDir, 'leapterm-0.1.1-self-hosted.zip');
    fs.writeFileSync(
      zipPath,
      createZipBuffer({
        'START-HERE.md': fs.readFileSync(path.join(tempDir, 'START-HERE.md')),
        'README.md': fs.readFileSync(path.join(tempDir, 'README.md')),
        'relay/README.md': fs.readFileSync(
          path.join(tempDir, 'relay/README.md'),
        ),
      }),
    );
    scanSelfHostedZipForLeaks(zipPath);

    // Inject production leak and verify scanner rejects it
    const leakyZipPath = path.join(tempDir, 'leaky.zip');
    fs.writeFileSync(
      leakyZipPath,
      createZipBuffer({
        'START-HERE.md': '# Self-host relay kit\n',
        'relay/README.md': 'SOURCE_REPO=example-org/private-source\n',
      }),
    );
    assert.throws(
      () => scanSelfHostedZipForLeaks(leakyZipPath),
      /Self-hosted archive failed leak scan/,
    );
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('buildPublicSha256Sums sorts deterministically and excludes private assets', () => {
  const sums = buildPublicSha256Sums([
    { name: 'leapterm-0.1.1-windows-x64.zip', sha256: 'b'.repeat(64) },
    { name: 'leapterm-0.1.1-linux-x64.tar.gz', sha256: 'a'.repeat(64) },
  ]);
  assert.equal(
    sums,
    `${'a'.repeat(64)}  leapterm-0.1.1-linux-x64.tar.gz\n${'b'.repeat(64)}  leapterm-0.1.1-windows-x64.zip\n`,
  );
  assertNoPrivateLeakInPublicMetadata('SHA256SUMS', sums);
});

test('resolveRolloutEnvironment maps candidate and production promotion inputs and enforces track isolation', () => {
  for (const track of ['internal', 'alpha', 'beta', 'testflight']) {
    const androidTrack = track === 'testflight' ? 'internal' : track;
    assert.equal(
      resolveRolloutEnvironment({
        rolloutEnvironment: 'auto',
        publishGithubRelease: false,
        iosStoreAction: track,
        macosStoreAction: track,
        androidStoreAction: androidTrack,
      }),
      'staging',
    );
  }
  assert.equal(
    resolveRolloutEnvironment({
      rolloutEnvironment: 'auto',
      publishGithubRelease: true,
      iosStoreAction: 'none',
      macosStoreAction: 'none',
      androidStoreAction: 'none',
    }),
    'production',
  );
  assert.equal(
    resolveRolloutEnvironment({
      rolloutEnvironment: 'auto',
      publishGithubRelease: false,
      iosStoreAction: 'app-store',
      macosStoreAction: 'none',
      androidStoreAction: 'none',
    }),
    'production',
  );
  assert.equal(
    resolveRolloutEnvironment({
      rolloutEnvironment: 'staging',
      publishGithubRelease: true,
    }),
    'staging',
  );
  assert.equal(
    resolveRolloutEnvironment({
      rolloutEnvironment: 'production',
      publishGithubRelease: false,
    }),
    'production',
  );
  assert.equal(
    resolveRolloutEnvironment({
      rolloutEnvironment: 'none',
      publishGithubRelease: true,
    }),
    'none',
  );
  assert.equal(
    resolveRolloutEnvironment({
      rolloutEnvironment: 'production',
      verifyStoreCredentialsOnly: true,
    }),
    'none',
  );
  assert.throws(
    () => resolveRolloutEnvironment({ rolloutEnvironment: 'invalid-env' }),
    /Unsupported rollout_environment/,
  );
  assert.throws(
    () =>
      assertStoreTrackIsolation({
        publishGithubRelease: true,
        iosStoreAction: 'internal',
      }),
    /Cannot publish public GitHub Release in the same promotion as pre-release store tracks/,
  );
  assert.throws(
    () =>
      assertStoreTrackIsolation({
        iosStoreAction: 'alpha',
        androidStoreAction: 'beta',
      }),
    /Cannot mix different pre-release store tracks/,
  );
  assert.throws(
    () =>
      assertStoreTrackIsolation({
        iosStoreAction: 'internal',
        androidStoreAction: 'production',
      }),
    /Cannot mix pre-release store tracks.*with public production store tracks/,
  );
  assert.throws(
    () =>
      assertStoreTrackIsolation({
        rolloutEnvironment: 'production',
        androidStoreAction: 'alpha',
      }),
    /Cannot target production rollout_environment when promoting pre-release store tracks/,
  );
});

test('buildEnvironmentRolloutPlan targets Docker Hub example-registry/private primary registry and supports GHCR', () => {
  assert.equal(PRIMARY_CONTAINER_REGISTRY, '');
  assert.equal(GHCR_CONTAINER_REGISTRY, '');

  const stagingPlan = buildEnvironmentRolloutPlan({
    environment: 'staging',
    version: 'v0.1.1',
    buildNumber: '18',
    sourceSha: '1'.repeat(40),
  });
  assert.equal(stagingPlan.environment, 'staging');
  assert.equal(stagingPlan.containerTag, 'cloud-staging-latest');
  assert.equal(
    stagingPlan.containerImage,
    'example-registry/private:cloud-staging-latest',
  );
  assert.equal(
    stagingPlan.cloudflare.api_origin,
    'https://api.staging.example.test',
  );
  assert.equal(
    stagingPlan.cloudflare.cloud_origin,
    'https://cloud.staging.example.test',
  );
  assert.equal(
    stagingPlan.container.image,
    'example-registry/private:cloud-staging-latest',
  );
  assert.equal(
    stagingPlan.container.alias_image,
    'example-registry/private:latest-staging',
  );
  assert.equal(
    stagingPlan.container.client_image,
    'example-registry/private:client-staging-latest',
  );
  assert.equal(stagingPlan.k3s.namespace, 'example-ns');
  assert.equal(stagingPlan.k3s.deployment, 'example-app-staging');
  assert.deepEqual(stagingPlan.rollout_command, [
    'bash',
    'scripts/rollout.sh',
    '--env',
    'staging',
  ]);
  assert.deepEqual(stagingPlan.prune_command, [
    'node',
    'scripts/prune-fixture.mjs',
  ]);

  const prodPlan = buildEnvironmentRolloutPlan({
    environment: 'production',
    version: '0.1.1',
    buildNumber: '18',
    sourceSha: '2'.repeat(40),
  });
  assert.equal(prodPlan.environment, 'production');
  assert.equal(prodPlan.containerTag, 'cloud-latest');
  assert.equal(prodPlan.containerImage, 'example-registry/private:cloud-latest');
  assert.equal(prodPlan.cloudflare.api_origin, 'https://api.example.test');
  assert.equal(prodPlan.cloudflare.cloud_origin, 'https://cloud.example.test');
  assert.equal(prodPlan.container.image, 'example-registry/private:cloud-latest');
  assert.equal(prodPlan.container.alias_image, 'example-registry/private:latest');
  assert.equal(prodPlan.container.client_image, 'example-registry/private:client-latest');
  assert.equal(prodPlan.k3s.namespace, 'example-ns');
  assert.equal(prodPlan.k3s.deployment, 'example-app');
  assert.deepEqual(prodPlan.rollout_command, [
    'bash',
    'scripts/rollout.sh',
    '--env',
    'production',
  ]);

  const ghcrPlan = buildEnvironmentRolloutPlan({
    environment: 'staging',
    version: '0.1.1',
    buildNumber: '18',
    sourceSha: '3'.repeat(40),
    containerRegistry: 'ghcr.io/example-org/private-cloud',
  });
  assert.equal(
    ghcrPlan.container.image,
    'ghcr.io/example-org/private-cloud:cloud-staging-latest',
  );
});

test('executeEnvironmentRollout invokes rollout.sh and configured prune script with Docker Hub and GHCR credentials', () => {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-rollout-test-'));
  try {
    fs.mkdirSync(path.join(tempRoot, 'scripts'), { recursive: true });
    fs.writeFileSync(
      path.join(tempRoot, 'scripts', 'rollout.sh'),
      '#!/usr/bin/env bash\nexit 0\n',
      { mode: 0o755 },
    );
    fs.writeFileSync(
      path.join(tempRoot, 'scripts', 'prune-fixture.mjs'),
      '#!/usr/bin/env node\n',
      { mode: 0o755 },
    );

    const calls = [];
    const result = executeEnvironmentRollout({
      environment: 'staging',
      version: '0.1.1',
      buildNumber: '18',
      sourceSha: 'a'.repeat(40),
      sourceRoot: tempRoot,
      githubToken: 'ghs_test_token',
      dockerHubUsername: 'example-user',
      dockerHubPatReadWrite: 'dckr_pat_rw_test',
      dockerHubPatReadOnly: 'dckr_pat_ro_test',
      execFileImpl: (cmd, args, opts) => {
        if (cmd === 'git') {
          if (args.includes('--show-toplevel')) return `${tempRoot}\n`;
          if (args.includes('status')) return '';
          return `${'a'.repeat(40)}\n`;
        }
        calls.push({ cmd, args, cwd: opts.cwd, env: opts.env });
      },
    });

    assert.equal(result.status, 'rolled-out');
    assert.equal(calls.length, 2);
    assert.equal(calls[0].cmd, 'bash');
    assert.deepEqual(calls[0].args, [
      'scripts/rollout.sh',
      '--env',
      'staging',
    ]);
    assert.equal(calls[0].env.LEAP_REGISTRY, 'example-registry/private');
    assert.equal(calls[0].env.DOCKER_HUB_USERNAME, 'example-user');
    assert.equal(calls[0].env.DOCKER_HUB_PAT_READ_WRITE, 'dckr_pat_rw_test');
    assert.equal(calls[0].env.DOCKER_HUB_PAT_READ_ONLY, 'dckr_pat_ro_test');
    assert.equal(calls[0].env.GITHUB_TOKEN, 'ghs_test_token');
    assert.equal(calls[1].cmd, 'node');
    assert.deepEqual(calls[1].args, ['scripts/prune-fixture.mjs']);
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('release and promote-release workflows wire staging/production rollout and Docker Hub + GHCR credentials', () => {
  const workflowsDir = path.resolve(
    import.meta.dirname,
    '../.github/workflows',
  );
  const promoteYml = fs.readFileSync(
    path.join(workflowsDir, 'promote-release.yml'),
    'utf8',
  );
  const releaseYml = fs.readFileSync(
    path.join(workflowsDir, 'release.yml'),
    'utf8',
  );

  assert.match(promoteYml, /rollout_environment:/);
  assert.match(promoteYml, /packages:\s*write/);
  assert.match(promoteYml, /PROMOTE_CONTAINER_REGISTRY:\s*\$\{\{\s*secrets\.PROMOTE_CONTAINER_REGISTRY\s*\}\}/);
  assert.match(promoteYml, /DOCKER_HUB_USERNAME:\s*\$\{\{\s*secrets\.DOCKER_HUB_USERNAME\s*\}\}/);
  assert.match(
    promoteYml,
    /DOCKER_HUB_PAT_READ_WRITE:\s*\$\{\{\s*secrets\.DOCKER_HUB_PAT_READ_WRITE\s*\}\}/,
  );
  assert.match(
    promoteYml,
    /PROMOTE_ROLLOUT_ENVIRONMENT:\s*\$\{\{\s*(?:inputs\.rollout_environment|steps\.rollout_environment\.outputs\.environment)\s*\}\}/,
  );
  assert.match(releaseYml, /-f rollout_environment=none/);
  assert.match(releaseYml, /-f publish_github_release=false/);
  assert.match(releaseYml, /PUBLISH_PUBLIC_RELEASE="true"/);
  assert.match(releaseYml, /-f publish_github_release="\$\{PUBLISH_PUBLIC_RELEASE\}"/);
});

function makeRolloutSourceFixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-rollout-guard-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, 'scripts'));
  fs.writeFileSync(path.join(root, 'scripts/rollout.sh'), '# fixture rollout\n');
  fs.writeFileSync(path.join(root, 'scripts/prune-fixture.mjs'), '// fixture prune\n');
  return root;
}

function rolloutCheckoutMock(root, { head = 'a'.repeat(40), status = '', topLevel = root, failure = '' } = {}) {
  const actions = [];
  const execFileImpl = (cmd, args) => {
    if (cmd !== 'git') {
      actions.push({ cmd, args });
      return '';
    }
    if (failure) throw new Error(failure);
    if (args.includes('--show-toplevel')) return `${topLevel}\n`;
    if (args.includes('status')) return status;
    return `${head}\n`;
  };
  return { actions, execFileImpl };
}

test('rollout rejects a local checkout at a different commit before rollout or pruning', (t) => {
  const sourceRoot = makeRolloutSourceFixture(t);
  const mock = rolloutCheckoutMock(sourceRoot, { head: 'b'.repeat(40) });
  assert.throws(() => executeEnvironmentRollout({
    environment: 'staging', version: '0.1.1', sourceSha: 'a'.repeat(40), sourceRoot,
    execFileImpl: mock.execFileImpl,
  }), /source checkout.*(?:commit|HEAD|source_sha)/i);
  assert.deepEqual(mock.actions, []);
});

test('rollout checks PROMOTE_SOURCE_ROOT against the approved source commit', (t) => {
  const sourceRoot = makeRolloutSourceFixture(t);
  const prior = process.env.PROMOTE_SOURCE_ROOT;
  process.env.PROMOTE_SOURCE_ROOT = sourceRoot;
  t.after(() => {
    if (prior === undefined) delete process.env.PROMOTE_SOURCE_ROOT;
    else process.env.PROMOTE_SOURCE_ROOT = prior;
  });
  const mock = rolloutCheckoutMock(sourceRoot, { head: 'b'.repeat(40) });
  assert.throws(() => executeEnvironmentRollout({
    environment: 'staging', version: '0.1.1', sourceSha: 'a'.repeat(40),
    execFileImpl: mock.execFileImpl,
  }), /source checkout.*(?:commit|HEAD|source_sha)/i);
  assert.deepEqual(mock.actions, []);
});

for (const [name, sourceSha] of [
  ['missing', ''], ['abbreviated', 'a'.repeat(7)], ['invalid', 'g'.repeat(40)],
]) {
  test(`rollout rejects ${name} source SHA before any subprocess`, (t) => {
    const sourceRoot = makeRolloutSourceFixture(t);
    const calls = [];
    assert.throws(() => executeEnvironmentRollout({
      environment: 'staging', version: '0.1.1', sourceSha, sourceRoot,
      execFileImpl: (cmd, args) => { calls.push({ cmd, args }); return ''; },
    }), /source_sha.*40|40.*source_sha/i);
    assert.deepEqual(calls, []);
  });
}

for (const [name, status] of [
  ['modified tracked files', ' M scripts/rollout.sh\n'],
  ['staged files', 'M  scripts/rollout.sh\n'],
  ['untracked files', '?? scripts/local-deploy.sh\n'],
  ['dirty submodules', ' m cluster-submodule\n'],
]) {
  test(`rollout rejects ${name} before rollout or pruning`, (t) => {
    const sourceRoot = makeRolloutSourceFixture(t);
    const mock = rolloutCheckoutMock(sourceRoot, { status });
    assert.throws(() => executeEnvironmentRollout({
      environment: 'staging', version: '0.1.1', sourceSha: 'a'.repeat(40), sourceRoot,
      execFileImpl: mock.execFileImpl,
    }), /source checkout.*(?:dirty|clean|changes)/i);
    assert.deepEqual(mock.actions, []);
  });
}

test('rollout rejects a directory inside another checkout root', (t) => {
  const sourceRoot = makeRolloutSourceFixture(t);
  const mock = rolloutCheckoutMock(sourceRoot, { topLevel: path.dirname(sourceRoot) });
  assert.throws(() => executeEnvironmentRollout({
    environment: 'staging', version: '0.1.1', sourceSha: 'a'.repeat(40), sourceRoot,
    execFileImpl: mock.execFileImpl,
  }), /source checkout.*root/i);
  assert.deepEqual(mock.actions, []);
});

test('rollout fails closed when checkout identity cannot be read', (t) => {
  const sourceRoot = makeRolloutSourceFixture(t);
  const mock = rolloutCheckoutMock(sourceRoot, { failure: 'mock repository read error' });
  assert.throws(() => executeEnvironmentRollout({
    environment: 'staging', version: '0.1.1', sourceSha: 'a'.repeat(40), sourceRoot,
    execFileImpl: mock.execFileImpl,
  }), /source checkout/i);
  assert.deepEqual(mock.actions, []);
});

test('rollout fails closed when no source checkout or checkout token is supplied', () => {
  const calls = [];
  assert.throws(() => executeEnvironmentRollout({
    environment: 'staging', version: '0.1.1', sourceSha: 'a'.repeat(40),
    execFileImpl: (cmd, args) => { calls.push({ cmd, args }); },
  }), /source checkout/i);
  assert.deepEqual(calls, []);
});

test('rollout fails closed when the checked source has no rollout script', (t) => {
  const sourceRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-rollout-missing-'));
  t.after(() => fs.rmSync(sourceRoot, { recursive: true, force: true }));
  const mock = rolloutCheckoutMock(sourceRoot);
  assert.throws(() => executeEnvironmentRollout({
    environment: 'staging', version: '0.1.1', sourceSha: 'a'.repeat(40), sourceRoot,
    execFileImpl: mock.execFileImpl,
  }), /source checkout.*rollout.*script/i);
  assert.deepEqual(mock.actions, []);
});

function acquiredRolloutCheckoutMock({ head = 'a'.repeat(40) } = {}) {
  const calls = [];
  let checkoutRoot = '';
  const execFileImpl = (cmd, args, opts = {}) => {
    calls.push({ cmd, args, opts });
    if (cmd !== 'git') return '';
    if (args[0] === 'init') checkoutRoot = args[1];
    if (args.includes('checkout')) {
      fs.mkdirSync(path.join(checkoutRoot, 'scripts'));
      fs.writeFileSync(path.join(checkoutRoot, 'scripts/rollout.sh'), '# fixture rollout\n');
      fs.writeFileSync(path.join(checkoutRoot, 'scripts/prune-fixture.mjs'), '// fixture prune\n');
    }
    if (args.includes('--show-toplevel')) return `${checkoutRoot}\n`;
    if (args.includes('status')) return '';
    return `${head}\n`;
  };
  return { calls, execFileImpl };
}

test('rollout acquisition keeps checkout credentials out of Git arguments and supplies fetch-only authentication', () => {
  const mockToken = 'mock-private-checkout-token';
  const mock = acquiredRolloutCheckoutMock();
  const result = executeEnvironmentRollout({
    environment: 'staging', version: '0.1.1', sourceSha: 'a'.repeat(40),
    privateToken: mockToken, githubToken: 'mock-ghcr-token', execFileImpl: mock.execFileImpl,
  });
  assert.equal(result.status, 'rolled-out');
  assert.equal(mock.calls.some(({ args }) => args.some((arg) => String(arg).includes(mockToken))), false,
    'Checkout credentials must not appear in Git arguments');
  const remote = mock.calls.find(({ args }) => args.includes('remote'));
  assert.equal(remote.args.at(-1), 'https://github.com/example-org/private-source.git');
  const fetch = mock.calls.find(({ args }) => args.includes('fetch'));
  assert.equal(fetch.args.at(-1), 'a'.repeat(40));
  assert.equal(fetch.opts.env.GIT_TERMINAL_PROMPT, '0');
  assert.equal(fetch.opts.env.GIT_CONFIG_COUNT, '1');
  assert.equal(fetch.opts.env.GIT_CONFIG_KEY_0, 'http.https://github.com/.extraheader');
  assert.equal(fetch.opts.env.GIT_CONFIG_VALUE_0,
    `AUTHORIZATION: basic ${Buffer.from(`x-access-token:${mockToken}`).toString('base64')}`);
  for (const call of mock.calls.filter(({ args }) => !args.includes('fetch'))) {
    assert.equal(call.opts.env?.GIT_CONFIG_VALUE_0, undefined);
  }
});

test('rollout verifies the acquired checkout before rollout or pruning', () => {
  const mock = acquiredRolloutCheckoutMock({ head: 'b'.repeat(40) });
  assert.throws(() => executeEnvironmentRollout({
    environment: 'staging', version: '0.1.1', sourceSha: 'a'.repeat(40),
    privateToken: 'mock-private-checkout-token', execFileImpl: mock.execFileImpl,
  }), /source checkout.*(?:commit|HEAD|source_sha)/i);
  assert.equal(mock.calls.some(({ cmd }) => cmd === 'bash' || cmd === 'node'), false);
});

test('rollout acquisition errors do not expose checkout credentials', () => {
  const mockToken = 'mock-private-checkout-token';
  assert.throws(() => executeEnvironmentRollout({
    environment: 'staging', version: '0.1.1', sourceSha: 'a'.repeat(40), privateToken: mockToken,
    execFileImpl: () => { throw new Error(`mock Git command error ${mockToken}`); },
  }), (err) => /source checkout/i.test(err.message) && !err.message.includes(mockToken));
});

function releaseWorkflowJob(filename, job) {
  const workflow = fs
    .readFileSync(path.resolve(import.meta.dirname, '../.github/workflows', filename), 'utf8')
    .replace(/\r\n/g, '\n');
  const block = workflow.match(new RegExp(`^  ${job}:\\n([\\s\\S]*?)(?=^  [a-z_]+:\\n|(?![\\s\\S]))`, 'm'));
  assert.ok(block, `Workflow job ${job} must exist`);
  return block[1];
}

function releaseWorkflowStep(job, name) {
  const step = job.split(/^      - /m).find((block) => block.startsWith(`name: ${name}\n`));
  assert.ok(step, `Workflow step ${name} must exist`);
  return step;
}

test('publication pins Node 24 before preparing public candidate bytes', () => {
  const publish = releaseWorkflowJob('release.yml', 'publish');
  const setup = publish.indexOf('uses: actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1');
  assert.ok(setup >= 0, 'Publication must pin setup-node');
  assert.match(publish.slice(setup), /node-version: '24\.21\.0'\n          package-manager-cache: false/);
  assert.ok(setup < publish.indexOf('run: bash ci/native-release/run.sh prepare-publication'));
});

test('publication retains the complete private archive before publication', () => {
  const publish = releaseWorkflowJob('release.yml', 'publish');
  const archive = releaseWorkflowStep(publish, 'Retain the complete private encrypted archive');
  assert.match(archive, /id: private_final_archive\n        run: bash ci\/native-release\/run\.sh prepare-private-final-archive/);
  assert.match(archive, /APPROVED_NATIVE_VERIFIER_SHA256: \$\{\{ steps\.publication_candidates\.outputs\.native_verifier_sha256 \}\}/);
  assert.match(archive, /APPROVED_PUBLICATION_PLAN_SHA256: \$\{\{ steps\.publication_candidates\.outputs\.publication_plan_sha256 \}\}/);
  assert.match(archive, /PRIVATE_FINAL_ARCHIVE_INPUTS_FILE: \$\{\{ vars\.PRIVATE_FINAL_ARCHIVE_INPUTS_FILE \}\}/);
  assert.doesNotMatch(archive, /(?:if|continue-on-error):/);
  assert.ok(publish.indexOf(archive) < publish.indexOf('name: Publish the verified public candidate bytes'));
});

test('publication independently reads back the complete private archive before publication', () => {
  const publish = releaseWorkflowJob('release.yml', 'publish');
  const readback = releaseWorkflowStep(publish, 'Independently read back the complete private archive');
  assert.match(readback, /id: private_final_archive_readback\n        run: bash ci\/native-release\/run\.sh verify-private-final-archive/);
  assert.doesNotMatch(readback, /(?:if|continue-on-error):/);
  assert.ok(publish.indexOf('run: bash ci/native-release/run.sh prepare-private-final-archive') < publish.indexOf(readback));
  assert.ok(publish.indexOf(readback) < publish.indexOf('name: Publish the verified public candidate bytes'));
});

test('public publication is gated on the independent private archive proof hash', () => {
  const publish = releaseWorkflowJob('release.yml', 'publish');
  const publication = releaseWorkflowStep(publish, 'Publish the verified public candidate bytes');
  assert.match(publication, /APPROVED_PRIVATE_ARCHIVE_PROOF_SHA256: \$\{\{ steps\.private_final_archive_readback\.outputs\.private_archive_proof_sha256 \}\}/);
});

test('Linux promotion resolves rollout from all actual inputs, including Apple-only promotions', () => {
  const job = releaseWorkflowJob('promote-release.yml', 'promote');
  const step = releaseWorkflowStep(job, 'Resolve environment rollout from all promotion inputs');
  assert.match(step, /id: rollout_environment/);
  const inputNames = {
    INPUT_ROLLOUT_ENVIRONMENT: 'rollout_environment', INPUT_PUBLISH_GITHUB_RELEASE: 'publish_github_release',
    INPUT_IOS_STORE_ACTION: 'ios_store_action', INPUT_MACOS_STORE_ACTION: 'macos_store_action',
    INPUT_ANDROID_STORE_ACTION: 'android_store_action', INPUT_VERIFY_STORE_CREDENTIALS_ONLY: 'verify_store_credentials_only',
  };
  for (const [envName, inputName] of Object.entries(inputNames)) {
    assert.match(step, new RegExp(`${envName}: \\$\\{\\{ inputs\\.${inputName} \\}\\}`));
  }
  const nodeScript = step.match(/^          node --input-type=module <<'NODE'\n([\s\S]+)^          NODE\s*$/m);
  assert.ok(nodeScript, 'Rollout resolver must run the shared helper');
  const script = nodeScript[1].replace(/^          /gm, '')
    .replace("import fs from 'node:fs';", '')
    .replace("import { resolveRolloutEnvironment } from './ci/promote-release.mjs';", '');
  const cases = [
    [{ INPUT_IOS_STORE_ACTION: 'internal' }, 'staging'],
    [{ INPUT_IOS_STORE_ACTION: 'alpha' }, 'staging'],
    [{ INPUT_IOS_STORE_ACTION: 'beta' }, 'staging'],
    [{ INPUT_IOS_STORE_ACTION: 'testflight' }, 'staging'],
    [{ INPUT_MACOS_STORE_ACTION: 'internal' }, 'staging'],
    [{ INPUT_IOS_STORE_ACTION: 'app-store' }, 'production'],
    [{ INPUT_MACOS_STORE_ACTION: 'app-store' }, 'production'],
    [{ INPUT_ANDROID_STORE_ACTION: 'internal' }, 'staging'],
    [{ INPUT_PUBLISH_GITHUB_RELEASE: 'true', INPUT_IOS_STORE_ACTION: 'app-store' }, 'production'],
    [{ INPUT_ROLLOUT_ENVIRONMENT: 'none', INPUT_IOS_STORE_ACTION: 'internal' }, 'none'],
    [{ INPUT_ROLLOUT_ENVIRONMENT: 'staging', INPUT_PUBLISH_GITHUB_RELEASE: 'true' }, 'staging'],
    [{ INPUT_ROLLOUT_ENVIRONMENT: 'production', INPUT_IOS_STORE_ACTION: 'app-store' }, 'production'],
    [{ INPUT_VERIFY_STORE_CREDENTIALS_ONLY: 'true', INPUT_IOS_STORE_ACTION: 'app-store' }, 'none'],
  ];
  for (const [inputs, expected] of cases) {
    const outputs = [];
    vm.runInNewContext(script, {
      fs: { appendFileSync: (file, text) => { assert.equal(file, 'mock-workflow-output'); outputs.push(text); } },
      resolveRolloutEnvironment,
      process: { env: {
        INPUT_ROLLOUT_ENVIRONMENT: 'auto', INPUT_PUBLISH_GITHUB_RELEASE: 'false',
        INPUT_IOS_STORE_ACTION: 'none', INPUT_MACOS_STORE_ACTION: 'none', INPUT_ANDROID_STORE_ACTION: 'none',
        INPUT_VERIFY_STORE_CREDENTIALS_ONLY: 'false', GITHUB_OUTPUT: 'mock-workflow-output', ...inputs,
      } },
    });
    assert.deepEqual(outputs, [`environment=${expected}\n`]);
  }
  for (const rejectedInputs of [
    { INPUT_PUBLISH_GITHUB_RELEASE: 'true', INPUT_IOS_STORE_ACTION: 'internal' },
    { INPUT_ROLLOUT_ENVIRONMENT: 'production', INPUT_IOS_STORE_ACTION: 'testflight' },
    { INPUT_IOS_STORE_ACTION: 'alpha', INPUT_ANDROID_STORE_ACTION: 'beta' },
  ]) {
    assert.throws(() =>
      vm.runInNewContext(script, {
        fs: { appendFileSync: () => {} },
        resolveRolloutEnvironment,
        process: { env: {
          INPUT_ROLLOUT_ENVIRONMENT: 'auto', INPUT_PUBLISH_GITHUB_RELEASE: 'false',
          INPUT_IOS_STORE_ACTION: 'none', INPUT_MACOS_STORE_ACTION: 'none', INPUT_ANDROID_STORE_ACTION: 'none',
          INPUT_VERIFY_STORE_CREDENTIALS_ONLY: 'false', GITHUB_OUTPUT: 'mock-workflow-output', ...rejectedInputs,
        } },
      }),
    );
  }
  const promotion = releaseWorkflowStep(job, 'Promote verified public release, Play Store track, and environment rollout');
  assert.match(promotion, /PROMOTE_ROLLOUT_ENVIRONMENT: \$\{\{ steps\.rollout_environment\.outputs\.environment \}\}/);
  assert.match(promotion, /PROMOTE_IOS_STORE_ACTION: none\n          PROMOTE_MACOS_STORE_ACTION: none/);
  assert.ok(job.indexOf(step) < job.indexOf(promotion));
});

test('Linux promotion waits for requested Apple promotions to succeed', () => {
  const job = releaseWorkflowJob('promote-release.yml', 'promote');
  assert.match(job, /needs: \[promote_apple\]/);
  assert.match(job, /needs\.promote_apple\.result == 'success' \|\| needs\.promote_apple\.result == 'skipped'/);
});

test('Linux promotion forwards the approved gateway source image repository variable', () => {
  const job = releaseWorkflowJob('promote-release.yml', 'promote');
  const promotion = releaseWorkflowStep(job, 'Promote verified public release, Play Store track, and environment rollout');
  assert.match(promotion, /^          LEAP_GATEWAY_SOURCE_IMAGE: \$\{\{ vars\.LEAP_GATEWAY_SOURCE_IMAGE \}\}$/m);
});

for (const name of ['CLOUDFLARE_API_TOKEN', 'CLOUDFLARE_ACCOUNT_ID']) {
  test(`Linux promotion forwards the existing ${name} secret selector`, () => {
    const job = releaseWorkflowJob('promote-release.yml', 'promote');
    const promotion = releaseWorkflowStep(job, 'Promote verified public release, Play Store track, and environment rollout');
    assert.match(promotion, new RegExp(`^          ${name}: \\$\\{\\{ secrets\\.${name} \\}\\}$`, 'm'));
  });
}

test('Linux promotion forwards the existing KUBECONFIG secret selector', () => {
  const job = releaseWorkflowJob('promote-release.yml', 'promote');
  const promotion = releaseWorkflowStep(job, 'Promote verified public release, Play Store track, and environment rollout');
  assert.match(promotion, /^          KUBECONFIG: \$\{\{ secrets\.KUBECONFIG \}\}$/m);
});

for (const name of Object.keys(mockRolloutCredentials)) {
  for (const [label, value] of [['missing', undefined], ['blank', ' \n\t ']]) {
    test(`rollout rejects ${label} ${name} before any subprocess`, (t) => {
      const sourceRoot = makeRolloutSourceFixture(t);
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
      const calls = [];
      assert.throws(() => executeEnvironmentRollout({
        environment: 'staging', version: '0.1.1', sourceSha: 'a'.repeat(40), sourceRoot,
        execFileImpl: (cmd, args) => { calls.push({ cmd, args }); return ''; },
      }), new RegExp(`${name}.*required`, 'i'));
      assert.deepEqual(calls, []);
    });
  }
}

function assertPrivateKubeconfig(filename, expectedBytes) {
  assert.equal(fs.statSync(filename).isFile(), true);
  if (process.platform !== 'win32') {
    assert.equal(fs.statSync(filename).mode & 0o777, 0o600);
    assert.equal(fs.statSync(path.dirname(filename)).mode & 0o777, 0o700);
  }
  if (process.getuid) assert.equal(fs.statSync(filename).uid, process.getuid());
  assert.deepEqual(fs.readFileSync(filename), expectedBytes);
}

test('rollout preserves opaque KUBECONFIG content privately and forwards Cloudflare credentials without logging', (t) => {
  const sourceRoot = makeRolloutSourceFixture(t);
  const opaque = `apiVersion: v1\nusers:\n- user:\n    token: mock-${'x'.repeat(8192)}\n  name: fixture\n\n`;
  process.env.KUBECONFIG = opaque;
  const mock = rolloutCheckoutMock(sourceRoot);
  const actions = [];
  const reported = [];
  const previousConsole = {};
  for (const name of ['log', 'error', 'warn']) {
    previousConsole[name] = console[name];
    console[name] = (...args) => { reported.push(args); };
  }
  let result;
  try {
    result = executeEnvironmentRollout({
      environment: 'staging', version: '0.1.1', sourceSha: 'a'.repeat(40), sourceRoot,
      execFileImpl: (cmd, args, opts) => {
        assert.notEqual(opts.env.KUBECONFIG, opaque);
        assertPrivateKubeconfig(opts.env.KUBECONFIG, Buffer.from(opaque));
        if (cmd === 'git') return mock.execFileImpl(cmd, args);
        assert.equal(opts.env.CLOUDFLARE_API_TOKEN, mockRolloutCredentials.CLOUDFLARE_API_TOKEN);
        assert.equal(opts.env.CLOUDFLARE_ACCOUNT_ID, mockRolloutCredentials.CLOUDFLARE_ACCOUNT_ID);
        assert.equal(args.some((arg) => String(arg).includes(opaque)), false);
        actions.push({ cmd, filename: opts.env.KUBECONFIG });
      },
    });
  } finally {
    for (const [name, value] of Object.entries(previousConsole)) console[name] = value;
  }
  assert.equal(result.status, 'rolled-out');
  assert.deepEqual(actions.map(({ cmd }) => cmd), ['bash', 'node']);
  assert.equal(actions[0].filename, actions[1].filename);
  assert.equal(fs.existsSync(actions[0].filename), false);
  assert.equal(fs.existsSync(path.dirname(actions[0].filename)), false);
  assert.deepEqual(reported, []);
  assert.equal(process.env.KUBECONFIG, opaque);
});

test('rollout copies a KUBECONFIG filename into an owned private file and preserves the original', (t) => {
  const sourceRoot = makeRolloutSourceFixture(t);
  const configuredFile = path.join(sourceRoot, 'cluster config.yaml');
  const configBytes = Buffer.from(mockRolloutCredentials.KUBECONFIG);
  fs.writeFileSync(configuredFile, configBytes, { mode: 0o640 });
  if (process.platform !== 'win32') {
    fs.chmodSync(configuredFile, 0o640);
  }
  process.env.KUBECONFIG = configuredFile;
  const mock = rolloutCheckoutMock(sourceRoot);
  let usedFile;
  const result = executeEnvironmentRollout({
    environment: 'production', version: '0.1.1', sourceSha: 'a'.repeat(40), sourceRoot,
    execFileImpl: (cmd, args, opts) => {
      assert.notEqual(opts.env.KUBECONFIG, configuredFile);
      assertPrivateKubeconfig(opts.env.KUBECONFIG, configBytes);
      if (cmd === 'git') return mock.execFileImpl(cmd, args);
      usedFile = opts.env.KUBECONFIG;
    },
  });
  assert.equal(result.status, 'rolled-out');
  assert.equal(fs.existsSync(usedFile), false);
  assert.deepEqual(fs.readFileSync(configuredFile), configBytes);
  if (process.platform !== 'win32') {
    assert.equal(fs.statSync(configuredFile).mode & 0o777, 0o640);
  }
});

for (const kind of ['directory', 'empty file']) {
  test(`rollout rejects a KUBECONFIG ${kind} before any subprocess without exposing the input`, (t) => {
    const sourceRoot = makeRolloutSourceFixture(t);
    const configuredPath = path.join(sourceRoot, `mock-private-${kind.replace(' ', '-')}`);
    if (kind === 'directory') fs.mkdirSync(configuredPath);
    else fs.writeFileSync(configuredPath, ' \n\t ');
    process.env.KUBECONFIG = configuredPath;
    const calls = [];
    assert.throws(() => executeEnvironmentRollout({
      environment: 'staging', version: '0.1.1', sourceSha: 'a'.repeat(40), sourceRoot,
      execFileImpl: (cmd, args) => { calls.push({ cmd, args }); return ''; },
    }), (error) => /KUBECONFIG.*(?:regular file|empty|required)/i.test(error.message) && !error.message.includes(configuredPath));
    assert.deepEqual(calls, []);
  });
}

for (const failingCommand of ['bash', 'node']) {
  test(`rollout removes its private KUBECONFIG when ${failingCommand} fails`, (t) => {
    const sourceRoot = makeRolloutSourceFixture(t);
    const mock = rolloutCheckoutMock(sourceRoot);
    let usedFile;
    assert.throws(() => executeEnvironmentRollout({
      environment: 'staging', version: '0.1.1', sourceSha: 'a'.repeat(40), sourceRoot,
      execFileImpl: (cmd, args, opts) => {
        if (cmd === 'git') return mock.execFileImpl(cmd, args);
        usedFile = opts.env.KUBECONFIG;
        assertPrivateKubeconfig(usedFile, Buffer.from(mockRolloutCredentials.KUBECONFIG));
        if (cmd === failingCommand) throw new Error(`mock ${cmd} failure`);
      },
    }), new RegExp(`mock ${failingCommand} failure`));
    assert.equal(fs.existsSync(usedFile), false);
    assert.equal(fs.existsSync(path.dirname(usedFile)), false);
  });
}

test('rollout removes its private KUBECONFIG when source acquisition fails', () => {
  let usedFile;
  assert.throws(() => executeEnvironmentRollout({
    environment: 'staging', version: '0.1.1', sourceSha: 'a'.repeat(40),
    privateToken: 'mock-private-checkout-token',
    execFileImpl: (cmd, args, opts) => {
      usedFile = opts.env.KUBECONFIG;
      assertPrivateKubeconfig(usedFile, Buffer.from(mockRolloutCredentials.KUBECONFIG));
      throw new Error('mock source acquisition failure');
    },
  }), /source checkout/i);
  assert.ok(usedFile);
  assert.equal(fs.existsSync(usedFile), false);
  assert.equal(fs.existsSync(path.dirname(usedFile)), false);
});

for (const name of Object.keys(mockRolloutCredentials)) {
  test(`promotion rejects missing ${name} before contacting any provider`, async (t) => {
    delete process.env[name];
    const previousFetch = globalThis.fetch;
    let providerRequests = 0;
    globalThis.fetch = async () => {
      providerRequests += 1;
      throw new Error('mock unexpected provider request before credential validation');
    };
    t.after(() => { globalThis.fetch = previousFetch; });
    await assert.rejects(promoteRelease({
      version: '0.1.1', privateToken: 'mock-private-release-token',
      publishGithubRelease: false, rolloutEnvironment: 'staging',
    }), new RegExp(`${name}.*required`, 'i'));
    assert.equal(providerRequests, 0);
  });
}

test('credential verification bypasses rollout requirements and provider mutation', async (t) => {
  for (const name of Object.keys(mockRolloutCredentials)) delete process.env[name];
  const previousLog = console.log;
  const reported = [];
  console.log = (message) => { reported.push(message); };
  t.after(() => { console.log = previousLog; });
  const result = await promoteRelease({
    version: '0.1.1', privateToken: 'mock-private-release-token',
    rolloutEnvironment: 'production', verifyStoreCredentialsOnly: true,
  });
  assert.deepEqual(result, { verified_stores: [] });
  assert.deepEqual(reported.map((message) => JSON.parse(message)), [{ verified_stores: [] }]);
});

for (const [label, pin] of [
  ['mutable tag', 'leapterm/gateway:latest'],
  ['missing repository', `@sha256:${'b'.repeat(64)}`],
  ['uppercase algorithm', `leapterm/gateway@SHA256:${'b'.repeat(64)}`],
  ['uppercase digest', `leapterm/gateway@sha256:${'B'.repeat(64)}`],
  ['short digest', `leapterm/gateway@sha256:${'b'.repeat(63)}`],
  ['leading whitespace', ` leapterm/gateway@sha256:${'b'.repeat(64)}`],
]) {
  test(`rollout rejects a gateway source image pin with ${label} before any subprocess`, (t) => {
    process.env.LEAP_GATEWAY_SOURCE_IMAGE = pin;
    const sourceRoot = makeRolloutSourceFixture(t);
    const calls = [];
    assert.throws(() => executeEnvironmentRollout({
      environment: 'staging', version: '0.1.1', sourceSha: 'a'.repeat(40), sourceRoot,
      execFileImpl: (cmd, args) => { calls.push({ cmd, args }); return ''; },
    }), (error) => /LEAP_GATEWAY_SOURCE_IMAGE.*(?:required|immutable)/i.test(error.message) && !error.message.includes(pin));
    assert.deepEqual(calls, []);
  });

  test(`promotion rejects a gateway source image pin with ${label} before contacting any provider`, async (t) => {
    process.env.LEAP_GATEWAY_SOURCE_IMAGE = pin;
    const previousFetch = globalThis.fetch;
    let providerRequests = 0;
    globalThis.fetch = async () => {
      providerRequests += 1;
      throw new Error('mock unexpected provider request before source image pin validation');
    };
    t.after(() => { globalThis.fetch = previousFetch; });
    await assert.rejects(promoteRelease({
      version: '0.1.1', privateToken: 'mock-private-release-token',
      publishGithubRelease: false, rolloutEnvironment: 'staging',
    }), (error) => /LEAP_GATEWAY_SOURCE_IMAGE.*(?:required|immutable)/i.test(error.message) && !error.message.includes(pin));
    assert.equal(providerRequests, 0);
  });
}

for (const repository of ['leapterm/gateway', 'Registry.EXAMPLE:5000/Team/Gateway_1']) {
  test(`rollout forwards a valid gateway source image pin unchanged for ${repository}`, (t) => {
    const pin = `${repository}@sha256:${'b'.repeat(64)}`;
    process.env.LEAP_GATEWAY_SOURCE_IMAGE = pin;
    const sourceRoot = makeRolloutSourceFixture(t);
    const mock = rolloutCheckoutMock(sourceRoot);
    const actions = [];
    const result = executeEnvironmentRollout({
      environment: 'staging', version: '0.1.1', sourceSha: 'a'.repeat(40), sourceRoot,
      execFileImpl: (cmd, args, opts) => {
        assert.equal(opts.env.LEAP_GATEWAY_SOURCE_IMAGE, pin);
        if (cmd === 'git') return mock.execFileImpl(cmd, args);
        actions.push(cmd);
      },
    });
    assert.equal(result.status, 'rolled-out');
    assert.deepEqual(actions, ['bash', 'node']);
  });
}

test('resolveStagingKeyringAssetName prefers leapterm-package-signing-key.gpg and falls back to leapterm-archive-keyring.gpg', async (t) => {
  assert.equal(PRIMARY_KEYRING_ASSET, 'leapterm-package-signing-key.gpg');
  assert.equal(LEGACY_KEYRING_ASSET, 'leapterm-archive-keyring.gpg');

  assert.equal(
    resolveStagingKeyringAssetName(
      new Map([['leapterm-package-signing-key.gpg', { name: 'leapterm-package-signing-key.gpg' }]]),
    ),
    'leapterm-package-signing-key.gpg',
  );
  assert.equal(
    resolveStagingKeyringAssetName(
      new Map([
        ['leapterm-package-signing-key.gpg', { name: 'leapterm-package-signing-key.gpg' }],
        ['leapterm-archive-keyring.gpg', { name: 'leapterm-archive-keyring.gpg' }],
      ]),
    ),
    'leapterm-package-signing-key.gpg',
  );
  assert.equal(
    resolveStagingKeyringAssetName(
      new Map([['leapterm-archive-keyring.gpg', { name: 'leapterm-archive-keyring.gpg' }]]),
    ),
    'leapterm-archive-keyring.gpg',
  );
  assert.equal(resolveStagingKeyringAssetName(new Map()), 'leapterm-package-signing-key.gpg');

  const downloadedUrls = [];
  const previousFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    downloadedUrls.push(String(url));
    if (String(url).endsWith('/releases/tags/v0.1.1')) {
      return new Response(
        JSON.stringify({
          assets: [
            {
              name: 'leapterm-package-signing-key.gpg',
              url: 'https://api.github.com/repos/example-org/private-source/releases/assets/101',
            },
          ],
        }),
        { status: 200 },
      );
    }
    if (String(url).endsWith('/releases/assets/101')) {
      return new Response(Buffer.from('mock-gpg-keyring-bytes'), { status: 200 });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };
  t.after(() => {
    globalThis.fetch = previousFetch;
  });

  await assert.rejects(
    promoteRelease({
      version: '0.1.1',
      privateToken: 'mock-private-token',
      publishGithubRelease: false,
      rolloutEnvironment: 'none',
    }),
    /missing required asset: download-links\.json/,
  );
  assert.ok(
    downloadedUrls.includes('https://api.github.com/repos/example-org/private-source/releases/assets/101'),
    'promoteRelease must download leapterm-package-signing-key.gpg when present on the staging release',
  );
});

test('buildPrivateIosStorageKeys supports option1 private/receipts keys and legacy fallback paths', () => {
  const option1Keys = buildPrivateIosStorageKeys({
    version: 'v0.1.1',
    buildNumber: '18',
    runId: '100',
    runAttempt: '1',
    proof: 'abc123proof',
    releaseRoute: 'option1',
  });
  assert.equal(option1Keys.basePrefix, 'releases/v0.1.1/18/100-1');
  assert.equal(option1Keys.prefix, 'releases/v0.1.1/18/100-1/option1');
  assert.equal(
    option1Keys.ipaKey,
    'releases/v0.1.1/18/100-1/option1/private/leapterm-0.1.1-ios-private.ipa',
  );
  assert.equal(
    option1Keys.receiptKey,
    'releases/v0.1.1/18/100-1/option1/receipts/ios-private-artifact.json',
  );
  assert.ok(
    option1Keys.ipaKeys.includes(
      'releases/v0.1.1/18/100-1/option1/private/leapterm-0.1.1-ios-private.ipa',
    ),
  );
  assert.ok(
    option1Keys.ipaKeys.includes(
      'releases/v0.1.1/18/100-1/option1/private-artifacts/leapterm-0.1.1-ios-private.ipa',
    ),
  );
  assert.ok(
    option1Keys.ipaKeys.includes(
      'releases/v0.1.1/18/100-1/private-artifacts/leapterm-0.1.1-ios-private.ipa',
    ),
  );
  assert.ok(
    option1Keys.receiptKeys.includes(
      'releases/v0.1.1/18/100-1/option1/receipts/ios-private-artifact.json',
    ),
  );
  assert.ok(
    option1Keys.receiptKeys.includes(
      'releases/v0.1.1/18/100-1/github-receipts/abc123proof/ios-private-artifact-receipt.json',
    ),
  );

  const legacyKeys = buildPrivateIosStorageKeys({
    version: '0.1.1',
    buildNumber: '18',
    runId: '100',
    attempt: '1',
    proof: 'abc123proof',
    releaseRoute: 'legacy-acceptance',
  });
  assert.equal(legacyKeys.prefix, 'releases/v0.1.1/18/100-1');
  assert.equal(
    legacyKeys.ipaKey,
    'releases/v0.1.1/18/100-1/private-artifacts/leapterm-0.1.1-ios-private.ipa',
  );
  assert.equal(
    legacyKeys.receiptKey,
    'releases/v0.1.1/18/100-1/github-receipts/abc123proof/ios-private-artifact-receipt.json',
  );
  assert.ok(
    legacyKeys.ipaKeys.includes(
      'releases/v0.1.1/18/100-1/option1/private/leapterm-0.1.1-ios-private.ipa',
    ),
  );
  assert.ok(
    legacyKeys.receiptKeys.includes(
      'releases/v0.1.1/18/100-1/option1/receipts/ios-private-artifact.json',
    ),
  );
  assert.equal(option1Keys.channel, 'internal');
  assert.equal(option1Keys.storeEnvironment, 'test_store');

  const alphaKeys = buildPrivateIosStorageKeys({
    version: 'v0.1.1',
    buildNumber: '18',
    runId: '100',
    runAttempt: '1',
    proof: 'abc123proof',
    releaseRoute: 'option1',
    channel: 'alpha',
  });
  assert.equal(alphaKeys.channel, 'alpha');
  assert.equal(alphaKeys.storeEnvironment, 'production');
  assert.equal(alphaKeys.ipaName, 'leapterm-0.1.1-ios-alpha.ipa');
  assert.equal(alphaKeys.receiptAssetName, 'ios-alpha-artifact-receipt.json');
  assert.equal(
    alphaKeys.ipaKey,
    'releases/v0.1.1/18/100-1/option1/private/leapterm-0.1.1-ios-alpha.ipa',
  );
  assert.ok(
    alphaKeys.ipaKeys.includes(
      'releases/v0.1.1/18/100-1/option1/private-artifacts/leapterm-0.1.1-ios-alpha.ipa',
    ),
  );
  assert.ok(
    alphaKeys.receiptKeys.includes(
      'releases/v0.1.1/18/100-1/option1/github-receipts/abc123proof/ios-alpha-artifact-receipt.json',
    ),
  );
});

test('mergeAppleSigningConfig overlays fresh APPLE_CONFIG credentials without clobbering existing certificates', () => {
  const base = JSON.stringify({
    IOS_DISTRIBUTION_CERTIFICATE_BASE64: 'existing-cert-b64',
    APP_STORE_CONNECT_KEY_ID: 'STALEKEY12',
    IOS_PROVISIONING_PROFILE_BASE64: 'stale-profile-b64',
  });
  const appleConfig = JSON.stringify({
    APP_STORE_CONNECT_KEY_ID: 'FRESHKEY34',
    APP_STORE_CONNECT_ISSUER_ID: 'fresh-issuer',
    APP_STORE_CONNECT_API_KEY_BASE64: 'fresh-api-key-b64',
    IOS_PROVISIONING_PROFILE_BASE64: 'fresh-profile-b64',
    MACOS_TEAM_ID: '   ',
  });
  const merged = JSON.parse(mergeAppleSigningConfig(base, appleConfig));
  assert.equal(merged.IOS_DISTRIBUTION_CERTIFICATE_BASE64, 'existing-cert-b64');
  assert.equal(merged.APP_STORE_CONNECT_KEY_ID, 'FRESHKEY34');
  assert.equal(merged.APP_STORE_CONNECT_ISSUER_ID, 'fresh-issuer');
  assert.equal(merged.APP_STORE_CONNECT_API_KEY_BASE64, 'fresh-api-key-b64');
  assert.equal(merged.IOS_PROVISIONING_PROFILE_BASE64, 'fresh-profile-b64');
  assert.equal(merged.MACOS_TEAM_ID, undefined);
  assert.equal(mergeAppleSigningConfig(base, ''), base);
});

test('verifyAllReleaseBuildsReady checks all 9 public targets and signed assets without requiring self-hosted zip', () => {
  const { stagingLinks, stagingProvenance } = makeStagingFixtures('0.1.1');
  const assetNames = new Set([
    'download-links.json',
    'leapterm-0.1.1-release-provenance.json',
    'leapterm-0.1.1-release-provenance.json.sig',
    PRIMARY_KEYRING_ASSET,
  ]);
  for (const item of stagingLinks.downloads) {
    if (PUBLIC_TARGETS.includes(item.target)) {
      assetNames.add(item.name);
      assetNames.add(`${item.name}.sha256`);
      assetNames.add(`${item.name}.sha256.sig`);
    }
  }

  const fullCheck = verifyAllReleaseBuildsReady({
    downloadLinks: stagingLinks,
    provenance: stagingProvenance,
    assetsByName: assetNames,
    version: '0.1.1',
  });
  assert.equal(fullCheck.ready, true);
  assert.deepEqual(fullCheck.missingTargets, []);
  assert.deepEqual(fullCheck.missingProvenanceTargets, []);
  assert.deepEqual(fullCheck.missingAssets, []);

  const fastLinks = {
    ...stagingLinks,
    downloads: stagingLinks.downloads.filter((a) => !['windows', 'macos'].includes(a.target)),
  };
  const fastProv = {
    ...stagingProvenance,
    artifacts: stagingProvenance.artifacts.filter((a) => !['windows', 'macos'].includes(a.target)),
  };
  const partialCheck = verifyAllReleaseBuildsReady({
    downloadLinks: fastLinks,
    provenance: fastProv,
    assetsByName: assetNames,
    version: '0.1.1',
  });
  assert.equal(partialCheck.ready, false);
  assert.deepEqual(partialCheck.missingTargets, ['windows', 'macos']);
  assert.deepEqual(partialCheck.missingProvenanceTargets, ['windows', 'macos']);

  const pubFastLinks = filterPublicDownloadLinks(fastLinks, undefined, null, {
    allowPartialWave: true,
  });
  assert.equal(pubFastLinks.artifacts.length, PUBLIC_TARGETS.length - 2);
});

test('mergeWaveStagingMetadata combines fast and slow wave releases and enforces matching source_sha', () => {
  const { stagingLinks, stagingProvenance } = makeStagingFixtures('0.1.1');
  const fastTargets = new Set([
    'linux',
    'android',
    'android-arm',
    'android-arm64',
    'android-x64',
    'agent-deb',
    'agent-rpm',
    'services-linux',
    'flutter-web',
    'workstation-web',
    'android-aab',
  ]);
  const slowTargets = new Set([
    'windows',
    'macos',
    'services-windows',
    'services-macos',
  ]);

  const makeWaveAssets = (downloads, includeSelfHosted) => {
    const assets = [
      { name: 'download-links.json', url: 'https://example.test/dl' },
      { name: 'leapterm-0.1.1-release-provenance.json', url: 'https://example.test/prov' },
      { name: 'leapterm-0.1.1-release-provenance.json.sig', url: 'https://example.test/prov.sig' },
      { name: PRIMARY_KEYRING_ASSET, url: 'https://example.test/key' },
    ];
    for (const item of downloads) {
      if (PUBLIC_TARGETS.includes(item.target)) {
        assets.push({ name: item.name, url: `https://example.test/${item.name}` });
        assets.push({ name: `${item.name}.sha256`, url: `https://example.test/${item.name}.sha256` });
        assets.push({ name: `${item.name}.sha256.sig`, url: `https://example.test/${item.name}.sha256.sig` });
      }
    }
    if (includeSelfHosted) {
      assets.push({ name: stagingLinks.self_hosted.name, url: 'https://example.test/sh.zip' });
      assets.push({ name: `${stagingLinks.self_hosted.name}.sha256`, url: 'https://example.test/sh.zip.sha256' });
    }
    return assets;
  };

  const fastDownloads = stagingLinks.downloads.filter((a) => fastTargets.has(a.target));
  const slowDownloads = stagingLinks.downloads.filter((a) => slowTargets.has(a.target));

  const fastWave = {
    tag: 'v0.1.1-fast',
    downloadLinks: {
      ...stagingLinks,
      tag: 'v0.1.1-fast',
      downloads: fastDownloads,
      ios_delivery: { action: 'skip', channel: 'none', status: 'skipped-in-wave' },
    },
    provenance: {
      ...stagingProvenance,
      artifacts: stagingProvenance.artifacts.filter((a) => fastTargets.has(a.target)),
    },
    assets: makeWaveAssets(fastDownloads, true),
  };

  const slowWave = {
    tag: 'v0.1.1-slow',
    downloadLinks: {
      version: '0.1.1',
      build_number: 18,
      tag: 'v0.1.1-slow',
      downloads: slowDownloads,
      ios_delivery: stagingLinks.ios_delivery,
    },
    provenance: {
      ...stagingProvenance,
      artifacts: stagingProvenance.artifacts.filter((a) => slowTargets.has(a.target)),
    },
    assets: makeWaveAssets(slowDownloads, false),
  };

  const fastOnly = mergeWaveStagingMetadata({
    wavePayloads: [fastWave],
    version: '0.1.1',
  });
  assert.equal(fastOnly.isCompleteWaveSet, false);

  const merged = mergeWaveStagingMetadata({
    wavePayloads: [fastWave, slowWave],
    version: '0.1.1',
  });
  assert.equal(merged.isCompleteWaveSet, true);
  assert.equal(merged.stagingLinks.tag, 'v0.1.1');
  assert.equal(merged.stagingLinks.self_hosted, undefined);
  assert.equal(merged.stagingLinks.ios_delivery.action, 'upload');

  const pubLinks = filterPublicDownloadLinks(merged.stagingLinks);
  assert.equal(pubLinks.artifacts.length, PUBLIC_TARGETS.length);

  assert.throws(
    () =>
      mergeWaveStagingMetadata({
        wavePayloads: [
          fastWave,
          {
            ...slowWave,
            provenance: { ...slowWave.provenance, source_sha: '3'.repeat(40) },
          },
        ],
        version: '0.1.1',
      }),
    /source_sha mismatch/,
  );
});

test('parseInternalTesterEmails parses comma-separated emails and syncs TestFlight internal testers', async () => {
  assert.deepEqual(parseInternalTesterEmails(''), []);
  assert.deepEqual(parseInternalTesterEmails('   ,  '), []);
  assert.deepEqual(
    parseInternalTesterEmails(
      ' Alice@Example.com , bob@example.com, alice@example.com , ',
    ),
    ['alice@example.com', 'bob@example.com'],
  );
  assert.throws(
    () => parseInternalTesterEmails('alice@example.com, invalid-email'),
    /Invalid email in INTERNAL_TESTER_EMAILS/,
  );

  const { privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const appleSigningConfigJson = JSON.stringify({
    APP_STORE_CONNECT_KEY_ID: 'ABC1234567',
    APP_STORE_CONNECT_ISSUER_ID: '00000000-0000-0000-0000-000000000001',
    APP_STORE_CONNECT_API_KEY_BASE64: Buffer.from(pem, 'utf8').toString('base64'),
  });

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-internal-testers-'));
  try {
    const ipaPath = path.join(tempDir, 'leapterm-0.1.1-ios-private.ipa');
    fs.writeFileSync(ipaPath, 'signed-ipa-fixture');

    const apiCalls = [];
    const res = await promoteIosToAppStoreConnect({
      version: '0.1.1',
      buildNumber: '25',
      action: 'internal',
      ipaPath,
      iosSigningConfigJson: appleSigningConfigJson,
      internalTesterEmails: 'alice@example.com, bob@example.com',
      execFileImpl: (cmd, args) => {
        assert.equal(cmd, 'xcrun');
        assert.ok(args.includes('--upload-app'));
      },
      fetchImpl: async (url, opts = {}) => {
        apiCalls.push({
          url,
          method: opts.method || 'GET',
          body: opts.body ? JSON.parse(opts.body) : null,
        });
        if (url.includes('/v1/apps?filter[bundleId]=com.leapterm.app')) {
          return new Response(
            JSON.stringify({ data: [{ id: 'app-1', type: 'apps' }] }),
            { status: 200 },
          );
        }
        if (url.endsWith('/v1/apps/app-1/betaGroups?limit=200')) {
          return new Response(
            JSON.stringify({
              data: [
                {
                  id: 'internal-grp-1',
                  type: 'betaGroups',
                  attributes: { name: 'Internal', isInternalGroup: true },
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (url.endsWith('/v1/betaGroups/internal-grp-1/betaTesters?limit=200')) {
          return new Response(
            JSON.stringify({
              data: [
                {
                  id: 'tester-charlie',
                  type: 'betaTesters',
                  attributes: { email: 'charlie@example.com' },
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (url.includes('/v1/betaTesters?filter[email]=alice%40example.com')) {
          return new Response(
            JSON.stringify({
              data: [
                {
                  id: 'tester-alice',
                  type: 'betaTesters',
                  attributes: { email: 'alice@example.com' },
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (
          url.endsWith('/v1/betaGroups/internal-grp-1/relationships/betaTesters') &&
          opts.method === 'POST'
        ) {
          return new Response(null, { status: 204 });
        }
        if (url.includes('/v1/betaTesters?filter[email]=bob%40example.com')) {
          return new Response(JSON.stringify({ data: [] }), { status: 200 });
        }
        if (url.endsWith('/v1/betaTesters') && opts.method === 'POST') {
          return new Response(
            JSON.stringify({ data: { id: 'tester-bob', type: 'betaTesters' } }),
            { status: 201 },
          );
        }
        throw new Error(`Unexpected ASC URL: ${url}`);
      },
    });

    assert.equal(res.status, 'uploaded-to-testflight-internal');
    assert.equal(res.asc_internal_beta_group_id, 'internal-grp-1');
    assert.deepEqual(res.internal_testers_synced, [
      'alice@example.com',
      'bob@example.com',
    ]);
    assert.equal(apiCalls.length, 7);
    assert.deepEqual(
      apiCalls.find((c) => c.url.endsWith('/relationships/betaTesters'))?.body,
      { data: [{ type: 'betaTesters', id: 'tester-alice' }] },
    );
    assert.deepEqual(
      apiCalls.find((c) => c.url.endsWith('/v1/betaTesters'))?.body,
      {
        data: {
          type: 'betaTesters',
          attributes: { email: 'bob@example.com' },
          relationships: {
            betaGroups: {
              data: [{ type: 'betaGroups', id: 'internal-grp-1' }],
            },
          },
        },
      },
    );
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }

  const workflow = fs.readFileSync(
    path.resolve(import.meta.dirname, '..', '.github/workflows/promote-release.yml'),
    'utf8',
  );
  assert.match(
    workflow,
    /INTERNAL_TESTER_EMAILS:\s*\$\{\{\s*secrets\.INTERNAL_TESTER_EMAILS\s*\}\}/,
  );
  assert.match(
    workflow,
    /ADMIN_OPERATOR_ROLES:\s*\$\{\{\s*secrets\.ADMIN_OPERATOR_ROLES\s*\}\}/,
  );
});

test('install.sh is parsed from GitHub API json response and decoded from base64', () => {
  const mockApiContent = Buffer.from('#!/usr/bin/env bash\necho "installing leap-agent"\n').toString('base64');
  const mockJson = { content: mockApiContent };
  const decoded = Buffer.from(mockJson.content, 'base64').toString('utf8');
  assert.equal(decoded, '#!/usr/bin/env bash\necho "installing leap-agent"\n');
});

test('promoteRelease locates draft or past release in staging by expectedBuildNumber', async (t) => {
  const previousFetch = globalThis.fetch;
  const requestedUrls = [];
  globalThis.fetch = async (url) => {
    requestedUrls.push(String(url));
    if (String(url).endsWith('/releases/tags/v0.1.1-b48')) {
      return new Response(null, { status: 404 });
    }
    if (String(url).endsWith('/releases/tags/v0.1.1-48')) {
      return new Response(null, { status: 404 });
    }
    if (String(url).endsWith('/releases/tags/v0.1.1')) {
      return new Response(null, { status: 404 });
    }
    if (String(url).endsWith('/releases?per_page=100')) {
      return new Response(
        JSON.stringify([
          {
            id: 999,
            tag_name: 'v0.1.1-b48',
            name: 'LeapTerm v0.1.1 (Build 48)',
            draft: true,
            assets: [
              {
                name: 'leapterm-package-signing-key.gpg',
                url: 'https://api.github.com/repos/example-org/private-source/releases/assets/201',
              },
            ],
          },
        ]),
        { status: 200 },
      );
    }
    if (String(url).endsWith('/releases/assets/201')) {
      return new Response(Buffer.from('mock-gpg-keyring-bytes'), { status: 200 });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };
  t.after(() => {
    globalThis.fetch = previousFetch;
  });

  await assert.rejects(
    promoteRelease({
      version: '0.1.1',
      expectedBuildNumber: '48',
      privateToken: 'mock-private-token',
      stagingRepo: 'example-org/private-source',
      publishGithubRelease: false,
      rolloutEnvironment: 'none',
    }),
    /missing required asset: download-links\.json/,
  );
  assert.ok(
    requestedUrls.some((u) => u.includes('/releases?per_page=100')),
    'promoteRelease should query staging releases list to locate past/draft release by build number',
  );
});

test('promoteRelease proceeds to store promotion when no wave staging tags exist and publishGithubRelease is false', async (t) => {
  const previousFetch = globalThis.fetch;
  const requestedUrls = [];
  globalThis.fetch = async (url) => {
    requestedUrls.push(String(url));
    if (String(url).includes('/releases/tags/')) {
      return { ok: false, status: 404, statusText: 'Not Found' };
    }
    if (String(url).includes('/releases?per_page=100')) {
      return {
        ok: true,
        status: 200,
        json: async () => [],
      };
    }
    throw new Error(`Unexpected URL: ${url}`);
  };
  t.after(() => {
    globalThis.fetch = previousFetch;
  });

  await assert.rejects(
    promoteRelease({
      version: '0.1.4',
      expectedBuildNumber: '68',
      privateToken: 'mock-private-token',
      stagingRepo: 'example-org/private-source',
      publishGithubRelease: false,
      iosStoreAction: 'internal',
      rolloutEnvironment: 'none',
    }),
    /Private stage release not found on staging repository for iOS IPA retrieval/,
  );
});

test('verifyAllReleaseBuildsReady succeeds without self-hosted assets even if legacy metadata mentions self_hosted', () => {
  const version = '0.1.1';
  const downloads = PUBLIC_TARGETS.map((target) => ({
    target,
    name: `leapterm-${version}-${target}`,
    sha256: 'a'.repeat(64),
  }));
  const artifacts = downloads.map((d) => ({
    target: d.target,
    name: d.name,
    sha256: d.sha256,
  }));
  const assetsByName = new Set([
    'download-links.json',
    `leapterm-${version}-release-provenance.json`,
    `leapterm-${version}-release-provenance.json.sig`,
    PRIMARY_KEYRING_ASSET,
  ]);
  for (const d of downloads) {
    assetsByName.add(d.name);
    assetsByName.add(`${d.name}.sha256`);
    assetsByName.add(`${d.name}.sha256.sig`);
  }
  const readiness = verifyAllReleaseBuildsReady({
    downloadLinks: {
      version,
      downloads,
      self_hosted: { name: `leapterm-${version}-self-hosted.zip` },
    },
    provenance: { version, artifacts },
    assetsByName,
    version,
  });
  assert.equal(readiness.ready, true);
  assert.deepEqual(readiness.missingTargets, []);
  assert.deepEqual(readiness.missingAssets, []);
});

test('promoteAndroidToPlayStore falls back to status draft on draft apps', async () => {
  const { privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
  });
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const serviceAccountJson = JSON.stringify({
    type: 'service_account',
    client_email: 'play-publisher@example-project.iam.gserviceaccount.test',
    private_key: pem,
  });

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-play-promote-fallback-'));
  try {
    const aabPath = path.join(tempDir, 'leapterm-0.1.1-android.aab');
    fs.writeFileSync(aabPath, Buffer.from('signed-aab-fixture'));

    const calls = [];
    const res = await promoteAndroidToPlayStore({
      version: '0.1.1',
      buildNumber: '19',
      track: 'production',
      aabPath,
      serviceAccountJson,
      storeListings: TEST_STORE_LISTINGS,
      fetchImpl: async (url, opts = {}) => {
        calls.push({ url, method: opts.method || 'GET' });
        if (url === 'https://oauth2.googleapis.com/token') {
          return new Response(JSON.stringify({ access_token: 'ya29.fixture' }), { status: 200 });
        }
        if (url.endsWith('/edits') && opts.method === 'POST') {
          return new Response(JSON.stringify({ id: 'edit-draft-test' }), { status: 200 });
        }
        if (url.endsWith('/edits/edit-draft-test/bundles') && opts.method === 'GET') {
          return new Response(JSON.stringify({ bundles: [{ versionCode: 19, sha256: sha256Hex(fs.readFileSync(aabPath)) }] }), { status: 200 });
        }
        if (url.endsWith('/edits/edit-draft-test/listings/en-US') && opts.method === 'PUT') {
          return new Response(JSON.stringify({ language: 'en-US' }), { status: 200 });
        }
        if (url.endsWith('/tracks/production') && opts.method === 'PUT') {
          const body = JSON.parse(opts.body);
          if (body.releases[0].status === 'completed') {
            // First attempt with completed status
            return new Response('{}', { status: 200 });
          }
          if (body.releases[0].status === 'draft') {
            // Second attempt with draft status
            return new Response('{}', { status: 200 });
          }
        }
        if (url.endsWith('/edits/edit-draft-test:validate') && opts.method === 'POST') {
          // If first attempt, throw draft app error
          const lastPut = calls.filter((c) => c.url.includes('/tracks/production')).length;
          if (lastPut === 1) {
            return new Response(
              JSON.stringify({ error: { message: 'Only releases with status draft may be created on draft app.' } }),
              { status: 400 },
            );
          }
          return new Response('{}', { status: 200 });
        }
        if (url.endsWith('/edits/edit-draft-test:commit') && opts.method === 'POST') {
          return new Response('{}', { status: 200 });
        }
        throw new Error(`Unexpected URL: ${url}`);
      },
    });
    assert.equal(res.platform, 'android');
    assert.equal(res.track, 'production');
    assert.equal(res.status, 'committed');
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('resolvePrivateStageRelease finds candidate by buildNumber and runId', async () => {
  const version = '0.1.1';
  const buildNumber = '50';
  const runId = '39752987222';
  const attempt = '1';
  const ipaKey = `releases/v${version}/${buildNumber}/${runId}-${attempt}/option1/private-artifacts/leapterm-${version}-ios-private.ipa`;
  const ipaObjName = `object-${sha256Hex(Buffer.from(ipaKey, 'utf8'))}.bin`;

  const mockStageReleases = [
    {
      id: 101,
      tag_name: 'ci-stage/application-39730105381-1',
      assets: [{ name: 'object-dummy.bin' }],
    },
    {
      id: 102,
      tag_name: `ci-stage/application-${runId}-${attempt}`,
      assets: [{ name: ipaObjName }],
    },
  ];

  const fetchImpl = async (url) => {
    assert.ok(url.includes('/releases?per_page=100'));
    return new Response(JSON.stringify(mockStageReleases), { status: 200 });
  };

  const byRun = await resolvePrivateStageRelease({
    stagingRepo: 'example-org/private-repo',
    privateToken: 'dummy-token',
    version,
    runId,
    fetchImpl,
  });
  assert.ok(byRun);
  assert.equal(byRun.runId, runId);
  assert.equal(byRun.stageRelease.id, 102);

  const byBuild = await resolvePrivateStageRelease({
    stagingRepo: 'example-org/private-repo',
    privateToken: 'dummy-token',
    version,
    buildNumber,
    fetchImpl,
  });
  assert.ok(byBuild);
  assert.equal(byBuild.runId, runId);
  assert.equal(byBuild.stageRelease.id, 102);

  const notFound = await resolvePrivateStageRelease({
    stagingRepo: 'example-org/private-repo',
    privateToken: 'dummy-token',
    version,
    buildNumber: '999',
    fetchImpl,
  });
  assert.equal(notFound, null);
});

test('promoteIosToAppStoreConnect sanitizes script shebang from flutter_assets and re-signs candidate before upload', async () => {
  const { privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const appleSigningConfigJson = JSON.stringify({
    APP_STORE_CONNECT_KEY_ID: 'KEY1234567',
    APP_STORE_CONNECT_ISSUER_ID: '11111111-2222-3333-4444-555555555555',
    APP_STORE_CONNECT_API_KEY_BASE64: Buffer.from(pem, 'utf8').toString('base64'),
    IOS_DISTRIBUTION_CERTIFICATE_BASE64: Buffer.from('mock-p12-data').toString('base64'),
    IOS_DISTRIBUTION_CERTIFICATE_PASSWORD: 'mock-p12-password',
  });

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-ios-sanitize-'));
  try {
    const ipaPath = path.join(tempDir, 'candidate.ipa');
    const zipBuf = createZipBuffer({
      'Payload/Runner.app/Info.plist': 'plist-data',
      'Payload/Runner.app/Frameworks/App.framework/flutter_assets/assets/ai-task-cache-keep-alive.txt':
        '#!/bin/sh\necho "running keep alive"\n',
    });
    fs.writeFileSync(ipaPath, zipBuf);

    const executedCommands = [];
    let sanitizedContent = null;

    const res = await promoteIosToAppStoreConnect({
      version: '0.1.1',
      buildNumber: '50',
      action: 'testflight',
      ipaPath,
      iosSigningConfigJson: appleSigningConfigJson,
      execFileImpl: (cmd, args) => {
        executedCommands.push({ cmd, args });
        if (cmd === 'ditto' && args[0] === '-x') {
          // Simulate extraction by creating the structure in destination
          const dest = args[3];
          const badDir = path.join(
            dest,
            'Payload/Runner.app/Frameworks/App.framework/flutter_assets/assets',
          );
          fs.mkdirSync(badDir, { recursive: true });
          fs.writeFileSync(
            path.join(badDir, 'ai-task-cache-keep-alive.txt'),
            '#!/bin/sh\necho "running keep alive"\n',
            'utf8',
          );
        }
        if (cmd === 'security' && args[0] === 'find-identity') {
          return '  1) 1234567890ABCDEF1234567890ABCDEF12345678 "Apple Distribution: OmniSolo LLC (TEAM123)"\n     1 valid identities found';
        }
        if (cmd === 'ditto' && args[0] === '-c') {
          const payloadDir = args[3];
          const file = path.join(
            payloadDir,
            'Runner.app/Frameworks/App.framework/flutter_assets/assets/ai-task-cache-keep-alive.txt',
          );
          if (fs.existsSync(file)) {
            sanitizedContent = fs.readFileSync(file, 'utf8');
          }
          fs.writeFileSync(args[4], 'sanitized-ipa-bytes');
        }
      },
    });

    assert.equal(res.status, 'uploaded-to-testflight');
    assert.ok(sanitizedContent, 'Sanitized content must have been captured');
    assert.ok(!sanitizedContent.startsWith('#!'), 'Shebang must be removed');
    assert.ok(sanitizedContent.includes('echo "running keep alive"'), 'Script body preserved');

    const secImports = executedCommands.filter(
      (c) => c.cmd === 'security' && c.args[0] === 'import',
    );
    assert.equal(secImports.length, 1);

    const codesigns = executedCommands.filter((c) => c.cmd === 'codesign');
    assert.ok(codesigns.length >= 2, 'Must sign App.framework and Runner.app');
    assert.ok(codesigns.some((c) => c.args.some((a) => a.includes('App.framework'))));
    assert.ok(codesigns.some((c) => c.args.some((a) => a.includes('Runner.app'))));

    const uploads = executedCommands.filter(
      (c) => c.cmd === 'xcrun' && c.args.includes('--upload-app'),
    );
    assert.equal(uploads.length, 1);
    const uploadedFile = uploads[0].args[uploads[0].args.indexOf('--file') + 1];
    assert.ok(uploadedFile.includes('sanitized.ipa'));
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('promoteIosToAppStoreConnect uploads distinct alpha IPA build with production store configuration and assigns to alpha beta group', async () => {
  const { privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const appleSigningConfigJson = JSON.stringify({
    APP_STORE_CONNECT_KEY_ID: 'KEY1234567',
    APP_STORE_CONNECT_ISSUER_ID: '11111111-2222-3333-4444-555555555555',
    APP_STORE_CONNECT_API_KEY_BASE64: Buffer.from(pem, 'utf8').toString('base64'),
  });

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-ios-alpha-'));
  try {
    const alphaIpaPath = path.join(tempDir, 'leapterm-0.1.1-ios-alpha.ipa');
    fs.writeFileSync(alphaIpaPath, 'signed-alpha-ipa-fixture');

    const uploadedFiles = [];
    const res = await promoteIosToAppStoreConnect({
      version: '0.1.1',
      buildNumber: '51',
      action: 'alpha',
      ipaPath: alphaIpaPath,
      iosSigningConfigJson: appleSigningConfigJson,
      execFileImpl: (cmd, args) => {
        if (cmd === 'xcrun' && args.includes('--upload-app')) {
          uploadedFiles.push(args[args.indexOf('--file') + 1]);
        }
      },
      fetchImpl: async (url, opts = {}) => {
        if (url.includes('/v1/apps?')) {
          return new Response(
            JSON.stringify({ data: [{ id: 'app-1', type: 'apps' }] }),
            { status: 200 },
          );
        }
        if (url.includes('/v1/builds?')) {
          return new Response(
            JSON.stringify({
              data: [
                {
                  id: 'build-ios-51',
                  type: 'builds',
                  attributes: { processingState: 'VALID', expired: false },
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (url.includes('/betaGroups?')) {
          return new Response(
            JSON.stringify({
              data: [
                {
                  id: 'external-alpha',
                  type: 'betaGroups',
                  attributes: { name: 'alpha', isInternalGroup: false },
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (url.includes('/v1/betaAppReviewSubmissions?')) {
          return new Response(JSON.stringify({ data: [] }), { status: 200 });
        }
        if (url.endsWith('/v1/betaAppReviewSubmissions') && opts.method === 'POST') {
          return new Response(
            JSON.stringify({ data: { id: 'review-51', type: 'betaAppReviewSubmissions' } }),
            { status: 201 },
          );
        }
        if (url.endsWith('/v1/betaGroups/external-alpha/relationships/builds') && opts.method === 'POST') {
          return new Response(null, { status: 204 });
        }
        throw new Error(`Unexpected ASC URL: ${url}`);
      },
    });

    assert.equal(uploadedFiles.length, 1);
    assert.equal(uploadedFiles[0], alphaIpaPath);
    assert.equal(res.action, 'alpha');
    assert.equal(res.track, 'alpha');
    assert.equal(res.revenuecat_store, undefined);
    assert.equal(res.uploaded_candidate, true);
    assert.equal(res.status, 'promoted-to-testflight-alpha');
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('store listings, PROMOTE_STORE_LISTINGS_PATH, and buildPublicReleaseBody satisfy all store character limits and leak-scanner checks', async (t) => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-store-listings-test-'));
  t.after(() => fs.rmSync(tempDir, { recursive: true, force: true }));

  const fixturePath = path.join(tempDir, 'store-listings.json');
  fs.writeFileSync(fixturePath, `${JSON.stringify(TEST_STORE_LISTINGS_RAW, null, 2)}\n`, 'utf8');

  const monorepoListingsPath = path.resolve(
    import.meta.dirname,
    '..',
    '..',
    'docs/releases/store-listings.json',
  );
  const candidatePaths = [fixturePath];
  if (fs.existsSync(monorepoListingsPath)) {
    candidatePaths.push(monorepoListingsPath);
  }

  for (const candidatePath of candidatePaths) {
    const listings = await loadStoreListings({ listingsPath: candidatePath, env: {} });
    validateStoreListings(listings);

    for (const platform of ['ios', 'macos']) {
      const listing = listings[platform];
      assert.equal(listing.locale, 'en-US');
      assert.ok(listing.name.length > 0 && listing.name.length <= 30);
      assert.ok(listing.subtitle.length > 0 && listing.subtitle.length <= 30);
      assert.ok(
        listing.promotionalText.length > 0 &&
          listing.promotionalText.length <= 170,
      );
      assert.ok(listing.keywords.length > 0 && listing.keywords.length <= 100);
      assert.ok(
        listing.description.length > 100 && listing.description.length <= 4000,
      );
      assert.ok(listing.whatsNew.length > 20 && listing.whatsNew.length <= 4000);
    }

    const android = listings.android;
    assert.equal(android.language, 'en-US');
    assert.ok(android.title.length > 0 && android.title.length <= 30);
    assert.ok(
      android.shortDescription.length > 0 &&
        android.shortDescription.length <= 80,
    );
    assert.ok(
      android.fullDescription.length > 100 &&
        android.fullDescription.length <= 4000,
    );
    assert.ok(
      android.releaseNotes.length > 20 && android.releaseNotes.length <= 500,
    );

    assert.ok(listings.windows.title.length > 0);
    assert.ok(listings.windows.fullDescription.length > 100);
    assert.ok(listings.linux.summary.length > 20);
  }

  const viaEnv = await loadStoreListings({
    env: { PROMOTE_STORE_LISTINGS_PATH: fixturePath },
  });
  assert.equal(viaEnv.android.title, TEST_STORE_LISTINGS.android.title);

  await assert.rejects(
    loadStoreListings({
      listingsPath: path.join(tempDir, 'missing.json'),
      env: {},
    }),
    /Store listings file not found/,
  );
  const badJsonPath = path.join(tempDir, 'bad.json');
  fs.writeFileSync(badJsonPath, '{broken json\n', 'utf8');
  await assert.rejects(
    loadStoreListings({ listingsPath: badJsonPath, env: {} }),
    /Invalid JSON/,
  );

  const releaseBody = buildPublicReleaseBody({
    version: '0.1.1',
    tag: 'v0.1.1',
    listings: viaEnv,
  });
  assert.match(releaseBody, /# LeapTerm v0\.1\.1/);
  assert.match(releaseBody, /iOS & iPadOS/);
  assert.match(releaseBody, /macOS/);
  assert.match(releaseBody, /Windows/);
  assert.match(releaseBody, /Android/);
  assert.match(releaseBody, /Linux/);
  assertNoPrivateLeakInPublicMetadata('github-release-body', releaseBody);
  assert.throws(
    () => buildPublicReleaseBody({ version: '0.1.1', tag: 'v0.1.1' }),
    /Store listings configuration is required/,
  );
  assert.throws(
    () =>
      validateStoreListings({
        ...TEST_STORE_LISTINGS,
        android: {
          ...TEST_STORE_LISTINGS.android,
          title: 'x'.repeat(31),
        },
      }),
    /exceeds 30 characters/,
  );
  assert.throws(
    () =>
      validateStoreListings({
        ...TEST_STORE_LISTINGS,
        ios: {
          ...TEST_STORE_LISTINGS.ios,
          description: 'Leaked example-org/private-source repository',
        },
      }),
    /leaked private repository reference/,
  );
});

test('loadStoreListings fetches docs/releases/store-listings.json from GitHub Contents API loopback server and fails closed on missing or invalid payloads', async (t) => {
  const requests = [];
  let mode = 'valid';
  const sourceSha = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2';
  const server = http.createServer((req, res) => {
    requests.push({
      method: req.method,
      url: req.url,
      authorization: req.headers.authorization || '',
      accept: req.headers.accept || '',
    });
    if (req.headers.authorization !== 'Bearer priv-loopback-token-9999') {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ message: 'Bad credentials' }));
      return;
    }
    if (mode === 'missing') {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ message: 'Not Found' }));
      return;
    }
    if (mode === 'directory') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify([{ name: 'store-listings.json', type: 'file' }]));
      return;
    }
    if (mode === 'bad-base64') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ type: 'file', encoding: 'base64', content: '***invalid***' }));
      return;
    }
    if (mode === 'bad-json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          type: 'file',
          encoding: 'base64',
          content: Buffer.from('{not valid json', 'utf8').toString('base64'),
        }),
      );
      return;
    }
    if (mode === 'invalid-schema') {
      const invalidRaw = structuredClone(TEST_STORE_LISTINGS_RAW);
      invalidRaw.android.title = 'T'.repeat(31);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          type: 'file',
          encoding: 'base64',
          content: Buffer.from(JSON.stringify(invalidRaw), 'utf8').toString('base64'),
        }),
      );
      return;
    }
    if (mode === 'leaked-metadata') {
      const leakedRaw = structuredClone(TEST_STORE_LISTINGS_RAW);
      leakedRaw.ios.description = ['Contains leaked example-org/private-source repository details and enough characters to satisfy validation rules cleanly.'];
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          type: 'file',
          encoding: 'base64',
          content: Buffer.from(JSON.stringify(leakedRaw), 'utf8').toString('base64'),
        }),
      );
      return;
    }
    const rawB64 = Buffer.from(JSON.stringify(TEST_STORE_LISTINGS_RAW), 'utf8').toString('base64');
    // GitHub Contents API wraps base64 lines every 60 characters
    const wrappedB64 = rawB64.replace(/(.{60})/g, '$1\n');
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        type: 'file',
        encoding: 'base64',
        path: 'docs/releases/store-listings.json',
        content: wrappedB64,
      }),
    );
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const addr = server.address();
  const apiBaseUrl = `http://127.0.0.1:${addr.port}`;

  const loaded = await loadStoreListings({
    stagingRepo: 'example-org/private-source',
    ref: sourceSha,
    privateToken: 'priv-loopback-token-9999',
    apiBaseUrl,
    env: {},
  });
  assert.equal(loaded.ios.name, TEST_STORE_LISTINGS.ios.name);
  assert.equal(loaded.android.title, TEST_STORE_LISTINGS.android.title);
  assert.equal(loaded.linux.summary, TEST_STORE_LISTINGS.linux.summary);
  assert.equal(requests.length, 1);
  assert.equal(
    requests[0].url,
    `/repos/example-org/private-source/contents/docs/releases/store-listings.json?ref=${sourceSha}`,
  );
  assert.equal(requests[0].authorization, 'Bearer priv-loopback-token-9999');

  mode = 'missing';
  await assert.rejects(
    loadStoreListings({
      stagingRepo: 'example-org/private-source',
      ref: sourceSha,
      privateToken: 'priv-loopback-token-9999',
      apiBaseUrl,
      env: {},
    }),
    (err) => {
      assert.match(err.message, /404/);
      assert.ok(!err.message.includes('priv-loopback-token-9999'));
      assert.ok(!err.message.includes('example-org/private-source'));
      return true;
    },
  );

  for (const [badMode, expectedErr] of [
    ['directory', /Invalid GitHub Contents API payload/],
    ['bad-base64', /Missing or invalid base64 content/],
    ['bad-json', /Invalid JSON/],
    ['invalid-schema', /exceeds 30 characters/],
    ['leaked-metadata', /leaked private repository reference/],
  ]) {
    mode = badMode;
    await assert.rejects(
      loadStoreListings({
        stagingRepo: 'example-org/private-source',
        ref: 'main',
        privateToken: 'priv-loopback-token-9999',
        apiBaseUrl,
        env: {},
      }),
      expectedErr,
    );
  }

  await assert.rejects(
    loadStoreListings({
      stagingRepo: 'example-org/private-source',
      ref: 'main',
      privateToken: 'priv-loopback-token-9999',
      apiBaseUrl: 'https://evil.example.com',
      env: {},
    }),
    /Untrusted GitHub API origin/,
  );

  // Verify promoteRelease itself fails closed when store metadata sync is enabled
  // and docs/releases/store-listings.json cannot be loaded from the loopback server.
  const prevFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const u = String(url);
    if (u.startsWith(apiBaseUrl)) {
      return prevFetch(url, init);
    }
    if (u.includes('/releases/tags/') || u.includes('/releases?per_page=100')) {
      return new Response(JSON.stringify([]), { status: u.includes('/releases/tags/') ? 404 : 200 });
    }
    throw new Error(`Unexpected external fetch during fail-closed store-listings test: ${u}`);
  };
  try {
    mode = 'missing';
    await assert.rejects(
      promoteRelease({
        version: '0.1.4',
        expectedBuildNumber: '68',
        privateToken: 'priv-loopback-token-9999',
        stagingRepo: 'example-org/private-source',
        publishGithubRelease: false,
        iosStoreAction: 'app-store',
        rolloutEnvironment: 'none',
        storeListingsApiBaseUrl: apiBaseUrl,
      }),
      /404/,
    );
    assert.ok(
      requests.some((r) =>
        r.url.startsWith('/repos/example-org/private-source/contents/docs/releases/store-listings.json?ref='),
      ),
    );
  } finally {
    globalThis.fetch = prevFetch;
  }
});

test('promoteIosToAppStoreConnect and promoteAndroidToPlayStore sync platform store listings and release notes', async () => {
  const { privateKey: ecKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  const ecPem = ecKey.export({ type: 'pkcs8', format: 'pem' });
  const appleSigningConfigJson = JSON.stringify({
    APP_STORE_CONNECT_KEY_ID: 'KEY1234567',
    APP_STORE_CONNECT_ISSUER_ID: '11111111-2222-3333-4444-555555555555',
    APP_STORE_CONNECT_API_KEY_BASE64: Buffer.from(ecPem, 'utf8').toString(
      'base64',
    ),
  });

  let createdLocPayload = null;
  const iosRes = await promoteIosToAppStoreConnect({
    version: '0.1.1',
    buildNumber: '52',
    action: 'app-store',
    automaticRelease: true,
    iosSigningConfigJson: appleSigningConfigJson,
    storeListings: TEST_STORE_LISTINGS,
    fetchImpl: async (url, opts = {}) => {
      if (url.includes('/v1/apps?')) {
        return new Response(
          JSON.stringify({ data: [{ id: 'app-1', type: 'apps' }] }),
          { status: 200 },
        );
      }
      if (url.includes('/v1/builds?')) {
        return new Response(
          JSON.stringify({
            data: [
              {
                id: 'build-ios-52',
                type: 'builds',
                attributes: { processingState: 'VALID', expired: false },
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.includes('/appStoreVersions?')) {
        return new Response(
          JSON.stringify({
            data: [{ id: 'ver-ios-011', type: 'appStoreVersions' }],
          }),
          { status: 200 },
        );
      }
      if (
        url.endsWith('/v1/appStoreVersions/ver-ios-011') &&
        opts.method === 'PATCH'
      ) {
        return new Response(
          JSON.stringify({
            data: { id: 'ver-ios-011', type: 'appStoreVersions' },
          }),
          { status: 200 },
        );
      }
      if (
        url.endsWith('/v1/appStoreVersions/ver-ios-011/relationships/build') &&
        opts.method === 'PATCH'
      ) {
        return new Response(null, { status: 204 });
      }
      if (
        url.endsWith(
          '/v1/appStoreVersions/ver-ios-011/appStoreVersionLocalizations',
        ) &&
        (!opts.method || opts.method === 'GET')
      ) {
        return new Response(JSON.stringify({ data: [] }), { status: 200 });
      }
      if (
        url.endsWith('/v1/appStoreVersionLocalizations') &&
        opts.method === 'POST'
      ) {
        createdLocPayload = JSON.parse(opts.body);
        return new Response(
          JSON.stringify({
            data: {
              id: 'loc-ios-en-us',
              type: 'appStoreVersionLocalizations',
            },
          }),
          { status: 201 },
        );
      }
      if (url.endsWith('/v1/appStoreVersionSubmissions')) {
        return new Response(
          JSON.stringify({
            data: { id: 'sub-ios-52', type: 'appStoreVersionSubmissions' },
          }),
          { status: 201 },
        );
      }
      throw new Error(`Unexpected iOS ASC URL: ${url}`);
    },
  });

  assert.equal(iosRes.status, 'submitted-for-review');
  assert.equal(iosRes.asc_localization_id, 'loc-ios-en-us');
  assert.ok(createdLocPayload);
  assert.equal(createdLocPayload.data.attributes.locale, 'en-US');
  assert.equal(
    createdLocPayload.data.attributes.description,
    TEST_STORE_LISTINGS.ios.description,
  );
  assert.equal(
    createdLocPayload.data.attributes.keywords,
    TEST_STORE_LISTINGS.ios.keywords,
  );
  assert.equal(
    createdLocPayload.data.attributes.promotionalText,
    TEST_STORE_LISTINGS.ios.promotionalText,
  );
  assert.equal(
    createdLocPayload.data.attributes.whatsNew,
    TEST_STORE_LISTINGS.ios.whatsNew,
  );

  const { privateKey: rsaKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
  });
  const rsaPem = rsaKey.export({ type: 'pkcs8', format: 'pem' });
  const serviceAccountJson = JSON.stringify({
    type: 'service_account',
    client_email: 'play-publisher@example-project.iam.gserviceaccount.test',
    private_key: rsaPem,
  });

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-play-listing-'));
  try {
    const aabPath = path.join(tempDir, 'leapterm-0.1.1-android.aab');
    const aabBytes = Buffer.from('signed-aab-fixture');
    fs.writeFileSync(aabPath, aabBytes);

    let playListingPayload = null;
    let playTrackPayload = null;
    const playRes = await promoteAndroidToPlayStore({
      version: '0.1.1',
      buildNumber: '52',
      track: 'production',
      aabPath,
      serviceAccountJson,
      storeListings: TEST_STORE_LISTINGS,
      fetchImpl: async (url, opts = {}) => {
        if (url === 'https://oauth2.googleapis.com/token') {
          return new Response(
            JSON.stringify({ access_token: 'ya29.fixture' }),
            { status: 200 },
          );
        }
        if (url.endsWith('/edits') && opts.method === 'POST') {
          return new Response(JSON.stringify({ id: 'edit-52' }), {
            status: 200,
          });
        }
        if (url.endsWith('/edits/edit-52/bundles') && opts.method === 'GET') {
          return new Response(
            JSON.stringify({
              bundles: [{ versionCode: 52, sha256: sha256Hex(aabBytes) }],
            }),
            { status: 200 },
          );
        }
        if (
          url.endsWith('/edits/edit-52/listings/en-US') &&
          opts.method === 'PUT'
        ) {
          playListingPayload = JSON.parse(opts.body);
          return new Response(JSON.stringify({ language: 'en-US' }), {
            status: 200,
          });
        }
        if (
          url.endsWith('/edits/edit-52/tracks/production') &&
          opts.method === 'PUT'
        ) {
          playTrackPayload = JSON.parse(opts.body);
          return new Response(JSON.stringify({ track: 'production' }), {
            status: 200,
          });
        }
        if (
          url.endsWith('/edits/edit-52:validate') ||
          url.endsWith('/edits/edit-52:commit')
        ) {
          return new Response(JSON.stringify({ id: 'edit-52' }), {
            status: 200,
          });
        }
        throw new Error(`Unexpected Play URL: ${url}`);
      },
    });

    assert.equal(playRes.status, 'committed');
    assert.equal(playRes.listing_synced, 'en-US');
    assert.deepEqual(playListingPayload, {
      language: 'en-US',
      title: TEST_STORE_LISTINGS.android.title,
      shortDescription: TEST_STORE_LISTINGS.android.shortDescription,
      fullDescription: TEST_STORE_LISTINGS.android.fullDescription,
    });
    assert.deepEqual(playTrackPayload.releases[0].releaseNotes, [
      {
        language: 'en-US',
        text: TEST_STORE_LISTINGS.android.releaseNotes,
      },
    ]);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('stageCompiledWebCdnAssets stages Wasm-only bundle into Cloudflare Pages dist/_cdn/web/<buildId>, expires old versions, and rejects dart2js, custom sections, comments, and private files', async () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-web-cdn-test-'));
  try {
    const bundleDir = path.join(tempDir, 'web-bundle');
    const distDir = path.join(tempDir, 'website-dist');
    fs.mkdirSync(path.join(bundleDir, 'canvaskit'), { recursive: true });
    fs.mkdirSync(path.join(bundleDir, 'assets', 'fonts'), { recursive: true });
    fs.mkdirSync(path.join(bundleDir, 'browser-ssh-signer'), { recursive: true });
    // Pre-seed an older CDN buildId directory to verify it is purged when publishing a new version
    const staleBuildDir = path.join(distDir, '_cdn', 'web', '0000111122223333');
    fs.mkdirSync(staleBuildDir, { recursive: true });
    fs.writeFileSync(path.join(staleBuildDir, 'main.dart.wasm'), Buffer.from('stale'));

    const wasmBytes = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00]);
    const mjsBytes = Buffer.from('export const compileStreaming = () => {};\n');
    const skwasmJsBytes = Buffer.from('export default async function(){}\n');
    fs.writeFileSync(path.join(bundleDir, 'main.dart.wasm'), wasmBytes);
    fs.writeFileSync(path.join(bundleDir, 'main.dart.wasm.gz'), Buffer.from('gzip-sidecar'));
    fs.writeFileSync(path.join(bundleDir, 'main.dart.mjs'), mjsBytes);
    fs.writeFileSync(path.join(bundleDir, 'flutter_bootstrap.js'), 'console.log("wasm");\n');
    fs.writeFileSync(path.join(bundleDir, 'flutter.js'), 'console.log("flutter");\n');
    fs.writeFileSync(path.join(bundleDir, 'version.json'), '{"version":"0.1.1"}');
    fs.writeFileSync(path.join(bundleDir, 'manifest.json'), '{"name":"LeapTerm"}');
    fs.writeFileSync(path.join(bundleDir, 'canvaskit', 'skwasm.js'), skwasmJsBytes);
    fs.writeFileSync(path.join(bundleDir, 'canvaskit', 'skwasm.wasm'), wasmBytes);
    fs.writeFileSync(path.join(bundleDir, 'assets', 'fonts', 'MaterialIcons.otf'), Buffer.from('font'));
    fs.writeFileSync(path.join(bundleDir, 'assets', 'fonts', 'provenance.json'), '{"source":"internal"}');
    fs.writeFileSync(path.join(bundleDir, 'assets', 'fonts', 'bundled-font-inventory.json'), '{"design":"design/themes/themes.json"}');
    fs.writeFileSync(path.join(bundleDir, 'browser-ssh-signer', 'manifest.json'), '{"sources":{"internal-pkg/runner.rs":"abc"}}');
    fs.writeFileSync(path.join(bundleDir, 'config.json'), '{"edge_url":"https://cloud.leapterm.com"}');
    fs.writeFileSync(path.join(bundleDir, 'index.html'), '<!doctype html>');

    const result = stageCompiledWebCdnAssets({
      bundleDir,
      distDir,
      version: '0.1.1',
      buildNumber: '52',
    });

    const expectedSha = sha256Hex(wasmBytes);
    assert.equal(result.wasmSha256, expectedSha);
    assert.equal(result.buildId, expectedSha.slice(0, 16));
    assert.equal(result.manifest.skwasm_js_sha256, sha256Hex(skwasmJsBytes));
    assert.equal(result.manifest.files['main.dart.wasm'].sha256, expectedSha);
    assert.ok(!fs.existsSync(staleBuildDir), 'Expected older _cdn/web/<oldBuildId> directory to be removed');
    assert.ok(fs.existsSync(path.join(result.targetDir, 'main.dart.wasm')));
    assert.ok(fs.existsSync(path.join(result.targetDir, 'main.dart.mjs')));
    assert.ok(fs.existsSync(path.join(result.targetDir, 'canvaskit', 'skwasm.wasm')));
    assert.ok(fs.existsSync(path.join(result.targetDir, 'assets', 'fonts', 'MaterialIcons.otf')));
    assert.ok(fs.existsSync(path.join(result.targetDir, 'cdn-manifest.json')));
    assert.ok(!fs.existsSync(path.join(result.targetDir, 'main.dart.wasm.gz')));
    assert.ok(!fs.existsSync(path.join(result.targetDir, 'config.json')));
    assert.ok(!fs.existsSync(path.join(result.targetDir, 'index.html')));
    assert.ok(!fs.existsSync(path.join(result.targetDir, 'flutter_bootstrap.js')));
    assert.ok(!fs.existsSync(path.join(result.targetDir, 'flutter.js')));
    assert.ok(!fs.existsSync(path.join(result.targetDir, 'version.json')));
    assert.ok(!fs.existsSync(path.join(result.targetDir, 'manifest.json')));
    assert.ok(!fs.existsSync(path.join(result.targetDir, 'browser-ssh-signer')));
    assert.ok(!fs.existsSync(path.join(result.targetDir, 'assets', 'fonts', 'provenance.json')));
    assert.ok(!fs.existsSync(path.join(result.targetDir, 'assets', 'fonts', 'bundled-font-inventory.json')));

    const headers = fs.readFileSync(path.join(distDir, '_headers'), 'utf8');
    assert.match(headers, /\/_cdn\/web\/\*/);
    assert.match(headers, /Access-Control-Allow-Origin: \*/);
    assert.match(headers, /Cache-Control: no-store, no-cache, must-revalidate, max-age=0/);
    assert.match(headers, /Cache-Control: public, max-age=3600, s-maxage=3600, must-revalidate/);
    assert.match(headers, /X-Robots-Tag: noindex, noarchive, nosnippet/);
    assert.match(headers, /Content-Security-Policy: default-src 'none'; sandbox/);

    const redirects = fs.readFileSync(path.join(distDir, '_redirects'), 'utf8');
    assert.match(redirects, new RegExp(`/_cdn/web/latest/\\* /_cdn/web/${result.buildId}/:splat 200`));

    // Verify _routes.json and _worker.js expire older CDN versions with HTTP 410 Gone
    assert.ok(fs.existsSync(path.join(distDir, '_routes.json')));
    assert.ok(fs.existsSync(path.join(distDir, '_worker.js')));
    const workerModule = await import(`file://${path.join(distDir, '_worker.js')}`);
    const mockEnv = {
      ASSETS: {
        fetch: async (req) => new Response('active-asset', { status: 200, headers: { 'Content-Type': 'application/wasm' } }),
      },
    };
    const expiredRes = await workerModule.default.fetch(
      new Request('https://cdn.leapterm.com/web/0000111122223333/main.dart.wasm'),
      mockEnv,
    );
    assert.equal(expiredRes.status, 410);
    assert.match(expiredRes.headers.get('cache-control') || '', /no-store/);
    const expiredBody = await expiredRes.json();
    assert.equal(expiredBody.error, 'cdn_version_expired');
    assert.equal(expiredBody.active_build_id, result.buildId);
    assert.equal(expiredBody.active_cdn_url, `https://cdn.leapterm.com/web/${result.buildId}/`);

    const healthRes = await workerModule.default.fetch(
      new Request('https://cdn.leapterm.com/healthz'),
      mockEnv,
    );
    assert.equal(healthRes.status, 200);
    const healthBody = await healthRes.json();
    assert.equal(healthBody.status, 'ok');
    assert.equal(healthBody.service, 'leapterm-cdn');
    assert.equal(healthBody.domain, 'cdn.leapterm.com');
    assert.equal(healthBody.active_build_id, result.buildId);

    const activeRes = await workerModule.default.fetch(
      new Request(`https://cdn.leapterm.com/web/${result.buildId}/main.dart.wasm`),
      mockEnv,
    );
    assert.equal(activeRes.status, 200);
    assert.match(activeRes.headers.get('cache-control') || '', /max-age=3600/);

    // Verify that unstripped Wasm custom section (id=0) is rejected
    const wasmWithCustomSection = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      0x00, 0x05, 0x04, 0x6e, 0x61, 0x6d, 0x65,
    ]);
    fs.writeFileSync(path.join(bundleDir, 'main.dart.wasm'), wasmWithCustomSection);
    assert.throws(
      () => stageCompiledWebCdnAssets({ bundleDir, distDir }),
      /Unstripped Wasm custom section/,
    );
    fs.writeFileSync(path.join(bundleDir, 'main.dart.wasm'), wasmBytes);

    // Verify that unobfuscated main.dart.mjs symbols/comments are rejected
    fs.writeFileSync(path.join(bundleDir, 'main.dart.mjs'), 'class CompiledApp {}\n');
    assert.throws(
      () => stageCompiledWebCdnAssets({ bundleDir, distDir }),
      /Unobfuscated internal symbols in CDN main\.dart\.mjs/,
    );
    fs.writeFileSync(path.join(bundleDir, 'main.dart.mjs'), mjsBytes);

    // Verify that presence of legacy main.dart.js is rejected
    fs.writeFileSync(path.join(bundleDir, 'main.dart.js'), 'legacy dart2js');
    assert.throws(
      () => stageCompiledWebCdnAssets({ bundleDir, distDir }),
      /Legacy dart2js artifact main\.dart\.js is forbidden/,
    );
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('pruneSupersededPagesDeployments and deployCompiledWebCdnAssets deploy to leapterm-cdn, prune older deployments, and clean local dist', async () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-cdn-deploy-test-'));
  const bundleDir = path.join(tempDir, 'web');
  const distDir = path.join(tempDir, 'cdn-dist');
  try {
    fs.mkdirSync(path.join(bundleDir, 'canvaskit'), { recursive: true });
    fs.mkdirSync(path.join(bundleDir, 'assets'), { recursive: true });
    fs.writeFileSync(
      path.join(bundleDir, 'main.dart.wasm'),
      Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00]),
    );
    fs.writeFileSync(path.join(bundleDir, 'main.dart.mjs'), 'export async function compileStreaming(b){return b;}\n');
    fs.writeFileSync(path.join(bundleDir, 'flutter_bootstrap.js'), 'console.log("bootstrap");');
    fs.writeFileSync(path.join(bundleDir, 'canvaskit', 'skwasm.js'), 'console.log("skwasm");');
    fs.writeFileSync(path.join(bundleDir, 'canvaskit', 'skwasm.wasm'), Buffer.from('\0asm\x01\x00\x00\x00skwasm'));

    const deletedDeployments = [];
    const execCalls = [];
    const mockFetch = async (url, init = {}) => {
      const urlStr = String(url);
      if (!init.method || init.method === 'GET') {
        assert.match(urlStr, /\/pages\/projects\/leapterm-cdn\/deployments$/);
        return new Response(
          JSON.stringify({
            success: true,
            result: [
              { id: 'dep-active-newest' },
              { id: 'dep-old-1' },
              { id: 'dep-old-2' },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (init.method === 'DELETE') {
        deletedDeployments.push(urlStr);
        return new Response(JSON.stringify({ success: true }), { status: 200 });
      }
      throw new Error(`Unexpected fetch: ${urlStr}`);
    };

    const deployRes = await deployCompiledWebCdnAssets({
      bundleDir,
      distDir,
      projectName: 'leapterm-cdn',
      version: '0.1.0',
      buildNumber: '12',
      cleanLocal: true,
      accountId: 'acc-123',
      apiToken: 'tok-123',
      execFileImpl: (cmd, args) => {
        execCalls.push({ cmd, args });
        return '';
      },
      fetchImpl: mockFetch,
    });

    assert.equal(deployRes.projectName, 'leapterm-cdn');
    assert.equal(deployRes.cdnUrl, `https://cdn.leapterm.com/web/${deployRes.buildId}/`);
    assert.equal(deployRes.prunedDeploymentsCount, 2);
    assert.equal(deletedDeployments.length, 2);
    assert.match(deletedDeployments[0], /dep-old-1\?force=true$/);
    assert.match(deletedDeployments[1], /dep-old-2\?force=true$/);
    assert.equal(execCalls.length, 1);
    assert.ok(execCalls[0].args.includes('--project-name=leapterm-cdn'));
    assert.ok(!fs.existsSync(distDir), 'cleanLocal should remove distDir after deploy');
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('pruneGithubReleases retains newest stable releases and currentTag while pruning old releases, wave tags, and stage runs', async () => {
  const deletedUrls = [];
  const publicReleases = [
    { id: 10, tag_name: 'v0.1.4', draft: false, prerelease: false, published_at: '2026-10-26T10:00:00Z' },
    { id: 9, tag_name: 'v0.1.4-fast', draft: false, prerelease: true, published_at: '2026-10-26T09:30:00Z' },
    { id: 8, tag_name: 'v0.1.3', draft: false, prerelease: false, published_at: '2026-10-25T10:00:00Z' },
    { id: 7, tag_name: 'v0.1.2', draft: false, prerelease: false, published_at: '2026-10-24T10:00:00Z' },
    { id: 6, tag_name: 'v0.1.1', draft: false, prerelease: false, published_at: '2026-10-20T10:00:00Z' },
    { id: 5, tag_name: 'v0.1.0-draft', draft: true, prerelease: false, created_at: '2026-10-19T10:00:00Z' },
  ];
  const publicRes = await pruneGithubReleases({
    repo: 'omnisolo-llc/leapterm-release',
    token: 'mock-pub-token',
    keepReleases: 3,
    currentTag: 'v0.1.4',
    isStagingRepo: false,
    fetchImpl: async (url, init = {}) => {
      const u = String(url);
      if (!init.method || init.method === 'GET') {
        return new Response(JSON.stringify(publicReleases), { status: 200 });
      }
      deletedUrls.push(u);
      return new Response(null, { status: 204 });
    },
  });
  assert.deepEqual(publicRes.kept, ['v0.1.4', 'v0.1.3', 'v0.1.2']);
  assert.deepEqual(publicRes.deleted, ['v0.1.4-fast', 'v0.1.1', 'v0.1.0-draft']);

  const stagingReleases = [
    { id: 20, tag_name: 'v0.1.4-fast', draft: false, prerelease: true, published_at: '2026-10-26T10:00:00Z' },
    { id: 19, tag_name: 'v0.1.4-slow', draft: false, prerelease: true, published_at: '2026-10-26T09:50:00Z' },
    { id: 18, tag_name: 'ci-stage/application-102-1', draft: false, prerelease: true, published_at: '2026-10-26T09:40:00Z' },
    { id: 17, tag_name: 'v0.1.3', draft: false, prerelease: false, published_at: '2026-10-25T10:00:00Z' },
    { id: 16, tag_name: 'ci-stage/application-101-1', draft: false, prerelease: true, published_at: '2026-10-25T09:40:00Z' },
    { id: 15, tag_name: 'v0.1.2-fast', draft: false, prerelease: true, published_at: '2026-10-20T10:00:00Z' },
    { id: 14, tag_name: 'ci-stage/application-99-1', draft: false, prerelease: true, published_at: '2026-10-19T09:40:00Z' },
  ];
  const stagingRes = await pruneGithubReleases({
    repo: 'example-org/private-source',
    token: 'mock-priv-token',
    keepReleases: 1,
    currentTag: 'v0.1.4',
    isStagingRepo: true,
    fetchImpl: async (url, init = {}) => {
      if (!init.method || init.method === 'GET') {
        return new Response(JSON.stringify(stagingReleases), { status: 200 });
      }
      return new Response(null, { status: 204 });
    },
  });
  assert.deepEqual(stagingRes.kept, [
    'v0.1.4-fast',
    'v0.1.4-slow',
    'ci-stage/application-102-1',
    'ci-stage/application-101-1',
  ]);
  assert.deepEqual(stagingRes.deleted, [
    'v0.1.3',
    'v0.1.2-fast',
    'ci-stage/application-99-1',
  ]);

  const promoteYml = fs.readFileSync(
    path.resolve(import.meta.dirname, '..', '.github/workflows/promote-release.yml'),
    'utf8',
  );
  assert.match(promoteYml, /PUBLIC_CI_DISPATCH:/);
  assert.match(promoteYml, /bash "\$DISPATCH_BIN" deploy-web-cdn/);
  assert.match(promoteYml, /bash "\$DISPATCH_BIN" deploy-pages/);
  assert.match(promoteYml, /bash "\$DISPATCH_BIN" prune-packages/);
  assert.doesNotMatch(promoteYml, /--project-name leapterm-cdn/);
  assert.doesNotMatch(promoteYml, /cdn\.leapterm\.com/);
  assert.doesNotMatch(promoteYml, new RegExp(['scripts', 'release', ''].join('/')));
  assert.doesNotMatch(promoteYml, new RegExp(['cloud', 'deploy', ''].join('/')));
  assert.match(promoteYml, /--prune-github-releases/);
});

test('sanitizePublicLogText, syncAppleInternalTesters masking, and install.sh leak scanning prevent public log/asset leaks', async () => {
  const org = PUBLIC_REPOSITORY.split('/')[0];
  const privImg = ['docker.io', 'leapterm', 'private'].join('/');
  const privRepo = `${org}/private-repo`;
  const privInstallPath = ['cloud', 'deploy', 'packaging', 'install.sh'].join('/');
  const pagesHost = ['preview-123', 'pages', 'dev'].join('.');
  const stagingHost = ['api', 'staging', 'leapterm', 'com'].join('.');
  const prevPrivToken = process.env.PRIVATE_RELEASE_TOKEN;
  process.env.PRIVATE_RELEASE_TOKEN = 'secret-pat-value-12345';
  try {
    const basicHeader = Buffer.from(
      `x-access-token:${process.env.PRIVATE_RELEASE_TOKEN}`,
    ).toString('base64');
    const rawLog = `Deploying ${privImg}:cloud-latest from ${privRepo} via ${privInstallPath} to ${pagesHost} and ${stagingHost} (tag ci-stage/application-12345-1) auth=${basicHeader} --apiKey ASCKEY999 --apiIssuer ASCISSUER888 --sign "3rd Party Mac Developer Installer: Secret"`;
    const sanitized = sanitizePublicLogText(rawLog);
    assert.ok(!sanitized.includes(privImg));
    assert.ok(!sanitized.includes(privRepo));
    assert.ok(!sanitized.includes(privInstallPath));
    assert.ok(!sanitized.includes(pagesHost));
    assert.ok(!sanitized.includes(stagingHost));
    assert.ok(!sanitized.includes('ci-stage/application-12345-1'));
    assert.ok(!sanitized.includes(basicHeader));
    assert.ok(!sanitized.includes('ASCKEY999'));
    assert.ok(!sanitized.includes('ASCISSUER888'));
    assert.ok(!sanitized.includes('3rd Party Mac Developer Installer: Secret'));
  } finally {
    if (prevPrivToken === undefined) delete process.env.PRIVATE_RELEASE_TOKEN;
    else process.env.PRIVATE_RELEASE_TOKEN = prevPrivToken;
  }

  const prevActions = process.env.GITHUB_ACTIONS;
  const prevLog = console.log;
  const prevWarn = console.warn;
  const logs = [];
  const warns = [];
  process.env.GITHUB_ACTIONS = 'true';
  console.log = (...args) => logs.push(args.join(' '));
  console.warn = (...args) => warns.push(args.join(' '));
  try {
    await syncAppleInternalTesters({
      internalTesterEmails: 'secret.tester@example.com',
      ascRequest: async (endpoint, method = 'GET') => {
        if (endpoint.startsWith('/v1/apps?')) {
          return { data: [{ id: 'app-1' }] };
        }
        if (endpoint.endsWith('/betaGroups?limit=200')) {
          return {
            data: [
              { id: 'grp-int', attributes: { isInternalGroup: true } },
              { id: 'grp-ext', attributes: { isInternalGroup: false, name: 'External' } },
            ],
          };
        }
        if (endpoint.endsWith('/betaTesters?limit=200')) {
          return { data: [] };
        }
        if (endpoint.startsWith('/v1/betaTesters?filter[email]=')) {
          return { data: [] };
        }
        if (endpoint === '/v1/betaTesters' && method === 'POST') {
          throw new Error('Cannot add secret.tester@example.com');
        }
        return {};
      },
    });
  } finally {
    if (prevActions === undefined) delete process.env.GITHUB_ACTIONS;
    else process.env.GITHUB_ACTIONS = prevActions;
    console.log = prevLog;
    console.warn = prevWarn;
  }
  assert.ok(logs.includes('::add-mask::secret.tester@example.com'));
  for (const w of warns) {
    assert.ok(!w.includes('secret.tester@example.com'), `Warn leaked email: ${w}`);
    assert.match(w, /tester#1/);
  }

  const leakyInstall = Buffer.from('#!/bin/sh\nREPO="example-org/private-source"\n');
  assert.ok(scanBufferForLeaks(leakyInstall, 'install.sh').length > 0);
  const publicInstall = Buffer.from(
    '#!/bin/sh\nR2_BASE_URL="${R2_BASE_URL:-https://download.leapterm.com}"\n',
  );
  assert.deepEqual(scanBufferForLeaks(publicInstall, 'install.sh'), []);
  const stagingInstall = Buffer.from(
    `#!/bin/sh\nAPI_URL="https://api.${'staging'}.leapterm.com"\n`,
  );
  assert.ok(scanBufferForLeaks(stagingInstall, 'install.sh').length > 0);
  assert.ok(
    scanBufferForLeaks(Buffer.from('HOST="cluster.internal"\n'), 'env.sh').some((f) =>
      f.includes('internal local cluster or dev domain'),
    ),
  );
  assert.ok(
    scanBufferForLeaks(Buffer.from('IP="192.168.10.20"\n'), 'env.sh').some((f) =>
      f.includes('private RFC1918 IPv4 address'),
    ),
  );
  assert.ok(
    scanBufferForLeaks(Buffer.from(`DIR="${['/home', 'alice', 'work'].join('/')}"\n`), 'env.sh').some((f) =>
      f.includes('developer workstation path'),
    ),
  );
  const prevLiterals = process.env.PROMOTE_FORBIDDEN_LEAK_LITERALS;
  process.env.PROMOTE_FORBIDDEN_LEAK_LITERALS = 'corp-dev.example,custom-cluster';
  try {
    assert.ok(
      scanBufferForLeaks(Buffer.from('HOST="app.corp-dev.example"\n'), 'env.sh').some((f) =>
        f.includes('configured private literal'),
      ),
    );
  } finally {
    if (prevLiterals === undefined) delete process.env.PROMOTE_FORBIDDEN_LEAK_LITERALS;
    else process.env.PROMOTE_FORBIDDEN_LEAK_LITERALS = prevLiterals;
  }
});

test('promoteRelease enforces RELEASE_APPROVER_TEAM_SLUG when GITHUB_ACTOR is set and sanitizes GitHub API failure URLs', async (t) => {
  const prevActor = process.env.GITHUB_ACTOR;
  const prevTeam = process.env.RELEASE_APPROVER_TEAM_SLUG;
  const prevFetch = globalThis.fetch;
  t.after(() => {
    if (prevActor === undefined) delete process.env.GITHUB_ACTOR;
    else process.env.GITHUB_ACTOR = prevActor;
    if (prevTeam === undefined) delete process.env.RELEASE_APPROVER_TEAM_SLUG;
    else process.env.RELEASE_APPROVER_TEAM_SLUG = prevTeam;
    globalThis.fetch = prevFetch;
  });

  process.env.GITHUB_ACTOR = 'release-operator';
  delete process.env.RELEASE_APPROVER_TEAM_SLUG;
  await assert.rejects(
    promoteRelease({
      version: '0.1.1',
      privateToken: 'mock-priv-token',
      rolloutEnvironment: 'none',
      verifyStoreCredentialsOnly: true,
    }),
    /RELEASE_APPROVER_TEAM_SLUG is required/,
  );

  process.env.RELEASE_APPROVER_TEAM_SLUG = 'approver-team';
  const org = PUBLIC_REPOSITORY.split('/')[0];
  const privStaging = `${org}/private-staging`;
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u.endsWith('/teams/approver-team/memberships/release-operator')) {
      return new Response(JSON.stringify({ state: 'active' }), { status: 200 });
    }
    return new Response('Not Found', { status: 404 });
  };

  await assert.rejects(
    promoteRelease({
      version: '0.1.1',
      stagingRepo: privStaging,
      privateToken: 'mock-priv-token',
      publicToken: 'mock-pub-token',
      rolloutEnvironment: 'none',
      publishGithubRelease: false,
    }),
    (err) => {
      assert.ok(!err.message.includes(privStaging), `Error leaked private repo: ${err.message}`);
      assert.match(err.message, /\[redacted-repo\]/);
      return true;
    },
  );
});

test('promoteIosToAppStoreConnect handles duplicate altool upload and transient syncAppleInternalTesters error gracefully', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'test-apple-promote-'));
  const ipaPath = path.join(tmpDir, 'test.ipa');
  fs.writeFileSync(ipaPath, Buffer.from('PK0304dummy-ipa-bytes'));

  const { privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });

  let altoolCallCount = 0;
  let fetchCallCount = 0;
  const mockExecFileSync = (cmd, args) => {
    if (cmd === 'xcrun' && args.includes('altool')) {
      altoolCallCount += 1;
      const err = new Error('The build number 68 has already been used.');
      throw err;
    }
    return Buffer.from('');
  };

  const mockFetch = async (url) => {
    fetchCallCount += 1;
    if (url.includes('/betaGroups')) {
      // Simulate transient 500 error once, then succeed
      if (fetchCallCount === 2) {
        return {
          ok: false,
          status: 500,
          json: async () => ({ errors: [{ detail: 'An unexpected error occurred on the server side.' }] }),
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: [{
            type: 'betaGroups',
            id: 'group-1',
            attributes: { isInternalGroup: true, hasAccessToAllBuilds: true },
          }],
        }),
      };
    }
    if (url.includes('/betaTesters')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ data: [] }),
      };
    }
    if (url.includes('/v1/apps?filter')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ data: [{ id: 'app-123' }] }),
      };
    }
    return { ok: true, status: 200, json: async () => ({ data: [] }) };
  };

  const dummySigningConfig = JSON.stringify({
    APP_STORE_CONNECT_KEY_ID: 'KEY123',
    APP_STORE_CONNECT_ISSUER_ID: 'ISS123',
    APP_STORE_CONNECT_API_KEY_BASE64: Buffer.from(pem).toString('base64'),
  });

  const result = await promoteIosToAppStoreConnect({
    version: '0.1.4',
    buildNumber: '68',
    action: 'internal',
    ipaPath,
    iosSigningConfigJson: dummySigningConfig,
    internalTesterEmails: 'tester@example.com',
    fetchImpl: mockFetch,
    execFileImpl: mockExecFileSync,
  });

  assert.strictEqual(result.platform, 'ios');
  assert.strictEqual(result.action, 'internal');
  assert.strictEqual(result.build_number, '68');
  assert.strictEqual(altoolCallCount, 1);
  assert.ok(fetchCallCount >= 3);

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('security hardening: wrangler pinning/scrubbed env (H1), token separation/rollout env isolation (H2), masking/GIT_CONFIG_COUNT (M1), and generic leak patterns (L2)', async (t) => {
  // H1: deployCompiledWebCdnAssets pins wrangler version and strips unrelated secrets
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-sec-h1-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
  const bundleDir = path.join(tmpDir, 'web');
  const distDir = path.join(tmpDir, 'dist');
  fs.mkdirSync(path.join(bundleDir, 'canvaskit'), { recursive: true });
  fs.writeFileSync(
    path.join(bundleDir, 'main.dart.wasm'),
    Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00]),
  );
  fs.writeFileSync(path.join(bundleDir, 'main.dart.mjs'), 'export async function compileStreaming(b){return b;}\n');
  fs.writeFileSync(path.join(bundleDir, 'flutter_bootstrap.js'), 'console.log("ok");');
  fs.writeFileSync(path.join(bundleDir, 'canvaskit', 'skwasm.js'), 'console.log("ok");');
  fs.writeFileSync(path.join(bundleDir, 'canvaskit', 'skwasm.wasm'), Buffer.from('\0asm\x01\x00\x00\x00'));

  const sentinelSecrets = {
    PRIVATE_RELEASE_TOKEN: 'ghp_sentinel_private_token_1234567890',
    PACKAGE_SIGNING_CONFIG: '{"GPG_PRIVATE_KEY_BASE64":"sentinel"}',
    GOOGLE_PLAY_SERVICE_ACCOUNT_JSON: '{"private_key":"sentinel"}',
    DOCKER_HUB_PAT_READ_WRITE: 'dckr_pat_sentinel',
    GITHUB_TOKEN: 'ghs_sentinel_github_token',
    IOS_SIGNING_CONFIG: '{"IOS_DISTRIBUTION_CERTIFICATE_PASSWORD":"sentinel-p12-pass"}',
    APPLE_CONFIG: '{"APP_STORE_CONNECT_API_KEY_BASE64":"sentinel-asc-key"}',
  };
  const prevEnv = {};
  for (const [k, v] of Object.entries(sentinelSecrets)) {
    prevEnv[k] = process.env[k];
    process.env[k] = v;
  }
  t.after(() => {
    for (const [k, v] of Object.entries(prevEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  let wranglerCall = null;
  await deployCompiledWebCdnAssets({
    bundleDir,
    distDir,
    projectName: 'leapterm-cdn',
    version: '0.1.0',
    buildNumber: '12',
    accountId: 'acc-999',
    apiToken: 'cf-tok-999',
    execFileImpl: (cmd, args, opts) => {
      wranglerCall = { cmd, args, env: opts.env };
      return '';
    },
    fetchImpl: async () => new Response(JSON.stringify({ success: true, result: [] }), { status: 200 }),
  });

  assert.equal(wranglerCall.cmd, 'npx');
  assert.ok(
    wranglerCall.args.includes(`wrangler@${PINNED_WRANGLER_VERSION}`),
    `Expected pinned wrangler@${PINNED_WRANGLER_VERSION}, got ${wranglerCall.args.join(' ')}`,
  );
  assert.ok(!wranglerCall.args.includes('wrangler'), 'Unpinned bare wrangler must not be passed to npx');
  assert.equal(wranglerCall.env.CLOUDFLARE_API_TOKEN, 'cf-tok-999');
  assert.equal(wranglerCall.env.CLOUDFLARE_ACCOUNT_ID, 'acc-999');
  assert.equal(wranglerCall.env.WRANGLER_SEND_METRICS, 'false');
  for (const forbidden of [...Object.keys(sentinelSecrets), 'KUBECONFIG']) {
    assert.equal(wranglerCall.env[forbidden], undefined, `wrangler env leaked ${forbidden}`);
  }
  const builtWrangler = buildWranglerEnv({ accountId: 'a', apiToken: 'b', env: { PATH: '/usr/bin', ...sentinelSecrets } });
  assert.equal(builtWrangler.PRIVATE_RELEASE_TOKEN, undefined);

  // H2: executeEnvironmentRollout uses minimal allowlisted env (strips signing/play/apple secrets)
  const rolloutBase = buildRolloutBaseEnv('/tmp/kc', {
    PATH: '/usr/bin',
    CLOUDFLARE_API_TOKEN: 'cf-ok',
    ...sentinelSecrets,
  });
  assert.equal(rolloutBase.KUBECONFIG, '/tmp/kc');
  assert.equal(rolloutBase.CLOUDFLARE_API_TOKEN, 'cf-ok');
  for (const forbidden of [
    'PRIVATE_RELEASE_TOKEN',
    'PACKAGE_SIGNING_CONFIG',
    'GOOGLE_PLAY_SERVICE_ACCOUNT_JSON',
    'IOS_SIGNING_CONFIG',
    'APPLE_CONFIG',
  ]) {
    assert.equal(rolloutBase[forbidden], undefined, `rollout base env leaked ${forbidden}`);
  }

  // H2: promoteRelease rejects PRIVATE_RELEASE_TOKEN being reused as publicToken for public GitHub releases
  await assert.rejects(
    promoteRelease({
      version: '0.1.5',
      privateToken: 'same-pat-token',
      publicToken: 'same-pat-token',
      githubToken: '',
      publishGithubRelease: true,
      rolloutEnvironment: 'none',
    }),
    /GITHUB_TOKEN rather than PRIVATE_RELEASE_TOKEN/,
  );

  // H1 + H2 + M1: promote-release.yml workflow hardening checks
  const promoteYml = fs.readFileSync(
    path.resolve(import.meta.dirname, '..', '.github/workflows/promote-release.yml'),
    'utf8',
  );
  assert.doesNotMatch(promoteYml, /npx\s+(?:--yes\s+)?wrangler\b/);
  assert.doesNotMatch(promoteYml, /\bSOURCE_DEPLOY_KEY\b/);
  assert.doesNotMatch(promoteYml, /\bSOURCE_KNOWN_HOSTS\b/);
  assert.doesNotMatch(promoteYml, /\bSOURCE_SUBMODULE_TOKEN\b/);
  assert.doesNotMatch(promoteYml, /GH_TOKEN:\s*\$\{\{\s*secrets\.PRIVATE_RELEASE_TOKEN\s*\}\}/);
  assert.doesNotMatch(promoteYml, /git\s+-C\s+[^\n]*-c\s+["']?http\.https:\/\/github\.com\/\.extraHeader/i);
  assert.match(promoteYml, /GIT_CONFIG_COUNT=1/);
  assert.match(promoteYml, /PROMOTE_SOURCE_SHA_OUT:/);
  assert.match(promoteYml, /PROMOTE_SOURCE_SHA_FILE:/);
  assert.doesNotMatch(promoteYml, /slice\(-25\)/);

  // M1: maskSensitiveJsonObject emits ::add-mask:: for secret sub-fields when GITHUB_ACTIONS=true
  const prevActions = process.env.GITHUB_ACTIONS;
  const prevLog = console.log;
  const masks = [];
  process.env.GITHUB_ACTIONS = 'true';
  console.log = (...a) => masks.push(a.join(' '));
  try {
    maskSensitiveJsonObject({
      APP_STORE_CONNECT_KEY_ID: 'KEYMASK99',
      IOS_DISTRIBUTION_CERTIFICATE_PASSWORD: 'p12-secret-password',
      bundle_label: 'visible-value',
    });
  } finally {
    console.log = prevLog;
    if (prevActions === undefined) delete process.env.GITHUB_ACTIONS;
    else process.env.GITHUB_ACTIONS = prevActions;
  }
  assert.ok(masks.includes('::add-mask::KEYMASK99'));
  assert.ok(masks.includes('::add-mask::p12-secret-password'));
  assert.ok(!masks.includes('::add-mask::visible-value'));

  // M1: sanitizePublicLogText redacts -P/-p/-s CLI secrets
  const redactedCli = sanitizePublicLogText('security import p12 -P superSecretPass && codesign -f -s "Apple Distribution: Secret" app');
  assert.ok(!redactedCli.includes('superSecretPass'));
  assert.ok(!redactedCli.includes('Apple Distribution: Secret'));

  // L2: zero hardcoded personal/internal hostnames, clusters, usernames, or LAN IPs in promote-release.mjs
  const promoteSrc = fs.readFileSync(path.resolve(import.meta.dirname, 'promote-release.mjs'), 'utf8');
  for (const forbidden of [
    ['phs', 'lc'].join(''),
    ['my', 'k3s'].join(''),
    ['/home/', 'kev', 'in'].join(''),
    ['192', '168', '8', '35'].join('.'),
  ]) {
    assert.ok(!promoteSrc.toLowerCase().includes(forbidden), `promote-release.mjs leaked internal metadata: ${forbidden}`);
  }
});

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


const PRIVATE_INSTALL_CANDIDATES = [
  ['cloud', 'deploy', 'packaging', 'install.sh'].join('/'),
  ['website', 'public', 'leap-agent', 'install.sh'].join('/'),
];
const PRIVATE_DISPATCH_REL = ['scripts', 'release', 'public-ci-dispatch.sh'].join('/');

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function sourceTreeFetch({ treePaths, contents = {}, requests = [] }) {
  return async (url) => {
    const target = String(url);
    requests.push(target);
    if (target.includes('/git/trees/')) {
      return jsonResponse({
        truncated: false,
        tree: treePaths.map((p) => ({ path: p, type: 'blob' })),
      });
    }
    const match = /\/contents\/(.+)\?ref=/.exec(target);
    if (match && Object.hasOwn(contents, match[1])) {
      return jsonResponse({ content: Buffer.from(contents[match[1]]).toString('base64') });
    }
    return new Response(null, { status: 404 });
  };
}

test('install.sh path hashes bind to the real private install.sh candidates in priority order', () => {
  assert.deepEqual(
    PRIVATE_INSTALL_CANDIDATES.map((p) => crypto.createHash('sha256').update(p).digest('hex')),
    [...PRIVATE_INSTALL_SCRIPT_PATH_SHA256S],
  );
  assert.equal(
    crypto.createHash('sha256').update(PRIVATE_DISPATCH_REL).digest('hex'),
    PRIVATE_CI_DISPATCH_PATH_SHA256,
  );
  assert.deepEqual(
    matchPathsBySha256(
      ['README.md', PRIVATE_INSTALL_CANDIDATES[1], '../escape', PRIVATE_INSTALL_CANDIDATES[0]],
      PRIVATE_INSTALL_SCRIPT_PATH_SHA256S,
    ),
    PRIVATE_INSTALL_CANDIDATES,
  );
});

test('install.sh fallback resolves the real private install.sh via tree SHA-256 lookup instead of non-existent generic paths', async () => {
  const requests = [];
  const bytes = await fetchSourceInstallScript({
    sourceRepo: 'example-org/private-source',
    ref: 'a'.repeat(40),
    token: 'ghs_test_token',
    configuredPaths: '',
    fetchImpl: sourceTreeFetch({
      treePaths: ['install.sh.md', ...PRIVATE_INSTALL_CANDIDATES],
      contents: { [PRIVATE_INSTALL_CANDIDATES[0]]: '#!/usr/bin/env bash\necho install\n' },
      requests,
    }),
  });
  assert.equal(bytes.toString('utf8'), '#!/usr/bin/env bash\necho install\n');
  assert.ok(requests[0].includes('/git/trees/'), 'tree lookup must happen before content fetch');
  assert.ok(
    requests.some((u) => u.includes(`/contents/${PRIVATE_INSTALL_CANDIDATES[0]}?`)),
    'resolved private candidate path must be fetched',
  );
  assert.ok(
    !requests.some((u) => /\/contents\/(?:install\.sh|deploy\/packaging\/install\.sh)\?/.test(u)),
    'non-existent generic candidate paths must never be probed',
  );

  // Second candidate is used when the first is absent from the content API.
  const second = await fetchSourceInstallScript({
    sourceRepo: 'example-org/private-source',
    ref: 'b'.repeat(40),
    token: 'ghs_test_token',
    configuredPaths: '',
    fetchImpl: sourceTreeFetch({
      treePaths: PRIVATE_INSTALL_CANDIDATES,
      contents: { [PRIVATE_INSTALL_CANDIDATES[1]]: '#!/bin/sh\n' },
    }),
  });
  assert.equal(second.toString('utf8'), '#!/bin/sh\n');

  // Explicit override skips tree discovery entirely.
  const overrideRequests = [];
  const overridden = await resolveInstallScriptCandidatePaths({
    sourceRepo: 'example-org/private-source',
    ref: 'c'.repeat(40),
    token: 'ghs_test_token',
    configuredPaths: 'packaging/install.sh, ../bad, /abs',
    fetchImpl: sourceTreeFetch({ treePaths: [], requests: overrideRequests }),
  });
  assert.deepEqual(overridden, ['packaging/install.sh']);
  assert.equal(overrideRequests.length, 0);
});

test('install.sh fallback fails loudly when nothing resolves instead of shipping a release without install.sh', async () => {
  await assert.rejects(
    fetchSourceInstallScript({
      sourceRepo: 'example-org/private-source',
      ref: 'd'.repeat(40),
      token: 'ghs_test_token',
      configuredPaths: '',
      fetchImpl: sourceTreeFetch({ treePaths: ['README.md', 'install.sh'] }),
    }),
    /no install\.sh candidate path resolved/,
  );
  await assert.rejects(
    fetchSourceInstallScript({
      sourceRepo: 'example-org/private-source',
      ref: 'e'.repeat(40),
      token: 'ghs_test_token',
      configuredPaths: '',
      fetchImpl: sourceTreeFetch({ treePaths: PRIVATE_INSTALL_CANDIDATES, contents: {} }),
    }),
    /install\.sh could not be fetched from 2 resolved candidate/,
  );
  const promoteSrc = fs.readFileSync(path.resolve(import.meta.dirname, 'promote-release.mjs'), 'utf8');
  assert.ok(
    !promoteSrc.includes('Could not fetch install.sh from source repo'),
    'promoteRelease must not downgrade an unresolved install.sh to a warning',
  );
  assert.match(promoteSrc, /install\.sh could not be resolved from the source repository/);
  assert.match(promoteSrc, /install\.sh is not attached to the staging release and no source repository is configured/);
});

function makePruneRolloutRoot(t, { withDispatcher = false, withPruneScript = false } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-rollout-prune-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, 'scripts'), { recursive: true });
  fs.writeFileSync(path.join(root, 'scripts/rollout.sh'), '# fixture rollout\n');
  const tracked = ['scripts/rollout.sh'];
  if (withDispatcher) {
    fs.mkdirSync(path.join(root, path.dirname(PRIVATE_DISPATCH_REL)), { recursive: true });
    fs.writeFileSync(path.join(root, PRIVATE_DISPATCH_REL), '#!/usr/bin/env bash\n');
    tracked.push(PRIVATE_DISPATCH_REL);
  }
  if (withPruneScript) {
    fs.writeFileSync(path.join(root, 'scripts/prune-fixture.mjs'), '// prune\n');
    tracked.push('scripts/prune-fixture.mjs');
  }
  return { root: fs.realpathSync(root), tracked };
}

function pruneRolloutExec(root, tracked) {
  const actions = [];
  const execFileImpl = (cmd, args) => {
    if (cmd === 'git') {
      if (args.includes('--show-toplevel')) return `${root}\n`;
      if (args.includes('status')) return '';
      if (args.includes('ls-files')) return `${tracked.join('\0')}\0`;
      return `${'a'.repeat(40)}\n`;
    }
    actions.push({ cmd, args });
    return '';
  };
  return { actions, execFileImpl };
}

test('environment rollout without PROMOTE_PRUNE_SCRIPT routes pruning through the private CI dispatcher', (t) => {
  delete process.env.PROMOTE_PRUNE_SCRIPT;
  const { root, tracked } = makePruneRolloutRoot(t, { withDispatcher: true });
  const { actions, execFileImpl } = pruneRolloutExec(root, tracked);
  const plan = buildEnvironmentRolloutPlan({
    environment: 'staging',
    version: '0.1.1',
    buildNumber: '18',
    sourceSha: 'a'.repeat(40),
  });
  assert.equal(plan.container.prune_script, '');
  assert.deepEqual(plan.prune_command, ['bash', '<private-ci-dispatch>', 'prune-packages']);
  const result = executeEnvironmentRollout({
    environment: 'staging',
    version: '0.1.1',
    buildNumber: '18',
    sourceSha: 'a'.repeat(40),
    sourceRoot: root,
    githubToken: 'ghs_test_token',
    execFileImpl,
  });
  assert.equal(result.status, 'rolled-out');
  assert.deepEqual(actions, [
    { cmd: 'bash', args: ['scripts/rollout.sh', '--env', 'staging'] },
    { cmd: 'bash', args: [PRIVATE_DISPATCH_REL, 'prune-packages'] },
  ]);
});

test('environment rollout fails closed before any rollout when no prune task is available', (t) => {
  delete process.env.PROMOTE_PRUNE_SCRIPT;
  const { root, tracked } = makePruneRolloutRoot(t);
  const { actions, execFileImpl } = pruneRolloutExec(root, tracked);
  assert.throws(
    () => executeEnvironmentRollout({
      environment: 'production',
      version: '0.1.1',
      buildNumber: '18',
      sourceSha: 'a'.repeat(40),
      sourceRoot: root,
      githubToken: 'ghs_test_token',
      execFileImpl,
    }),
    /No package prune task available/,
  );
  assert.deepEqual(actions, [], 'no rollout or prune subprocess may run when pruning is unavailable');

  process.env.PROMOTE_PRUNE_SCRIPT = 'scripts/prune-fixture.mjs';
  const missing = pruneRolloutExec(root, tracked);
  assert.throws(
    () => executeEnvironmentRollout({
      environment: 'production',
      version: '0.1.1',
      buildNumber: '18',
      sourceSha: 'a'.repeat(40),
      sourceRoot: root,
      githubToken: 'ghs_test_token',
      execFileImpl: missing.execFileImpl,
    }),
    /missing the configured prune script/,
  );
  assert.deepEqual(missing.actions, []);
});

test('resolveCheckoutDispatcher ignores symlinked or unsafe dispatcher entries', (t) => {
  const { root } = makePruneRolloutRoot(t);
  fs.mkdirSync(path.join(root, path.dirname(PRIVATE_DISPATCH_REL)), { recursive: true });
  fs.symlinkSync('/etc/passwd', path.join(root, PRIVATE_DISPATCH_REL));
  assert.equal(resolveCheckoutDispatcher(root, () => `${PRIVATE_DISPATCH_REL}\0`), '');
  assert.equal(resolveCheckoutDispatcher(root, () => '../x\0'), '');
});

function extractDispatcherFinder(yml, srcExpr) {
  const startMarker = `DISPATCH_BIN="$(node -e '`;
  const start = yml.indexOf(startMarker);
  assert.ok(start >= 0, 'dispatcher finder must exist');
  const end = yml.indexOf(`' "${srcExpr}")"`, start);
  assert.ok(end > start, 'dispatcher finder terminator must exist');
  return yml.slice(start + startMarker.length, end);
}

function makeGitSource(t, files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-dispatch-src-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  execFileSync('git', ['init', '-q', root]);
  for (const [rel, body] of Object.entries(files)) {
    fs.mkdirSync(path.join(root, path.dirname(rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), body);
  }
  if (Object.keys(files).length > 0) {
    execFileSync('git', ['-C', root, 'add', '--', ...Object.keys(files)]);
  }
  return root;
}

function runFinder(script, src, override) {
  const env = { PATH: process.env.PATH };
  if (override !== undefined) env.PUBLIC_CI_DISPATCH = override;
  return spawnSync(process.execPath, ['-e', script, src], { env, encoding: 'utf8' });
}

test('workflow dispatcher finders fail closed on an invalid PUBLIC_CI_DISPATCH override in both workflows', (t) => {
  const workflowsDir = path.resolve(import.meta.dirname, '..', '.github', 'workflows');
  const promoteYml = fs.readFileSync(path.join(workflowsDir, 'promote-release.yml'), 'utf8');
  const publishYml = fs.readFileSync(path.join(workflowsDir, 'publish-agent-repo.yml'), 'utf8');
  const withDispatcher = makeGitSource(t, { [PRIVATE_DISPATCH_REL]: '#!/usr/bin/env bash\n' });
  const withoutDispatcher = makeGitSource(t, { 'README.md': '# source\n' });

  for (const [name, script, missingExit] of [
    ['promote-release.yml', extractDispatcherFinder(promoteYml, '$DOCS_TMP_DIR/source'), 0],
    ['publish-agent-repo.yml', extractDispatcherFinder(publishYml, '$SRC_DIR'), 1],
  ]) {
    const found = runFinder(script, withDispatcher);
    assert.equal(found.status, 0, `${name}: hashed dispatcher must resolve`);
    assert.equal(found.stdout, path.join(withDispatcher, PRIVATE_DISPATCH_REL));

    for (const badOverride of ['../escape.sh', '/abs/dispatch.sh', 'does/not/exist.sh']) {
      const bad = runFinder(script, withDispatcher, badOverride);
      assert.equal(bad.status, 1, `${name}: invalid override ${badOverride} must exit 1`);
      assert.equal(bad.stdout, '');
    }

    const missing = runFinder(script, withoutDispatcher);
    assert.equal(missing.status, missingExit, `${name}: missing dispatcher exit status`);
    assert.equal(missing.stdout, '');
  }
  assert.match(promoteYml, /' "\$DOCS_TMP_DIR\/source"\)" \|\| \{ echo "Error: private CI dispatcher resolution failed" >&2; exit 1; \}/);
  assert.match(publishYml, /' "\$SRC_DIR"\)" \|\| \{ echo "Error: private CI dispatcher resolution failed" >&2; exit 1; \}/);
});

function extractDeployConfigGuard(yml) {
  const normalized = String(yml).replace(/\r\n/g, '\n');
  const startMarker = '            if [ -z "$DISPATCH_BIN" ]; then\n';
  const start = normalized.indexOf(startMarker);
  assert.ok(start >= 0, 'promote-release.yml must guard missing dispatcher configuration');
  const end = normalized.indexOf('\n            fi\n', start);
  assert.ok(end > start);
  return normalized.slice(start, end + '\n            fi\n'.length);
}

function resolveBashExecutable() {
  if (process.platform !== 'win32') return 'bash';
  for (const candidate of [
    'C:\\Program Files\\Git\\bin\\bash.exe',
    'C:\\Program Files\\Git\\usr\\bin\\bash.exe',
  ]) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return 'bash';
}

function runDeployGuard(guard, docsTmpDir, env) {
  const script = `set -euo pipefail\nDISPATCH_BIN="$1"\nDOCS_TMP_DIR="$2"\n${guard}\necho GUARD_PASSED\n`;
  return spawnSync(resolveBashExecutable(), ['-c', script, 'guard', env.DISPATCH_BIN || '', docsTmpDir], {
    env: { PATH: process.env.PATH, ...env },
    encoding: 'utf8',
  });
}

test('promote-release deploy step refuses to report success when neither the dispatcher nor explicit deploy config is available', (t) => {
  const promoteYml = fs.readFileSync(
    path.resolve(import.meta.dirname, '..', '.github', 'workflows', 'promote-release.yml'),
    'utf8',
  );
  const guard = extractDeployConfigGuard(promoteYml);
  const docsTmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-deploy-guard-'));
  t.after(() => fs.rmSync(docsTmpDir, { recursive: true, force: true }));
  fs.mkdirSync(path.join(docsTmpDir, 'source', 'ops'), { recursive: true });
  fs.writeFileSync(path.join(docsTmpDir, 'source', 'ops', 'prune.mjs'), '// prune\n');

  const crlfGuard = extractDeployConfigGuard(promoteYml.replace(/\r?\n/g, '\r\n'));
  assert.equal(crlfGuard, guard);
  const crlfExplicit = runDeployGuard(
    crlfGuard,
    docsTmpDir,
    {
      CLOUD_WEB_PAGES_PROJECT: 'cdn-proj',
      DOCS_PAGES_PROJECT: 'docs-proj',
      WEBSITE_PAGES_PROJECT: 'site-proj',
      PROMOTE_PRUNE_SCRIPT: 'ops/prune.mjs',
    },
  );
  assert.equal(crlfExplicit.status, 0, crlfExplicit.stderr);
  assert.match(crlfExplicit.stdout, /GUARD_PASSED/);

  const none = runDeployGuard(guard, docsTmpDir, {});
  assert.equal(none.status, 1);
  assert.ok(!none.stdout.includes('GUARD_PASSED'));
  assert.match(
    none.stderr,
    /missing: CLOUD_WEB_PAGES_PROJECT DOCS_PAGES_PROJECT WEBSITE_PAGES_PROJECT PROMOTE_PRUNE_SCRIPT/,
  );

  const partial = runDeployGuard(guard, docsTmpDir, {
    CLOUD_WEB_PAGES_PROJECT: 'cdn-proj',
    DOCS_PAGES_PROJECT: 'docs-proj',
  });
  assert.equal(partial.status, 1);
  assert.match(partial.stderr, /missing: WEBSITE_PAGES_PROJECT PROMOTE_PRUNE_SCRIPT/);

  const fullConfig = {
    CLOUD_WEB_PAGES_PROJECT: 'cdn-proj',
    DOCS_PAGES_PROJECT: 'docs-proj',
    WEBSITE_PAGES_PROJECT: 'site-proj',
  };
  const badPrune = runDeployGuard(guard, docsTmpDir, { ...fullConfig, PROMOTE_PRUNE_SCRIPT: 'ops/absent.mjs' });
  assert.equal(badPrune.status, 1);
  assert.match(badPrune.stderr, /PROMOTE_PRUNE_SCRIPT does not name a regular file/);

  const explicit = runDeployGuard(guard, docsTmpDir, { ...fullConfig, PROMOTE_PRUNE_SCRIPT: 'ops/prune.mjs' });
  assert.equal(explicit.status, 0, explicit.stderr);
  assert.match(explicit.stdout, /GUARD_PASSED/);

  const dispatched = runDeployGuard(guard, docsTmpDir, { DISPATCH_BIN: '/opaque/dispatch' });
  assert.equal(dispatched.status, 0, dispatched.stderr);
  assert.match(dispatched.stdout, /GUARD_PASSED/);

  assert.ok(
    !promoteYml.includes('prune-packages >/dev/null 2>&1 || true'),
    'dispatcher prune failures must surface a visible warning',
  );
});

test('assertStoreTrackIsolation allows publish_github_release + internal ONLY when rollout_environment is none', () => {
  assert.doesNotThrow(() =>
    assertStoreTrackIsolation({
      rolloutEnvironment: 'none',
      publishGithubRelease: true,
      androidStoreAction: 'internal',
    }),
  );
  assert.doesNotThrow(() =>
    assertStoreTrackIsolation({
      rolloutEnvironment: 'none',
      publishGithubRelease: true,
      iosStoreAction: 'internal',
      androidStoreAction: 'internal',
    }),
  );
  for (const disallowed of [
    { rolloutEnvironment: 'auto', publishGithubRelease: true, androidStoreAction: 'internal' },
    { rolloutEnvironment: 'staging', publishGithubRelease: true, androidStoreAction: 'internal' },
    { rolloutEnvironment: 'production', publishGithubRelease: true, androidStoreAction: 'internal' },
    { rolloutEnvironment: 'none', publishGithubRelease: true, androidStoreAction: 'alpha' },
    { rolloutEnvironment: 'none', publishGithubRelease: true, androidStoreAction: 'beta' },
    { rolloutEnvironment: 'none', publishGithubRelease: true, iosStoreAction: 'internal', androidStoreAction: 'production' },
  ]) {
    assert.throws(
      () => assertStoreTrackIsolation(disallowed),
      /Cannot (?:publish public GitHub Release|mix pre-release store tracks|target production)/,
    );
  }
});

test('promote-release.yml decouples independent Apple tracks, removes redundant Ubuntu E2E leg, and deduplicates release/Pages pruning', () => {
  const promoteYml = fs.readFileSync(
    path.resolve(import.meta.dirname, '..', '.github', 'workflows', 'promote-release.yml'),
    'utf8',
  );
  const appleGated = releaseWorkflowJob('promote-release.yml', 'promote_apple');
  const appleParallel = releaseWorkflowJob('promote-release.yml', 'promote_apple_independent');
  assert.match(appleGated, /inputs\.rollout_environment == 'production' \|\| inputs\.ios_store_action == 'app-store' \|\| inputs\.macos_store_action == 'app-store'/);
  assert.match(appleParallel, /inputs\.rollout_environment != 'production' && inputs\.ios_store_action != 'app-store' && inputs\.macos_store_action != 'app-store'/);

  const verifyJob = releaseWorkflowJob('promote-release.yml', 'verify_agent_install');
  assert.match(verifyJob, /runner:\s*\[windows-2025,\s*xcode-27\]/);
  assert.ok(!verifyJob.includes('ubuntu-24.04'), 'verify_agent_install must not duplicate the inline Ubuntu leg already run in promote');

  const pruneStep = releaseWorkflowStep(
    releaseWorkflowJob('promote-release.yml', 'promote'),
    'Prune Superseded GitHub Releases & Staging Candidates',
  );
  assert.match(pruneStep, /!inputs\.publish_github_release && steps\.rollout_environment\.outputs\.environment == 'production'/);
  assert.ok(!promoteYml.includes('--prune-pages'), 'promote-release.yml must not run duplicate --prune-pages before PROMOTE_PRUNE_SCRIPT');
});

test('ipaHasShebangFlutterAssetTxt skips ditto on clean IPAs and detects deflated shebangs without unpacking', async () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-ipa-inspect-'));
  try {
    const cleanIpa = path.join(tempDir, 'clean.ipa');
    fs.writeFileSync(
      cleanIpa,
      createZipBuffer({
        'Payload/Runner.app/Info.plist': 'plist-data',
        'Payload/Runner.app/Frameworks/App.framework/flutter_assets/assets/notes.txt': 'plain text asset\n',
      }),
    );
    assert.equal(ipaHasShebangFlutterAssetTxt(cleanIpa), false);

    // Build a real deflated ZIP containing a shebang in flutter_assets/*.txt.
    const makeDeflatedZip = (name, plainText) => {
      const nameBuf = Buffer.from(name, 'utf8');
      const plainBuf = Buffer.from(plainText, 'utf8');
      const compBuf = zlib.deflateRawSync(plainBuf);
      const localHdr = Buffer.alloc(30);
      localHdr.writeUInt32LE(0x04034b50, 0);
      localHdr.writeUInt16LE(20, 4);
      localHdr.writeUInt16LE(8, 8); // deflate
      localHdr.writeUInt32LE(compBuf.length, 18);
      localHdr.writeUInt32LE(plainBuf.length, 22);
      localHdr.writeUInt16LE(nameBuf.length, 26);

      const cdOffset = localHdr.length + nameBuf.length + compBuf.length;
      const cdHdr = Buffer.alloc(46);
      cdHdr.writeUInt32LE(0x02014b50, 0);
      cdHdr.writeUInt16LE(20, 4);
      cdHdr.writeUInt16LE(20, 6);
      cdHdr.writeUInt16LE(8, 10); // deflate
      cdHdr.writeUInt32LE(compBuf.length, 20);
      cdHdr.writeUInt32LE(plainBuf.length, 24);
      cdHdr.writeUInt16LE(nameBuf.length, 28);
      cdHdr.writeUInt32LE(0, 42);

      const cdSize = cdHdr.length + nameBuf.length;
      const eocd = Buffer.alloc(22);
      eocd.writeUInt32LE(0x06054b50, 0);
      eocd.writeUInt16LE(1, 8);
      eocd.writeUInt16LE(1, 10);
      eocd.writeUInt32LE(cdSize, 12);
      eocd.writeUInt32LE(cdOffset, 16);
      return Buffer.concat([localHdr, nameBuf, compBuf, cdHdr, nameBuf, eocd]);
    };

    const deflatedCleanIpa = path.join(tempDir, 'deflated-clean.ipa');
    fs.writeFileSync(
      deflatedCleanIpa,
      makeDeflatedZip('Payload/Runner.app/flutter_assets/readme.txt', 'hello world\n'),
    );
    assert.equal(ipaHasShebangFlutterAssetTxt(deflatedCleanIpa), false);

    const deflatedSuspectIpa = path.join(tempDir, 'deflated-suspect.ipa');
    fs.writeFileSync(
      deflatedSuspectIpa,
      makeDeflatedZip('Payload/Runner.app/flutter_assets/helper.txt', '#!/bin/bash\necho hi\n'),
    );
    assert.equal(ipaHasShebangFlutterAssetTxt(deflatedSuspectIpa), true);

    const malformedIpa = path.join(tempDir, 'malformed.ipa');
    fs.writeFileSync(malformedIpa, Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x00]));
    assert.equal(ipaHasShebangFlutterAssetTxt(malformedIpa), true);

    // Verify promoteIosToAppStoreConnect does NOT invoke ditto on a clean IPA.
    const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const appleSigningConfigJson = JSON.stringify({
      APP_STORE_CONNECT_KEY_ID: 'KEY1234567',
      APP_STORE_CONNECT_ISSUER_ID: '11111111-2222-3333-4444-555555555555',
      APP_STORE_CONNECT_API_KEY_BASE64: Buffer.from(
        privateKey.export({ type: 'pkcs8', format: 'pem' }),
        'utf8',
      ).toString('base64'),
    });
    const commands = [];
    const res = await promoteIosToAppStoreConnect({
      version: '0.1.9',
      buildNumber: '90',
      action: 'testflight',
      ipaPath: cleanIpa,
      iosSigningConfigJson: appleSigningConfigJson,
      execFileImpl: (cmd, args) => {
        commands.push({ cmd, args });
      },
    });
    assert.equal(res.status, 'uploaded-to-testflight');
    assert.equal(
      commands.filter((c) => c.cmd === 'ditto').length,
      0,
      'clean IPA must skip full ditto unpack completely',
    );
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('promoteAndroidToPlayStore retries with a fresh edit when an edit expires mid-promotion', async () => {
  assert.equal(isExpiredPlayEditError(new Error('Play API POST /edits/123:commit failed: Edit has expired')), true);
  assert.equal(isExpiredPlayEditError(new Error('HTTP 403 Forbidden')), false);

  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const serviceAccountJson = JSON.stringify({
    type: 'service_account',
    client_email: 'play-publisher@example-project.iam.gserviceaccount.test',
    private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    token_uri: 'https://oauth2.googleapis.com/token',
  });
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-play-retry-'));
  try {
    const aabPath = path.join(tempDir, 'app.aab');
    const aabBytes = Buffer.from('real-aab-payload-bytes');
    const aabSha = crypto.createHash('sha256').update(aabBytes).digest('hex');
    fs.writeFileSync(aabPath, aabBytes);

    let editCounter = 0;
    const deletedEdits = [];
    const committedEdits = [];
    const result = await promoteAndroidToPlayStore({
      version: '0.1.9',
      buildNumber: '91',
      track: 'internal',
      aabPath,
      serviceAccountJson,
      packageName: 'com.leapterm.app',
      storeListings: TEST_STORE_LISTINGS,
      fetchImpl: async (url, opts = {}) => {
        const u = String(url);
        const method = opts.method || 'GET';
        if (u === 'https://oauth2.googleapis.com/token') {
          return new Response(JSON.stringify({ access_token: 'tok-play' }), { status: 200 });
        }
        if (u.endsWith('/edits') && method === 'POST') {
          editCounter += 1;
          return new Response(JSON.stringify({ id: `edit-${editCounter}` }), { status: 200 });
        }
        if (u.includes('/edits/edit-1') && method === 'DELETE') {
          deletedEdits.push('edit-1');
          return new Response(null, { status: 204 });
        }
        if (u.includes('/edits/edit-1/bundles') && method === 'GET') {
          return new Response(JSON.stringify({ bundles: [] }), { status: 200 });
        }
        if (u.includes('/edits/edit-1/bundles?uploadType=media') && method === 'POST') {
          return new Response(
            JSON.stringify({ error: { message: 'This edit has expired.' } }),
            { status: 400 },
          );
        }
        if (u.includes('/edits/edit-2/bundles') && method === 'GET') {
          return new Response(JSON.stringify({ bundles: [] }), { status: 200 });
        }
        if (u.includes('/edits/edit-2/bundles?uploadType=media') && method === 'POST') {
          return new Response(
            JSON.stringify({ versionCode: 91, sha256: aabSha }),
            { status: 200 },
          );
        }
        if (
          u.includes('/edits/edit-2/listings/') ||
          u.includes('/edits/edit-2/tracks/') ||
          u.includes('/edits/edit-2:validate')
        ) {
          return new Response(JSON.stringify({}), { status: 200 });
        }
        if (u.includes('/edits/edit-2:commit') && method === 'POST') {
          committedEdits.push('edit-2');
          return new Response(JSON.stringify({}), { status: 200 });
        }
        throw new Error(`Unexpected Play API call: ${method} ${u}`);
      },
    });
    assert.equal(result.status, 'committed');
    assert.equal(editCounter, 2);
    assert.deepEqual(deletedEdits, ['edit-1']);
    assert.deepEqual(committedEdits, ['edit-2']);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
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

test('promoteMacosToAppStoreConnect rejects Sparkle/direct builds, fails closed without app signing identity, and signs MAS bundles with ReleaseAppStore entitlements before productbuild', async () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leap-mas-pkg-'));
  try {
    const appFixture = path.join(tempDir, 'LeapTerm.app');
    const writeFile = (rel, content) => {
      const target = path.join(appFixture, rel);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, content);
    };
    const masBasePlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
\t<key>CFBundleExecutable</key>
\t<string>LeapTerm</string>
\t<key>CFBundleIdentifier</key>
\t<string>com.leapterm.app</string>
\t<key>CFBundleVersion</key>
\t<string>42</string>
\t<key>SMPrivilegedExecutables</key>
\t<dict>
\t\t<key>com.leapterm.app.vpn-helper</key>
\t\t<string>identifier "com.leapterm.app.vpn-helper"</string>
\t</dict>
</dict>
</plist>
`;
    const directInfoPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
\t<key>LeapUpdateDistribution</key><string>direct</string>
\t<key>SUFeedURL</key><string>https://updates.example.test/appcast.xml</string>
\t<key>SUPublicEDKey</key><string>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</string>
\t<key>CFBundleExecutable</key>
\t<string>LeapTerm</string>
\t<key>CFBundleIdentifier</key>
\t<string>com.leapterm.app</string>
\t<key>CFBundleVersion</key>
\t<string>42</string>
</dict>
</plist>
`;

    // 0. resolveMacosStoreAssetName refuses direct Sparkle macos-arm64.zip fallback and prefers MAS artifacts.
    assert.throws(
      () =>
        resolveMacosStoreAssetName('0.1.1', new Map([['leapterm-0.1.1-macos-arm64.zip', {}]])),
      /requires a dedicated Mac App Store build asset/,
    );
    assert.equal(
      resolveMacosStoreAssetName(
        '0.1.1',
        new Map([
          ['leapterm-0.1.1-macos-arm64.zip', {}],
          ['leapterm-0.1.1-macos-appstore-arm64.zip', {}],
          ['leapterm-0.1.1-macos-appstore.pkg', {}],
        ]),
      ),
      'leapterm-0.1.1-macos-appstore.pkg',
    );
    assert.equal(
      resolveMacosStoreAssetName(
        '0.1.1',
        new Map([
          ['leapterm-0.1.1-macos-arm64.zip', {}],
          ['leapterm-0.1.1-macos-appstore-arm64.zip', {}],
        ]),
      ),
      'leapterm-0.1.1-macos-appstore-arm64.zip',
    );

    // 1. Direct Sparkle.framework bundle or LeapUpdateDistribution=direct or Mach-O Sparkle linkage must fail closed.
    writeFile('Contents/Info.plist', masBasePlist);
    writeFile('Contents/MacOS/LeapTerm', 'main-binary');
    writeFile('Contents/Frameworks/Sparkle.framework/Versions/B/Sparkle', 'sparkle-bin');
    assert.throws(
      () => sanitizeMacosBundleForAppStore(appFixture),
      /Sparkle\.framework/,
    );
    fs.rmSync(path.join(appFixture, 'Contents/Frameworks/Sparkle.framework'), {
      recursive: true,
      force: true,
    });

    writeFile('Contents/Info.plist', directInfoPlist);
    assert.throws(
      () => sanitizeMacosBundleForAppStore(appFixture),
      /direct updater distribution|LEAP_MACOS_APP_STORE=false/,
    );

    writeFile('Contents/Info.plist', masBasePlist);
    assert.throws(
      () =>
        sanitizeMacosBundleForAppStore(appFixture, {
          execFileImpl: (cmd) => {
            if (cmd === 'otool') {
              return 'Contents/MacOS/LeapTerm:\n\t@rpath/Sparkle.framework/Versions/B/Sparkle (compatibility version 2.0.0)\n';
            }
            return '';
          },
        }),
      /Mach-O binary links Sparkle\.framework/,
    );

    // 2. Non-Sparkle MAS bundle with residual helper items is sanitized properly.
    writeFile('Contents/MacOS/leap-agent', 'agent-binary');
    writeFile('Contents/Helpers/leapterm-command-runner', 'runner-binary');
    writeFile('Contents/Frameworks/libclient_ffi.dylib', 'dylib-bytes');
    writeFile('Contents/updater-licenses/Sparkle-2.10.0-LICENSE.txt', 'MIT');
    writeFile('Contents/Library/LaunchServices/com.leapterm.app.vpn-helper', 'helper-bin');
    writeFile('Contents/Library/LaunchDaemons/com.leapterm.app.vpn-helper.plist', '<plist/>');
    writeFile('Contents/embedded.provisionprofile', 'direct-mac-profile');

    const sanitizeRes = sanitizeMacosBundleForAppStore(appFixture, {
      execFileImpl: () => '',
    });
    assert.equal(sanitizeRes.hasBundleContents, true);
    assert.equal(sanitizeRes.hasMasProvisioningProfile, false);
    assert.equal(fs.existsSync(path.join(appFixture, 'Contents/updater-licenses')), false);
    assert.equal(fs.existsSync(path.join(appFixture, 'Contents/Library/LaunchServices/com.leapterm.app.vpn-helper')), false);
    assert.equal(fs.existsSync(path.join(appFixture, 'Contents/Library/LaunchDaemons/com.leapterm.app.vpn-helper.plist')), false);
    assert.equal(fs.existsSync(path.join(appFixture, 'Contents/Library')), false);
    assert.equal(fs.existsSync(path.join(appFixture, 'Contents/embedded.provisionprofile')), false);
    assert.equal(fs.existsSync(path.join(appFixture, 'Contents/Frameworks/libclient_ffi.dylib')), true);

    const cleanedPlist = fs.readFileSync(path.join(appFixture, 'Contents/Info.plist'), 'utf8');
    assert.equal(cleanedPlist.includes('SMPrivilegedExecutables'), false);
    assert.equal(cleanedPlist.includes('com.leapterm.app.vpn-helper'), false);
    assert.ok(cleanedPlist.includes('<string>com.leapterm.app</string>'));
    assert.ok(cleanedPlist.includes('<string>LeapTerm</string>'));

    const targets = collectMacosNestedSigningTargets(appFixture);
    assert.deepEqual(
      targets.map((t) => [path.relative(appFixture, t.path).split(path.sep).join('/'), t.inheritSandbox]),
      [
        ['Contents/Frameworks/libclient_ffi.dylib', false],
        ['Contents/Helpers/leapterm-command-runner', true],
        ['Contents/MacOS/leap-agent', true],
      ],
    );

    const entNoProfile = buildMacosAppStoreEntitlementsPlist({ includeAssociatedDomains: false });
    assert.ok(entNoProfile.includes('com.apple.security.app-sandbox'));
    assert.equal(entNoProfile.includes('com.apple.developer.associated-domains'), false);
    assert.equal(entNoProfile.includes('temporary-exception.mach-lookup.global-name'), false);
    const entWithProfile = buildMacosAppStoreEntitlementsPlist({ includeAssociatedDomains: true });
    assert.ok(entWithProfile.includes('com.apple.developer.associated-domains'));
    assert.equal(entWithProfile.includes('temporary-exception.mach-lookup.global-name'), false);
    const inheritEnt = buildMacosSandboxInheritEntitlementsPlist();
    assert.ok(inheritEnt.includes('com.apple.security.inherit'));

    // 3. Missing app signing identity on a bundle with Contents/ must fail closed (never package broken signature seal).
    const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const p8Pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
    const macZipPath = path.join(tempDir, 'leapterm-0.1.1-macos-appstore-arm64.zip');
    fs.writeFileSync(macZipPath, 'mas-zip-fixture');
    const installerOnlyConfig = JSON.stringify({
      APP_STORE_CONNECT_KEY_ID: 'ASCKEY1234',
      APP_STORE_CONNECT_ISSUER_ID: '11111111-2222-3333-4444-555555555555',
      APP_STORE_CONNECT_API_KEY_BASE64: Buffer.from(p8Pem, 'utf8').toString('base64'),
      MACOS_INSTALLER_IDENTITY: '3rd Party Mac Developer Installer: OmniSolo LLC (TEAM123456)',
      MACOS_INSTALLER_CERTIFICATE_BASE64: Buffer.from('installer-p12').toString('base64'),
      MACOS_INSTALLER_CERTIFICATE_PASSWORD: 'installer-password',
    });
    await assert.rejects(
      () =>
        promoteMacosToAppStoreConnect({
          version: '0.1.1',
          buildNumber: '42',
          action: 'testflight',
          packagePath: macZipPath,
          macosSigningConfigJson: installerOnlyConfig,
          execFileImpl: (cmd, args) => {
            if (cmd === 'ditto') {
              const outApp = path.join(args[3], 'LeapTerm.app');
              fs.cpSync(appFixture, outApp, { recursive: true });
            }
            return '';
          },
        }),
      /requires an app signing identity \/ certificate/,
    );

    // 4. Full MAS re-sign & productbuild succeeds cleanly with app signing cert + MAS provisioning profile.
    const signingConfig = JSON.stringify({
      ...JSON.parse(installerOnlyConfig),
      MACOS_APP_STORE_CERTIFICATE_BASE64: Buffer.from('app-p12').toString('base64'),
      MACOS_APP_STORE_CERTIFICATE_PASSWORD: 'app-password',
      MACOS_APP_STORE_PROVISIONING_PROFILE_BASE64: Buffer.from('mas-profile').toString('base64'),
    });

    const recordedCalls = [];
    let observedMainEntitlements = '';
    let observedHelperEntitlements = '';
    let embeddedProfileInPkgInput = false;
    const res = await promoteMacosToAppStoreConnect({
      version: '0.1.1',
      buildNumber: '42',
      action: 'testflight',
      packagePath: macZipPath,
      macosSigningConfigJson: signingConfig,
      execFileImpl: (cmd, args) => {
        recordedCalls.push({ cmd, args });
        if (cmd === 'ditto') {
          const extractDir = args[3];
          const outApp = path.join(extractDir, 'LeapTerm.app');
          fs.cpSync(appFixture, outApp, { recursive: true });
          fs.mkdirSync(path.join(outApp, 'Contents/Library/LaunchServices'), { recursive: true });
          fs.writeFileSync(path.join(outApp, 'Contents/Library/LaunchServices/com.leapterm.app.vpn-helper'), 'helper');
          fs.writeFileSync(path.join(outApp, 'Contents/Info.plist'), masBasePlist);
          fs.writeFileSync(path.join(outApp, 'Contents/embedded.provisionprofile'), 'direct-profile');
          return '';
        }
        if (cmd === 'security' && args[0] === 'find-identity') {
          return '  1) AABBCCDDEEFF00112233445566778899AABBCCDD "Apple Distribution: OmniSolo LLC (TEAM123456)"\n     1 valid identities found';
        }
        if (cmd === 'codesign' && args[0] === '-f') {
          const entIdx = args.indexOf('--entitlements');
          if (entIdx >= 0) {
            const entBody = fs.readFileSync(args[entIdx + 1], 'utf8');
            if (args[args.length - 1].endsWith('LeapTerm.app')) {
              observedMainEntitlements = entBody;
            } else {
              observedHelperEntitlements = entBody;
            }
          }
        }
        if (cmd === 'productbuild') {
          const compApp = args[args.indexOf('--component') + 1];
          embeddedProfileInPkgInput =
            fs.readFileSync(path.join(compApp, 'Contents/embedded.provisionprofile'), 'utf8') === 'mas-profile';
          assert.equal(fs.existsSync(path.join(compApp, 'Contents/Library/LaunchServices/com.leapterm.app.vpn-helper')), false);
          assert.equal(fs.readFileSync(path.join(compApp, 'Contents/Info.plist'), 'utf8').includes('SMPrivilegedExecutables'), false);
        }
        return '';
      },
    });
    assert.equal(res.status, 'uploaded-to-testflight');
    assert.equal(embeddedProfileInPkgInput, true);
    assert.ok(observedHelperEntitlements.includes('com.apple.security.inherit'));
    assert.ok(observedMainEntitlements.includes('com.apple.security.app-sandbox'));
    assert.ok(observedMainEntitlements.includes('com.apple.developer.associated-domains'));
    assert.equal(observedMainEntitlements.includes('temporary-exception.mach-lookup.global-name'), false);
    const codesignVerifyIdx = recordedCalls.findIndex((c) => c.cmd === 'codesign' && c.args[0] === '-v');
    const productbuildIdx = recordedCalls.findIndex((c) => c.cmd === 'productbuild');
    assert.ok(codesignVerifyIdx > 0 && productbuildIdx > codesignVerifyIdx);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});
