import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createRequire } from 'node:module';
import { access, mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const frontend = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(import.meta.url);
const esbuild = createRequire(require.resolve('vite'))('esbuild');

function collectNestedKeys(obj, prefix = '') {
  const keys = [];
  for (const [key, value] of Object.entries(obj)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      keys.push(...collectNestedKeys(value, path));
    } else {
      keys.push(path);
    }
  }
  return keys.sort();
}

async function listFilesRecursive(dir) {
  const entries = await readdir(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await listFilesRecursive(full)));
    } else {
      files.push(full);
    }
  }
  return files;
}

async function pathExists(target) {
  try {
    await access(target);
    return true;
  } catch {
    return false;
  }
}

test('controller API removes all proxy routing/policy/template methods and retains LOCAL_PROXY_INSTANCE_ID protection', async context => {
  const temporary = await mkdtemp(join(tmpdir(), 'vela-device-proxy-api-'));
  context.after(() => rm(temporary, { recursive: true, force: true }));
  const apiOut = join(temporary, 'api.cjs');
  const helperOut = join(temporary, 'device-proxy.cjs');
  const permOut = join(temporary, 'instance-permissions.cjs');

  await Promise.all([
    esbuild.build({
      entryPoints: [join(frontend, 'src/lib/api.ts')],
      outfile: apiOut,
      bundle: true,
      platform: 'node',
      format: 'cjs',
      logLevel: 'silent',
    }),
    esbuild.build({
      entryPoints: [join(frontend, 'src/lib/device-proxy.ts')],
      outfile: helperOut,
      bundle: true,
      platform: 'node',
      format: 'cjs',
      logLevel: 'silent',
    }),
    esbuild.build({
      entryPoints: [join(frontend, 'src/components/InstancePermissions.ts')],
      outfile: permOut,
      bundle: true,
      platform: 'node',
      format: 'cjs',
      logLevel: 'silent',
    }),
  ]);

  const ApiClient = require(apiOut).default;
  const helpers = require(helperOut);
  const permissions = require(permOut);

  const removedMethods = [
    // Legacy global proxy endpoints
    'get_proxy_policy',
    'update_proxy_policy',
    'query_proxy_runtime',
    'select_proxy_group_target',
    'trigger_proxy_probe',
    'list_proxy_providers',
    'upsert_proxy_provider',
    'delete_proxy_provider',
    'sync_proxy_provider',
    // Controller-side per-device proxy control / template / ruleset / runtime endpoints
    'get_device_proxy_policy',
    'update_device_proxy_policy',
    'reset_device_proxy_policy',
    'refresh_device_proxy_policy',
    'import_device_proxy_subscription',
    'get_device_proxy_runtime',
    'probe_device_proxy',
    'select_device_proxy_group_target',
    'list_proxy_templates',
    'create_proxy_template',
    'update_proxy_template',
    'delete_proxy_template',
    'parse_proxy_rules',
    'list_ruleset_cache_status',
    'refresh_single_ruleset',
    'test_proxy_rule',
  ];

  for (const method of removedMethods) {
    assert.equal(
      method in ApiClient.prototype,
      false,
      `controller proxy control method ${method} must be removed from ApiClient.prototype`,
    );
  }

  // Native member role / proxy_exit declaration updates remain supported
  assert.equal(typeof ApiClient.prototype.update_network_member, 'function');

  // device-proxy.ts must only export LOCAL_PROXY_INSTANCE_ID and isLocalProxyInstanceId
  assert.deepEqual(
    Object.keys(helpers).sort(),
    ['LOCAL_PROXY_INSTANCE_ID', 'isLocalProxyInstanceId'],
  );
  assert.equal(helpers.isLocalProxyInstanceId(helpers.LOCAL_PROXY_INSTANCE_ID), true);
  assert.equal(
    helpers.isLocalProxyInstanceId(`  ${helpers.LOCAL_PROXY_INSTANCE_ID.toUpperCase()}  `),
    true,
  );
  assert.equal(helpers.isLocalProxyInstanceId('20000000-0000-4000-8000-000000000002'), false);
  assert.equal(helpers.isLocalProxyInstanceId(null), false);
  assert.equal(helpers.isLocalProxyInstanceId(undefined), false);

  // Verify LOCAL_PROXY_INSTANCE_ID cannot be edited, stopped, started, or deleted even when config_permission = 0
  const proxyRow = {
    id: helpers.LOCAL_PROXY_INSTANCE_ID,
    meta: { network_name: 'local-proxy', config_permission: 0 },
  };
  assert.equal(permissions.canEditInstance(proxyRow), false);
  assert.equal(permissions.canDeleteInstance(proxyRow), false);
  assert.equal(permissions.canChangeInstanceState(proxyRow, true), false);
  assert.equal(permissions.canChangeInstanceState(proxyRow, false), false);

  const regularRow = {
    id: '20000000-0000-4000-8000-000000000002',
    meta: { network_name: 'office', config_permission: 0 },
  };
  assert.equal(permissions.canEditInstance(regularRow), true);
  assert.equal(permissions.canDeleteInstance(regularRow), true);
  assert.equal(permissions.canChangeInstanceState(regularRow, true), true);
  assert.equal(permissions.canChangeInstanceState(regularRow, false), true);
});

test('controller frontend enforces architectural boundary, keeps NetworkProxyExits intact, and maintains locale parity with zero emojis', async () => {
  const deletedPaths = [
    'src/pages/RoutingPage.tsx',
    'src/components/routing',
    'src/components/DeviceProxyPanel.tsx',
    'src/components/DeviceProxyDialogs.tsx',
  ];
  for (const rel of deletedPaths) {
    assert.equal(
      await pathExists(join(frontend, rel)),
      false,
      `${rel} must be deleted`,
    );
  }

  const forbiddenRefs = [
    '/proxy-policy',
    '/proxy-runtime',
    '/proxy-probe',
    '/proxy-import',
    '/proxy-groups',
    '/proxy/templates',
    '/proxy/ruleset-cache',
    '/proxy/test-rule',
    '/proxy/parse-rules',
    '/proxy/policy',
    '/proxy/runtime',
    '/proxy/probe',
    '/proxy/groups',
    '/proxy/providers',
    '#/h/routing',
    '/h/routing',
  ];

  const srcFiles = await listFilesRecursive(join(frontend, 'src'));
  const emojiRegex = /\p{Extended_Pictographic}/u;

  for (const file of srcFiles) {
    const content = await readFile(file, 'utf8');
    for (const forbidden of forbiddenRefs) {
      assert.equal(
        content.includes(forbidden),
        false,
        `${file} must not reference ${forbidden}`,
      );
    }
    assert.equal(emojiRegex.test(content), false, `${file} must contain zero emojis`);
  }

  const exitsSource = await readFile(join(frontend, 'src/components/NetworkProxyExits.tsx'), 'utf8');
  assert.match(exitsSource, /restrictToAllowedMembers:\s*false/);
  assert.match(
    exitsSource,
    /const eligibleMembers = regularMembers\.filter\(m => m\.device_id !== draft\.deviceId\);/,
    'eligibleMembers must allow all platforms (Linux, Android, Windows, macOS)',
  );
  assert.match(exitsSource, /revocation_state/);

  const localeFiles = await listFilesRecursive(join(frontend, 'public/locales'));
  for (const file of localeFiles) {
    const text = await readFile(file, 'utf8');
    assert.equal(emojiRegex.test(text), false, `${file} must contain zero emojis`);
  }

  for (const ns of ['app.json', 'common.json', 'networks.json', 'devices.json']) {
    const zh = JSON.parse(await readFile(join(frontend, 'public/locales/zh-CN', ns), 'utf8'));
    const en = JSON.parse(await readFile(join(frontend, 'public/locales/en', ns), 'utf8'));
    assert.deepEqual(
      collectNestedKeys(zh),
      collectNestedKeys(en),
      `zh-CN and en keys must match for ${ns}`,
    );
  }

  const zhApp = JSON.parse(await readFile(join(frontend, 'public/locales/zh-CN/app.json'), 'utf8'));
  const zhDevices = JSON.parse(await readFile(join(frontend, 'public/locales/zh-CN/devices.json'), 'utf8'));
  assert.equal('routing' in zhApp.nav, false, 'nav.routing must be removed from app.json');
  assert.equal('proxy' in zhDevices, false, 'proxy.* must be removed from devices.json');
  assert.equal('proxy' in zhDevices.tabs, false, 'tabs.proxy must be removed from devices.json');
});
