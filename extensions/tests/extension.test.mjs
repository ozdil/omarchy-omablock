import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extRoot = path.resolve(__dirname, '..');
const chromeDir = path.join(extRoot, 'chrome');
const firefoxDir = path.join(extRoot, 'firefox');

const helpers = require(path.join(chromeDir, 'whitelist.js'));

function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

test('Chrome and Firefox manifests match v2.0.0 contract', () => {
  const chrome = readJson(path.join(chromeDir, 'manifest.json'));
  const firefox = readJson(path.join(firefoxDir, 'manifest.json'));

  assert.equal(chrome.manifest_version, 3);
  assert.equal(firefox.manifest_version, 3);
  assert.equal(chrome.version, '2.0.0');
  assert.equal(firefox.version, '2.0.0');
  assert.ok(chrome.key, 'Chrome manifest preserves extension key');
  assert.equal('key' in firefox, false, 'Firefox manifest omits Chrome key');
  assert.equal(chrome.background.service_worker, 'background.js');
  assert.deepEqual(firefox.background.scripts, ['whitelist.js', 'background.js']);
  assert.equal(firefox.browser_specific_settings.gecko.id, 'omablock-bridge@ozanozdil.com');
  assert.equal(firefox.browser_specific_settings.gecko.strict_min_version, '128.0');
  assert.deepEqual(firefox.browser_specific_settings.gecko.data_collection_permissions.required, ['none']);

  for (const perm of ['declarativeNetRequest', 'storage', 'alarms', 'tabs']) {
    assert.ok(chrome.permissions.includes(perm), `Chrome missing ${perm}`);
    assert.ok(firefox.permissions.includes(perm), `Firefox missing ${perm}`);
  }
  assert.equal(chrome.declarative_net_request.rule_resources.length, 3);
  assert.equal(firefox.declarative_net_request.rule_resources.length, 3);
});

test('Generated DNR rulesets are valid, unique, and meet size thresholds', () => {
  for (const target of [chromeDir, firefoxDir]) {
    const ads = readJson(path.join(target, 'rules/ads_trackers.json'));
    const privacy = readJson(path.join(target, 'rules/privacy_params.json'));
    const annoy = readJson(path.join(target, 'rules/annoyances.json'));

    assert.ok(ads.length >= 2500, `Expected >= 2500 ad rules, got ${ads.length}`);
    for (const [name, list] of [['ads', ads], ['privacy', privacy], ['annoy', annoy]]) {
      const ids = new Set();
      for (const r of list) {
        assert.ok(Number.isInteger(r.id) && r.id >= 1, `${name}: invalid id ${r.id}`);
        assert.ok(!ids.has(r.id), `${name}: duplicate id ${r.id}`);
        ids.add(r.id);
      }
    }

    const stripParams = privacy[0].action.redirect.transform.queryTransform.removeParams;
    for (const p of ['utm_source', 'fbclid', 'gclid', 'msclkid', 'yclid', 'mkt_tok']) {
      assert.ok(stripParams.includes(p), `Missing tracking param ${p}`);
    }
    assert.ok(privacy[0].condition.excludedRequestDomains.includes('accounts.google.com'));
    assert.equal(privacy[1].action.type, 'allow');

    assert.deepEqual(annoy[0].condition.resourceTypes, ['ping', 'csp_report']);
  }
});

test('whitelist.js hostname validation and omablock-sync-v2 import/export', () => {
  assert.equal(helpers.omablockIsValidHostname('Example.ORG.'), true);
  assert.equal(helpers.omablockIsValidHostname('bad;domain.com'), false);
  assert.equal(helpers.omablockIsValidHostname('router.local'), false);
  assert.equal(helpers.omablockMatchesHost('sub.example.org', 'example.org'), true);
  assert.equal(helpers.omablockMatchesHost('evilexample.org', 'example.org'), false);

  const exported = helpers.omablockBuildSyncExport(['Example.ORG.', 'bad domain', 'example.org'], true, false, '2.0.0');
  assert.deepEqual(exported, {
    schema: 'omablock-sync-v2',
    version: '2.0.0',
    whitelist: ['example.org'],
    strip_tracking_params: true,
    block_annoyances: false
  });

  const fromV2 = helpers.omablockParseSyncImport(JSON.stringify(exported));
  assert.deepEqual(fromV2.whitelist, ['example.org']);
  assert.equal(fromV2.strip_tracking_params, true);
  assert.equal(fromV2.block_annoyances, false);
  assert.equal(fromV2.rejected, 0);

  const fromArray = helpers.omablockParseSyncImport('["a.example.com","invalid..host"]');
  assert.deepEqual(fromArray.whitelist, ['a.example.com']);
  assert.equal(fromArray.rejected, 1);

  const fromLines = helpers.omablockParseSyncImport('# note\none.example\ntwo.example\nnot_valid');
  assert.deepEqual(fromLines.whitelist, ['one.example', 'two.example']);
  assert.equal(fromLines.rejected, 1);

  assert.equal(helpers.omablockIsPaused(Date.now() + 5000), true);
  assert.equal(helpers.omablockIsPaused(Date.now() - 5000), false);
});

test('Shared runtime scripts avoid .then() chains and innerHTML', () => {
  for (const file of ['background.js', 'content.js', 'popup.js', 'whitelist.js']) {
    const src = fs.readFileSync(path.join(chromeDir, file), 'utf8');
    assert.equal(src.includes('.then('), false, `${file} must use async/await without .then()`);
    assert.equal(src.includes('innerHTML'), false, `${file} must not use innerHTML`);
  }
  const popupHtml = fs.readFileSync(path.join(chromeDir, 'popup.html'), 'utf8');
  assert.ok(popupHtml.includes('<meta name="color-scheme" content="light dark">'));
  assert.ok(popupHtml.includes('light-dark('));
  assert.ok(popupHtml.includes('scrollbar-color:'));
  assert.ok(popupHtml.includes('type="checkbox" switch'));
  assert.ok(popupHtml.includes('>v2.0.0<'));
  assert.equal(popupHtml.includes('onclick='), false);
});

test('Firefox icon assets exist and are real PNGs', () => {
  for (const name of ['icon-16.png', 'icon-48.png', 'icon-128.png']) {
    const buf = fs.readFileSync(path.join(firefoxDir, 'icons', name));
    assert.deepEqual([...buf.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  }
});
