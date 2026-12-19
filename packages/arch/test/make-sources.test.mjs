// The sources archive (packages/arch/make-sources.mjs): every third-party part Wazuh's agent build takes in, found in
// Wazuh's own dry run and checked against the list the script knows, so a new or dropped part stops the release.
import assert from 'node:assert/strict';
import test from 'node:test';
import { checkParts, PARTS, partsFromDryRun } from '../make-sources.mjs';

const POOL = 'https://packages.wazuh.com/deps/pool';
const DRY_RUN = [
  `((curl -fsS --retry 5 -o external/cJSON.tar.gz ${POOL}/cJSON/1.7.18-472ed64f10a7/sources/cJSON.tar.gz || { printf "failed"; exit 1; }) &&\\`,
  `code=$(curl -fsS -o external/zlib.tar.gz -w '%{http_code}' ${POOL}/zlib/1.3.1-8826ad927fb2/linux/amd64/zlib.tar.gz 2>/dev/null); rc=$?; \\`,
  `((curl -fsS -o external/zlib.tar.gz ${POOL}/zlib/1.3.1-8826ad927fb2/sources/zlib.tar.gz || exit 1) &&\\`,
  `((curl -fsS -o external/googletest.tar.gz ${POOL}/googletest/1.11.0-9f4ca667abe1/sources/googletest.tar.gz || exit 1) &&\\`,
  `((curl -fsS -o external/benchmark.tar.gz ${POOL}/benchmark/1.6.1-8f5fe6614d46/sources/benchmark.tar.gz || exit 1) &&\\`,
  `((curl -fsS -o external/cJSON.tar.gz ${POOL}/cJSON/1.7.18-472ed64f10a7/sources/cJSON.tar.gz || exit 1) &&\\`,
  'mkdir -p shared_modules/http-request && curl -fsS -o shared_modules/http-request.tar.gz --cacert /etc/ssl/certs/ca-certificates.crt -L https://github.com/wazuh/wazuh-http-request/tarball/fee1fd3ff6507d381018256576686e76c1079465 && gunzip -f shared_modules/http-request.tar.gz',
  'curl -fsS -o external/indexer-plugins/wazuh-states-inventory-system.json -f "https://raw.githubusercontent.com/wazuh/wazuh-indexer-plugins/refs/tags/v5.0.0/plugins/setup/src/main/resources/index-template-system.json"',
].join('\n');

test('partsFromDryRun: the pool parts of a dry run, without the test frameworks', () => {
  assert.deepEqual(partsFromDryRun(DRY_RUN), ['cJSON', 'http-request', 'zlib']);
});

test('partsFromDryRun: a dry run without the HTTP helper has no http-request', () => {
  assert.deepEqual(partsFromDryRun(DRY_RUN.split('\n').filter(l => !l.includes('wazuh-http-request')).join('\n')), ['cJSON', 'zlib']);
});

test('checkParts: a part Wazuh now builds in that is not listed stops it, named', () => {
  assert.throws(() => checkParts(['cJSON', 'zlib'], ['cJSON', 'newlib', 'zlib']), err => {
    assert.match(err.message, /newlib/);
    assert.match(err.message, /not listed/);
    return true;
  });
});

test('checkParts: a listed part Wazuh no longer builds stops it, named', () => {
  assert.throws(() => checkParts(['cJSON', 'oldlib', 'zlib'], ['cJSON', 'zlib']), err => {
    assert.match(err.message, /oldlib/);
    assert.match(err.message, /no longer/);
    return true;
  });
});

test('checkParts: the same parts in any order pass', () => {
  assert.doesNotThrow(() => checkParts(['zlib', 'cJSON'], ['cJSON', 'zlib']));
});

test('PARTS: each part has its licence, and the HTTP helper is among them', () => {
  assert.ok(Object.hasOwn(PARTS, 'http-request'));
  for (const [name, part] of Object.entries(PARTS)) assert.ok(part.licence, `${name} has no licence`);
});
