// The package as the release ships it (packages/arch/make-package.mjs): Wazuh's rpm and the rebuilt library, each
// checked against its pin, then repacked with the library in Wazuh's place.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { readRpm } from '../arch-package.mjs';
import { makePackage } from '../make-package.mjs';
import { makeRpm } from './rpm-fixture.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const sha256 = buf => crypto.createHash('sha256').update(buf).digest('hex');

const RPM = makeRpm({
  files: [
    { path: '/var/ossec', kind: 'dir', mode: 0o750, group: 'wazuh' },
    { path: '/var/ossec/lib', kind: 'dir', mode: 0o750, group: 'wazuh' },
    { path: '/var/ossec/lib/libsysinfo.so', kind: 'file', mode: 0o750, group: 'wazuh', mtime: 1002, data: 'Wazuh\'s library' },
  ],
});
const LIBRARY = Buffer.from('the rebuilt library');
const BUILT_AT = 1797100000; // 2026-12-12 in UTC
const pinsFor = (rpm = RPM, library = LIBRARY) => ({
  wazuh: { version: '5.0.0', tag: 'v5.0.0', commit: 'd474bba8f861e9f290fb032625ef4ad96898525a' },
  rpm: { file: 'wazuh-agent-5.0.0.x86_64.rpm', url: 'https://example.invalid/wazuh-agent-5.0.0.x86_64.rpm', sha256: sha256(rpm) },
  library: { file: 'libsysinfo.so', sha256: sha256(library), bytes: library.length, builtAt: BUILT_AT },
  release: 2,
});

function tarEntries(buf) {
  const out = new Map();
  for (let at = 0; at + 512 <= buf.length;) {
    const block = buf.subarray(at, at + 512);
    if (block.every(b => b === 0)) break;
    const text = (from, len) => block.toString('utf8', from, from + len).replace(/\0.*$/s, '');
    const prefix = text(345, 155);
    const name = prefix ? `${prefix}/${text(0, 100)}` : text(0, 100);
    const size = parseInt(text(124, 12).trim() || '0', 8);
    out.set(name, { mtime: parseInt(text(136, 12).trim(), 8), data: buf.subarray(at + 512, at + 512 + size) });
    at += 512 + Math.ceil(size / 512) * 512;
  }
  return out;
}

test('makePackage: the package holds the pinned library at /var/ossec/lib/libsysinfo.so', () => {
  const { file, data } = makePackage({ rpm: RPM, library: LIBRARY, pins: pinsFor() });
  assert.equal(file, 'wazuh-agent-5.0.0-1.2-x86_64.pkg.tar');
  const tar = tarEntries(data);
  assert.equal(tar.get('var/ossec/lib/libsysinfo.so').data.toString(), 'the rebuilt library');
  assert.equal(tar.get('var/ossec/lib/libsysinfo.so').mtime, BUILT_AT);
  const info = tar.get('.PKGINFO').data.toString();
  assert.match(info, /^pkgver = 5\.0\.0-1\.2$/m);
  assert.match(info, /^# \/var\/ossec\/lib\/libsysinfo\.so replaced: rebuilt from v5\.0\.0 with two fixes \(the OS without a version number, the pacman packages\) on 2026-12-12 UTC$/m);
  assert.match(info, /^pkgdesc = .*, libsysinfo\.so rebuilt with two fixes$/m);
});

test('makePackage: the same inputs make the same bytes', () => {
  const one = makePackage({ rpm: RPM, library: LIBRARY, pins: pinsFor() });
  const two = makePackage({ rpm: Buffer.from(RPM), library: Buffer.from(LIBRARY), pins: pinsFor() });
  assert.equal(sha256(one.data), sha256(two.data));
});

test('makePackage: a library that does not match its pin makes no package and names the file', () => {
  assert.throws(() => makePackage({ rpm: RPM, library: Buffer.from('another library'), pins: pinsFor() }), /libsysinfo\.so does not match its pin/);
});

test('makePackage: an rpm that does not match its pin makes no package and names the file', () => {
  const other = makeRpm({ files: [{ path: '/var/ossec', kind: 'dir', mode: 0o750, group: 'wazuh' }] });
  assert.throws(() => makePackage({ rpm: other, library: LIBRARY, pins: pinsFor() }), /wazuh-agent-5\.0\.0\.x86_64\.rpm does not match its pin/);
});

test('makePackage: pins without a library make no package', () => {
  assert.throws(() => makePackage({ rpm: RPM, library: LIBRARY, pins: { ...pinsFor(), library: null } }), /no library pinned/);
});

test('makePackage: the rpm read is the one pinned (readRpm sees Wazuh\'s library in it)', () => {
  assert.equal(readRpm(RPM).payload.get('/var/ossec/lib/libsysinfo.so').toString(), 'Wazuh\'s library');
});

// The name is spelled apart so that this file does not hold it either.
const PROJECT = ['CIP', 'Insight'].join(' ');

function filesUnder(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap(e => {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) return e.name === 'work' ? [] : filesUnder(full);
    return e.isFile() ? [full] : [];
  });
}

test(`no file of packages/arch names ${PROJECT}`, () => {
  const root = path.join(HERE, '..');
  const files = filesUnder(root);
  assert.ok(files.length >= 8, `only ${files.length} files found`);
  const named = files.filter(f => fs.readFileSync(f, 'utf8').toLowerCase().includes(PROJECT.toLowerCase()));
  assert.deepEqual(named.map(f => path.relative(root, f)), []);
});
