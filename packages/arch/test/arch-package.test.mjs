// The pacman package made from Wazuh's rpm (packages/arch/arch-package.mjs). The rpms here are built by makeRpm with
// the tags the reader uses.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { archPackage, PACKAGE_RELEASE, readRpm } from '../arch-package.mjs';
import { BUILT, GHOST, makeRpm, sampleFiles, sampleScripts, TRIGGERIN } from './rpm-fixture.mjs';

// --- a tar reader for the tests ---

function readTar(buf) {
  const out = [];
  for (let at = 0; at + 512 <= buf.length;) {
    const block = buf.subarray(at, at + 512);
    if (block.every(b => b === 0)) break;
    const text = (from, len) => block.toString('utf8', from, from + len).replace(/\0.*$/s, '');
    const octal = (from, len) => parseInt(text(from, len).trim() || '0', 8);
    const name = text(0, 100);
    const prefix = text(345, 155);
    const size = octal(124, 12);
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 32 : block[i];
    assert.equal(octal(148, 8), sum, `checksum of ${name}`);
    out.push({
      name: prefix ? `${prefix}/${name}` : name, type: text(156, 1), mode: octal(100, 8), uid: octal(108, 8), gid: octal(116, 8),
      size, mtime: octal(136, 12), uname: text(265, 32), gname: text(297, 32), data: buf.subarray(at + 512, at + 512 + size),
    });
    at += 512 + Math.ceil(size / 512) * 512;
  }
  return out;
}

const entry = (tar, name) => tar.find(e => e.name === name);
// The steps of .INSTALL around Wazuh's scripts, word for word (scripts/arch-package.mjs).
const MODE_STEP = [
  '# pacman leaves a folder it finds with the mode it had, and says so ("directory permissions differ"): before it',
  '# unpacks, each of Wazuh\'s folders already there gets the mode this package gives it. Quietly: one that is missing',
  '# (new in this version) or behind a link is left to the owner step, which names it.',
  '_pkg_mode() {',
  '  local mode=$1 base path',
  '  shift',
  '  base=$(realpath -e /var/ossec 2>/dev/null) || return 0',
  '  for path; do',
  '    if [ -d "$path" ] && [ "$(realpath -e -- "$path" 2>/dev/null)" = "$base${path#/var/ossec}" ]; then chmod "$mode" "$path"; fi',
  '  done',
  '}',
];
const INSTALLER_STEP = [
  '# Wazuh\'s %post uses its installer folder, then deletes it. pacman would find the files it lists gone and say so',
  '# at every later upgrade: the folder is put back as the package left it (root\'s only, as rpm installs it).',
  '_pkg_keep_installer() {',
  '  [ -d /var/ossec/packages_files ] || return 0',
  '  rm -rf /var/ossec/.pkg-installer && cp -a /var/ossec/packages_files /var/ossec/.pkg-installer',
  '}',
  '_pkg_put_back_installer() {',
  '  [ -d /var/ossec/.pkg-installer ] || return 0',
  '  rm -rf /var/ossec/packages_files && mv /var/ossec/.pkg-installer /var/ossec/packages_files',
  '}',
];
// The owner step of .INSTALL, word for word (scripts/arch-package.mjs).
const OWNER_STEP = [
  '# pacman gives each file the owner numbers stored in the package (root) and leaves a folder it already finds',
  '# with the mode it had; rpm gives the owners and modes in its header. They are set here, before Wazuh\'s %post as',
  '# under rpm, only where the path is what the package put there: no link on the way, as Wazuh\'s own scripts take',
  '# care of in the folders its user can write.',
  '_pkg_set() {',
  '  local owner=$1 mode=$2 base path',
  '  shift 2',
  '  base=$(realpath -e /var/ossec) || return 0',
  '  for path; do',
  '    if [ "$(realpath -e -- "$path" 2>/dev/null)" != "$base${path#/var/ossec}" ]; then',
  '      echo "wazuh-agent: $path is missing or is not what the package put there (a link on the way): its owner and mode are left as they are." >&2',
  '      continue',
  '    fi',
  '    chown -h "$owner" "$path" && chmod "$mode" "$path"',
  '  done',
  '}',
];

test('archPackage: .PKGINFO first, .INSTALL second, then folders before what they hold', () => {
  const tar = readTar(archPackage(makeRpm()));
  assert.deepEqual(tar.map(e => e.name), [
    '.PKGINFO', '.INSTALL',
    'usr/', 'usr/lib/', 'usr/lib/systemd/', 'usr/lib/systemd/system/', 'usr/lib/systemd/system/wazuh-agent.service',
    'var/', 'var/ossec/', 'var/ossec/bin/', 'var/ossec/bin/wazuh-control',
    'var/ossec/etc/', 'var/ossec/etc/client.keys', 'var/ossec/etc/internal_options.conf', 'var/ossec/etc/ossec.conf',
    'var/ossec/logs/',
  ]);
});

const PKGINFO_LINES = [
  '# Made by github.com/mabelisle/wazuh (packages/arch) from Wazuh\'s rpm wazuh-agent-5.0.0-1.x86_64',
  'pkgname = wazuh-agent',
  'pkgbase = wazuh-agent',
  'pkgver = 5.0.0-1.2',
  'pkgdesc = Wazuh agent 5.0.0: Wazuh\'s x86_64 rpm, repacked for pacman by github.com/mabelisle/wazuh',
  'url = https://wazuh.com/',
  `builddate = ${BUILT}`,
  'packager = github.com/mabelisle/wazuh',
  `size = ${'[Unit]\n'.length + '#!/bin/sh\necho control\n'.length + 'x=1\n'.length}`,
  'arch = x86_64',
  'license = GPL-2.0-only',
  'conflict = wazuh-manager',
  'depend = bash',
  'depend = coreutils',
  'depend = findutils',
  'depend = glibc>=2.38',
  'depend = procps-ng',
  'depend = shadow',
  'backup = var/ossec/etc/client.keys',
  'backup = var/ossec/etc/ossec.conf',
  '',
];

test('archPackage: .PKGINFO names, version (the fork\'s release after Wazuh\'s), depends, conflict, backup (noreplace and etc ghosts)', () => {
  const tar = readTar(archPackage(makeRpm(), { release: 2 }));
  const info = entry(tar, '.PKGINFO');
  assert.equal(info.data.toString(), PKGINFO_LINES.join('\n'));
  assert.deepEqual([info.mode, info.mtime, info.uname, info.gname, info.type], [0o644, BUILT, 'root', 'root', '0']);
});

const WITH_LIBRARY = () => [
  ...sampleFiles(),
  { path: '/var/ossec/lib', kind: 'dir', mode: 0o750, group: 'wazuh' },
  { path: '/var/ossec/lib/libsysinfo.so', kind: 'file', mode: 0o750, group: 'wazuh', mtime: 1002, data: 'Wazuh\'s library' },
];
const REBUILT = Object.freeze({
  data: Buffer.from('the rebuilt library'), mtime: 1797100000, why: 'rebuilt from v5.0.0 with two fixes',
  summary: 'libsysinfo.so rebuilt with two fixes',
});

test('archPackage: .PKGINFO names each replaced file and why, and says so in pkgdesc', () => {
  const tar = readTar(archPackage(makeRpm({ files: WITH_LIBRARY() }), { release: 2, replace: { '/var/ossec/lib/libsysinfo.so': REBUILT } }));
  const lines = entry(tar, '.PKGINFO').data.toString().split('\n');
  assert.equal(lines[1], '# /var/ossec/lib/libsysinfo.so replaced: rebuilt from v5.0.0 with two fixes');
  assert.equal(lines.find(l => l.startsWith('pkgdesc = ')),
    'pkgdesc = Wazuh agent 5.0.0: Wazuh\'s x86_64 rpm, repacked for pacman by github.com/mabelisle/wazuh, libsysinfo.so rebuilt with two fixes');
  assert.equal(lines.find(l => l.startsWith('size = ')),
    `size = ${'[Unit]\n'.length + '#!/bin/sh\necho control\n'.length + 'x=1\n'.length + 'the rebuilt library'.length}`);
});

test('archPackage: a replaced file takes the given bytes and time, and keeps the rpm\'s mode, owner and group', () => {
  const tar = readTar(archPackage(makeRpm({ files: WITH_LIBRARY() }), { release: 2, replace: { '/var/ossec/lib/libsysinfo.so': REBUILT } }));
  const lib = entry(tar, 'var/ossec/lib/libsysinfo.so');
  assert.equal(lib.data.toString(), 'the rebuilt library');
  assert.deepEqual([lib.type, lib.mode, lib.uname, lib.gname, lib.mtime, lib.size], ['0', 0o750, 'root', 'wazuh', 1797100000, 19]);
  assert.equal(entry(tar, 'var/ossec/bin/wazuh-control').data.toString(), '#!/bin/sh\necho control\n');
});

test('archPackage: a replacement for a path the rpm does not hold as a shipped file stops it', () => {
  const rpm = makeRpm({ files: WITH_LIBRARY() });
  for (const where of ['/var/ossec/lib/libnothere.so', '/var/ossec/lib', '/var/ossec/etc/ossec.conf', '/etc/rc.d/init.d/wazuh-agent']) {
    assert.throws(() => archPackage(rpm, { release: 2, replace: { [where]: REBUILT } }), /not in the rpm/, where);
  }
});

test('the package\'s release is one number: pins.json\'s, which make-package.mjs passes, is the default', () => {
  const pins = JSON.parse(fs.readFileSync(path.join(import.meta.dirname, '..', 'pins.json'), 'utf8'));
  assert.equal(pins.release, PACKAGE_RELEASE);
});

test('archPackage: the release is a whole number from 1', () => {
  for (const release of [0, -1, 1.5, '2', null]) {
    assert.throws(() => archPackage(makeRpm(), { release }), /release/, String(release));
  }
});

test('archPackage: files keep the rpm header\'s mode, owner, group and time; parents it lacks are root 0755', () => {
  const tar = readTar(archPackage(makeRpm()));
  const look = name => { const e = entry(tar, name); return [e.type, e.mode, e.uname, e.gname, e.mtime, e.uid, e.gid]; };
  assert.deepEqual(look('var/ossec/bin/wazuh-control'), ['0', 0o750, 'root', 'wazuh', 1001, 0, 0]);
  assert.equal(entry(tar, 'var/ossec/bin/wazuh-control').data.toString(), '#!/bin/sh\necho control\n');
  assert.deepEqual(look('var/ossec/etc/'), ['5', 0o770, 'wazuh', 'wazuh', 1000, 0, 0]);
  assert.deepEqual(look('var/'), ['5', 0o755, 'root', 'root', BUILT, 0, 0]);
});

test('archPackage: the SysV start script is left out (Arch runs systemd, where Wazuh\'s %post deletes it)', () => {
  const tar = readTar(archPackage(makeRpm()));
  assert.deepEqual(tar.filter(e => e.name.startsWith('etc/')).map(e => e.name), []);
});

test('archPackage: an etc ghost is shipped empty, a log ghost is left out', () => {
  const tar = readTar(archPackage(makeRpm()));
  const conf = entry(tar, 'var/ossec/etc/ossec.conf');
  assert.deepEqual([conf.type, conf.size, conf.mode, conf.uname, conf.gname], ['0', 0, 0o640, 'root', 'wazuh']);
  assert.equal(entry(tar, 'var/ossec/logs/ossec.log'), undefined);
});

test('archPackage: .INSTALL runs each script in a subshell with rpm\'s argument, the glibc trigger after %post, %posttrans last', () => {
  const tar = readTar(archPackage(makeRpm()));
  const install = entry(tar, '.INSTALL');
  assert.equal(install.data.toString(), [
    '# Wazuh\'s own scripts from its rpm wazuh-agent-5.0.0-1.x86_64, run as rpm runs them: each in a subshell,',
    '# with rpm\'s argument (1 on an install, 2 on an upgrade, 0 on a removal). Made by github.com/mabelisle/wazuh.',
    '_wazuh_pre() (',
    'echo pre $1',
    ')',
    '_wazuh_post() (',
    'echo post $1',
    'cat <<EOF',
    ') not the end',
    'EOF',
    'exit 0',
    ')',
    '_wazuh_preun() (',
    'echo preun $1',
    ')',
    '_wazuh_postun() (',
    'echo postun $1',
    ')',
    '_wazuh_posttrans() (',
    'echo posttrans',
    ')',
    '_wazuh_trigger_glibc() (',
    'echo localtime',
    ')',
    ...OWNER_STEP,
    '_pkg_owners() {',
    "_pkg_set root:wazuh 750 '/var/ossec' '/var/ossec/bin' '/var/ossec/bin/wazuh-control'",
    "_pkg_set wazuh:wazuh 770 '/var/ossec/etc' '/var/ossec/logs'",
    "_pkg_set root:wazuh 640 '/var/ossec/etc/client.keys' '/var/ossec/etc/internal_options.conf' '/var/ossec/etc/ossec.conf'",
    '}',
    ...MODE_STEP,
    '_pkg_modes() {',
    "_pkg_mode 750 '/var/ossec' '/var/ossec/bin'",
    "_pkg_mode 770 '/var/ossec/etc' '/var/ossec/logs'",
    '}',
    ...INSTALLER_STEP,
    'pre_install() { _wazuh_pre 1; _pkg_modes; }',
    'post_install() { _pkg_owners; _pkg_keep_installer; _wazuh_post 1; _pkg_put_back_installer; _wazuh_trigger_glibc 1 1; _wazuh_posttrans; }',
    'pre_upgrade() { _wazuh_pre 2; _pkg_modes; }',
    'post_upgrade() { _pkg_owners; _pkg_keep_installer; _wazuh_post 2; _pkg_put_back_installer; _wazuh_trigger_glibc 2 1; _wazuh_posttrans; }',
    'pre_remove() { _wazuh_preun 0; }',
    'post_remove() { _wazuh_postun 0; }',
    '',
  ].join('\n'));
  assert.deepEqual([install.mode, install.mtime, install.uname], [0o644, BUILT, 'root']);
});

test('archPackage: every folder under /var/ossec and every file not root\'s gets the rpm\'s owner and mode, special bits too', () => {
  const files = [
    { path: '/var/ossec', kind: 'dir', mode: 0o750, group: 'wazuh' },
    { path: '/var/ossec/bin', kind: 'dir', mode: 0o750 },
    { path: '/var/ossec/bin/root-only', kind: 'file', mode: 0o750, data: 'x' },
    { path: '/var/ossec/bin-x', kind: 'file', mode: 0o4750, group: 'wazuh', data: 'x' },
    { path: '/var/ossec/tmp', kind: 'dir', mode: 0o1770, group: 'wazuh' },
    { path: '/usr/lib/systemd/system/wazuh-agent.service', kind: 'file', mode: 0o644, data: '[Unit]\n' },
  ];
  const text = entry(readTar(archPackage(makeRpm({ files }))), '.INSTALL').data.toString();
  const owners = text.slice(text.indexOf('_pkg_owners() {'), text.indexOf('}', text.indexOf('_pkg_owners() {')) + 1);
  assert.equal(owners, [
    '_pkg_owners() {',
    "_pkg_set root:wazuh 750 '/var/ossec'",
    "_pkg_set root:root 750 '/var/ossec/bin'",
    "_pkg_set root:wazuh 4750 '/var/ossec/bin-x'",
    "_pkg_set root:wazuh 1770 '/var/ossec/tmp'",
    '}',
  ].join('\n'));
});

// The install steps run by sh against a scratch folder in place of /var/ossec (GNU realpath, as on Arch).
const hasGnuRealpath = spawnSync('sh', ['-c', 'realpath -e /'], { encoding: 'utf8' }).status === 0;
function runSteps(t, install, setup, script) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arch-steps-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, 'ossec');
  setup(dir, root);
  const text = `${install}\n${script}`.replaceAll('/var/ossec', dir);
  return { dir, root, result: spawnSync('sh', ['-c', text], { encoding: 'utf8' }) };
}

test('archPackage: before unpacking, folders already there get the package\'s modes; missing ones and links quietly not', { skip: !hasGnuRealpath && 'no GNU realpath here' }, (t) => {
  const files = [
    { path: '/var/ossec', kind: 'dir', mode: 0o750, group: 'wazuh' },
    { path: '/var/ossec/etc', kind: 'dir', mode: 0o770, user: 'wazuh', group: 'wazuh' },
    { path: '/var/ossec/new', kind: 'dir', mode: 0o770, group: 'wazuh' },
    { path: '/var/ossec/queue', kind: 'dir', mode: 0o770, group: 'wazuh' },
  ];
  const install = entry(readTar(archPackage(makeRpm({ files }))), '.INSTALL').data.toString();
  const { dir, root, result } = runSteps(t, install, (d, r) => {
    fs.mkdirSync(path.join(d, 'etc'), { recursive: true, mode: 0o750 });
    fs.chmodSync(path.join(d, 'etc'), 0o750);
    fs.mkdirSync(path.join(r, 'elsewhere'), { mode: 0o700 });
    fs.chmodSync(path.join(r, 'elsewhere'), 0o700);
    fs.symlinkSync(path.join(r, 'elsewhere'), path.join(d, 'queue'));
  }, '_pkg_modes');
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, '');
  assert.equal(fs.statSync(path.join(dir, 'etc')).mode & 0o7777, 0o770);
  assert.equal(fs.statSync(path.join(root, 'elsewhere')).mode & 0o7777, 0o700);
  assert.equal(fs.existsSync(path.join(dir, 'new')), false);
});

test('archPackage: the installer folder Wazuh\'s %post deletes is put back as it was, and nothing else is left', { skip: !hasGnuRealpath && 'no GNU realpath here' }, (t) => {
  const install = entry(readTar(archPackage(makeRpm())), '.INSTALL').data.toString();
  const { dir, result } = runSteps(t, install, (d) => {
    fs.mkdirSync(path.join(d, 'packages_files/agent_installation_scripts/src/init'), { recursive: true });
    fs.writeFileSync(path.join(d, 'packages_files/agent_installation_scripts/src/init/register_configure_agent.sh'), 'keep\n');
    fs.writeFileSync(path.join(d, 'packages_files/agent_installation_scripts/VERSION.json'), '{}\n');
  }, '_pkg_keep_installer && rm -f /var/ossec/packages_files/agent_installation_scripts/VERSION.json && _pkg_put_back_installer');
  assert.equal(result.status, 0, result.stderr);
  assert.equal(fs.readFileSync(path.join(dir, 'packages_files/agent_installation_scripts/VERSION.json'), 'utf8'), '{}\n');
  assert.equal(fs.readFileSync(path.join(dir, 'packages_files/agent_installation_scripts/src/init/register_configure_agent.sh'), 'utf8'), 'keep\n');
  assert.deepEqual(fs.readdirSync(dir), ['packages_files']);
});

test('archPackage: an owner other than root outside /var/ossec stops it', () => {
  const files = [{ path: '/etc/wazuh-x', kind: 'file', mode: 0o640, group: 'wazuh', data: 'x' }];
  assert.throws(() => archPackage(makeRpm({ files })), /\/etc\/wazuh-x belongs to root:wazuh outside \/var\/ossec/);
});

test('archPackage: a path that cannot be quoted for the install script stops it', () => {
  const files = [{ path: "/var/ossec/it's", kind: 'file', mode: 0o640, group: 'wazuh', data: 'x' }];
  assert.throws(() => archPackage(makeRpm({ files })), /\/var\/ossec\/it's cannot go into the install script/);
});

test('archPackage: an owner name that is not a plain account name stops it', () => {
  const files = [{ path: '/var/ossec/x', kind: 'file', mode: 0o640, group: 'wa zuh', data: 'x' }];
  assert.throws(() => archPackage(makeRpm({ files })), /\/var\/ossec\/x belongs to "root:wa zuh"/);
});

test('archPackage: a script the rpm lacks is an empty step', () => {
  const tar = readTar(archPackage(makeRpm({ scripts: { pre: 'echo pre' }, triggers: [] })));
  const text = entry(tar, '.INSTALL').data.toString();
  assert.match(text, /^_wazuh_postun\(\) \(\n:\n\)$/m);
  assert.match(text, /^_wazuh_trigger_glibc\(\) \(\n:\n\)$/m);
});

test('archPackage: the same rpm gives the same bytes', () => {
  const rpm = makeRpm();
  assert.ok(archPackage(rpm).equals(archPackage(Buffer.from(rpm))));
});

test('readRpm: what the rpm holds', () => {
  const rpm = readRpm(makeRpm());
  assert.deepEqual([rpm.name, rpm.version, rpm.release, rpm.arch, rpm.buildTime], ['wazuh-agent', '5.0.0', '1', 'x86_64', BUILT]);
  assert.equal(rpm.scripts.triggerinGlibc, 'echo localtime');
  assert.equal(rpm.files.length, 11);
  assert.deepEqual(rpm.files[4], { path: '/var/ossec/bin/wazuh-control', kind: 'file', mode: 0o750, user: 'root', group: 'wazuh', mtime: 1001, flags: 0, size: Buffer.byteLength('#!/bin/sh\necho control\n') });
  assert.equal(rpm.payload.get('/var/ossec/bin/wazuh-control').toString(), '#!/bin/sh\necho control\n');
});

test('readRpm refuses what it cannot carry faithfully, naming it', () => {
  const refuses = (options, pattern) => assert.throws(() => readRpm(makeRpm(options)), pattern);
  refuses({ compressor: 'xz' }, /payload is xz cpio/);
  refuses({ cpioMagic: '070707' }, /cpio "070707"/);
  refuses({ files: [{ path: '/var/ossec/lib', kind: 'link', mode: 0o777 }] }, /\/var\/ossec\/lib is not a plain file or folder/);
  refuses({ files: [{ path: '/var/ossec/a', kind: 'file', mode: 0o644, nlink: 2, data: 'x' }] }, /\/var\/ossec\/a is a hard link/);
  refuses({ progs: { post: '<lua>' } }, /%post runs with <lua>/);
  refuses({ pretrans: 'echo' }, /%pretrans/);
  refuses({ triggers: [{ name: 'tzdata', flags: TRIGGERIN, script: 'echo' }] }, /trigger on tzdata/);
  refuses({ triggers: [{ name: 'glibc', flags: 1 << 17, script: 'echo' }] }, /trigger on glibc/);
  refuses({ caps: { 4: 'cap_net_raw=ep' } }, /\/var\/ossec\/bin\/wazuh-control has file capabilities \(cap_net_raw=ep\)/);
  assert.throws(() => readRpm(Buffer.alloc(200)), /not an rpm/);
});
