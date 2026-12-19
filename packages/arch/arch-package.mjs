// packages/arch/arch-package.mjs
// Wazuh publishes no 5.x package for Arch, CachyOS or Manjaro: this turns its x86_64 rpm into a pacman package,
// as the AUR's wazuh-agent does for 4.14. The programs are Wazuh's compiled ones, so a device needs no build and no
// internet. The files keep the rpm's modes, owners and times; the install steps are the rpm's own scripts, run
// with rpm's arguments. A file can be replaced (`replace`): the package then says which and why. Nothing is
// compressed and every value comes from the rpm and the replacements, so the same inputs always give the same
// bytes. What it cannot carry faithfully stops it, with the reason.
import zlib from 'node:zlib';
import { tarHeader } from './tar.mjs';

const TAG = Object.freeze({
  NAME: 1000, VERSION: 1001, RELEASE: 1002, BUILDTIME: 1006, ARCH: 1022, FILESIZES: 1028, FILEMODES: 1030,
  FILEMTIMES: 1034, FILEFLAGS: 1037, FILEUSERNAME: 1039, FILEGROUPNAME: 1040, TRIGGERSCRIPTS: 1065,
  TRIGGERNAME: 1066, TRIGGERVERSION: 1067, TRIGGERFLAGS: 1068, TRIGGERINDEX: 1069, TRIGGERSCRIPTPROG: 1092,
  DIRINDEXES: 1116, BASENAMES: 1117, DIRNAMES: 1118, PAYLOADFORMAT: 1124, PAYLOADCOMPRESSOR: 1125, PRETRANS: 1151,
  FILECAPS: 5010,
});
// Each script with the tag of its interpreter.
const SCRIPTS = Object.freeze({ pre: [1023, 1085], post: [1024, 1086], preun: [1025, 1087], postun: [1026, 1088], posttrans: [1152, 1154] });
const FILE_NOREPLACE = 0x10;
const FILE_GHOST = 0x40;
const TRIGGER_KINDS = (1 << 16) | (1 << 17) | (1 << 18) | (1 << 25); // in, un, postun, prein
const TRIGGER_IN = 1 << 16;
const TYPE_MASK = 0o170000;
const TYPE_FILE = 0o100000;
const TYPE_DIR = 0o040000;
const BLOCK = 512;
// A ghost is a file the rpm owns but never writes. Under etc/ it is configuration (ossec.conf): shipped empty and
// kept, so pacman keeps a device's copy on an upgrade. Any other ghost (the logs) is left out: devices hold those
// files without any package owning them, and shipping them would conflict.
const KEPT_GHOSTS = '/var/ossec/etc/';
// SysV start scripts: Arch, CachyOS and Manjaro run systemd, which starts the agent from its unit, and there Wazuh's
// %post deletes the script; shipped, pacman would find it gone at every later upgrade.
const LEFT_OUT = '/etc/rc.d/';
// This repository's own release of the package, after Wazuh's (pkgver 5.0.0-1.3): raised when what it makes from the
// same rpm changes, so that a device sees an upgrade. pins.json's release, which make-package.mjs passes, is the same
// number (a test holds them together).
// 1 (2026-12-17): no SysV script, the installer folder put back, folder modes set before unpacking, backup only what
//   rpm keeps.
// 2 (2026-12-18): libsysinfo.so rebuilt with two fixes, which needs glibc 2.38.
// 3 (2026-12-19): libsysinfo.so linked without the build's folders in its search path ($ORIGIN alone).
export const PACKAGE_RELEASE = 3;
const MADE_BY = 'github.com/mabelisle/wazuh';
// The rpm's requirements (coreutils, findutils, procps, /bin/sh, groupadd/useradd), by their Arch names; all in base.
// glibc 2.38 for the rebuilt libsysinfo.so (README.md): Wazuh's own programs need less.
const DEPENDS = Object.freeze(['bash', 'coreutils', 'findutils', 'glibc>=2.38', 'procps-ng', 'shadow']);
const ACCOUNT_RE = /^[a-z_][a-z0-9_-]*$/;

function readHeader(buf, at) {
  if (at + 16 > buf.length || buf.readUInt32BE(at) !== 0x8eade801) throw new Error('This rpm has no header where one belongs.');
  const count = buf.readUInt32BE(at + 8);
  const size = buf.readUInt32BE(at + 12);
  const store = at + 16 + 16 * count;
  const tags = new Map();
  for (let i = 0; i < count; i++) {
    const e = at + 16 + 16 * i;
    tags.set(buf.readUInt32BE(e), { type: buf.readUInt32BE(e + 4), offset: store + buf.readUInt32BE(e + 8), count: buf.readUInt32BE(e + 12) });
  }
  return { tags, end: store + size };
}

function tagValues(buf, tags, tag) {
  const t = tags.get(tag);
  if (!t) return null;
  switch (t.type) {
    case 3: return Array.from({ length: t.count }, (_, i) => buf.readUInt16BE(t.offset + 2 * i));
    case 4: return Array.from({ length: t.count }, (_, i) => buf.readUInt32BE(t.offset + 4 * i));
    case 6: case 8: case 9: {
      const out = [];
      let at = t.offset;
      for (let i = 0; i < (t.type === 6 ? 1 : t.count); i++) {
        const end = buf.indexOf(0, at);
        out.push(buf.toString('utf8', at, end));
        at = end + 1;
      }
      return out;
    }
    default: throw new Error(`The rpm's tag ${tag} has a type this reader does not know (${t.type}).`);
  }
}

const align4 = n => Math.ceil(n / 4) * 4;

// The payload's entries by path ("/var/ossec/..."): newc cpio only, regular files with one link only.
function readCpio(buf) {
  const out = new Map();
  for (let at = 0; ;) {
    const magic = buf.toString('ascii', at, at + 6);
    if (magic !== '070701') throw new Error(`The rpm's payload is cpio "${magic}"; this reads the newc format (070701) only.`);
    const field = i => parseInt(buf.toString('ascii', at + 6 + 8 * i, at + 14 + 8 * i), 16);
    const mode = field(1);
    const nlink = field(4);
    const size = field(6);
    const nameSize = field(11);
    const name = buf.toString('utf8', at + 110, at + 110 + nameSize - 1);
    const dataAt = align4(at + 110 + nameSize);
    if (name === 'TRAILER!!!') return out;
    const path = `/${name.replace(/^\.?\//, '')}`;
    if ((mode & TYPE_MASK) === TYPE_FILE && nlink !== 1) throw new Error(`${path} is a hard link, which this cannot carry.`);
    out.set(path, buf.subarray(dataAt, dataAt + size));
    at = align4(dataAt + size);
  }
}

/** What the rpm holds: its name and version, scripts, files (from its header) and their bytes (from its payload). */
export function readRpm(buf) {
  if (buf.length < 96 || buf.readUInt32BE(0) !== 0xedabeedb) throw new Error('This is not an rpm file.');
  const signature = readHeader(buf, 96);
  const { tags, end } = readHeader(buf, Math.ceil(signature.end / 8) * 8);
  const all = tag => tagValues(buf, tags, tag) ?? [];
  const one = tag => tagValues(buf, tags, tag)?.[0] ?? null;

  const format = one(TAG.PAYLOADFORMAT) ?? 'cpio';
  const compressor = one(TAG.PAYLOADCOMPRESSOR) ?? 'gzip';
  if (format !== 'cpio' || compressor !== 'gzip') throw new Error(`The rpm's payload is ${compressor} ${format}; this reads gzip cpio only.`);
  const payload = readCpio(zlib.gunzipSync(buf.subarray(end)));

  const scripts = {};
  for (const [name, [tag, progTag]] of Object.entries(SCRIPTS)) {
    const text = one(tag);
    if (text == null) continue;
    const prog = one(progTag);
    if (prog !== '/bin/sh') throw new Error(`The rpm's %${name} runs with ${prog}; only /bin/sh scripts can be carried.`);
    scripts[name] = text;
  }
  if (tags.has(TAG.PRETRANS)) throw new Error('The rpm has a %pretrans script, which pacman has no step for.');
  const triggerNames = all(TAG.TRIGGERNAME);
  const triggerVersions = all(TAG.TRIGGERVERSION);
  const triggerFlags = all(TAG.TRIGGERFLAGS);
  const triggerIndex = all(TAG.TRIGGERINDEX);
  const triggerScripts = all(TAG.TRIGGERSCRIPTS);
  const triggerProgs = all(TAG.TRIGGERSCRIPTPROG);
  triggerNames.forEach((name, i) => {
    // %triggerin -- glibc fires on every install and upgrade on Arch, where glibc is always there: it runs after %post.
    const kind = triggerFlags[i] & TRIGGER_KINDS;
    if (name !== 'glibc' || kind !== TRIGGER_IN || triggerVersions[i] || triggerProgs[triggerIndex[i]] !== '/bin/sh') {
      throw new Error(`The rpm has a trigger on ${name} of a kind pacman cannot run (flags 0x${triggerFlags[i].toString(16)}).`);
    }
    scripts.triggerinGlibc = triggerScripts[triggerIndex[i]];
  });

  const dirs = all(TAG.DIRNAMES);
  const dirIndex = all(TAG.DIRINDEXES);
  const modes = all(TAG.FILEMODES);
  const users = all(TAG.FILEUSERNAME);
  const groups = all(TAG.FILEGROUPNAME);
  const mtimes = all(TAG.FILEMTIMES);
  const flags = all(TAG.FILEFLAGS);
  const sizes = all(TAG.FILESIZES);
  const caps = all(TAG.FILECAPS);
  const files = all(TAG.BASENAMES).map((base, i) => {
    const path = dirs[dirIndex[i]] + base;
    const type = modes[i] & TYPE_MASK;
    if (type !== TYPE_FILE && type !== TYPE_DIR) throw new Error(`${path} is not a plain file or folder, which this cannot carry.`);
    if (caps[i]) throw new Error(`${path} has file capabilities (${caps[i]}), which this cannot carry.`);
    return {
      path, kind: type === TYPE_DIR ? 'dir' : 'file', mode: modes[i] & 0o7777, user: users[i], group: groups[i],
      mtime: mtimes[i], flags: flags[i], size: sizes[i],
    };
  });
  return {
    name: one(TAG.NAME), version: one(TAG.VERSION), release: one(TAG.RELEASE), arch: one(TAG.ARCH),
    buildTime: tagValues(buf, tags, TAG.BUILDTIME)?.[0] ?? 0, scripts, files, payload,
  };
}

function pkgInfo(rpm, entries, nevra, release, replace) {
  const replaced = Object.entries(replace);
  return [
    `# Made by ${MADE_BY} (packages/arch) from Wazuh's rpm ${nevra}`,
    ...replaced.map(([path, r]) => `# ${path} replaced: ${r.why}`),
    `pkgname = ${rpm.name}`,
    `pkgbase = ${rpm.name}`,
    `pkgver = ${rpm.version}-${rpm.release}.${release}`,
    `pkgdesc = Wazuh agent ${rpm.version}: Wazuh's ${rpm.arch} rpm, repacked for pacman by ${MADE_BY}${replaced.map(([, r]) => `, ${r.summary}`).join('')}`,
    'url = https://wazuh.com/',
    `builddate = ${rpm.buildTime}`,
    `packager = ${MADE_BY}`,
    `size = ${entries.reduce((sum, e) => sum + (e.data?.length ?? 0), 0)}`,
    `arch = ${rpm.arch}`,
    'license = GPL-2.0-only',
    'conflict = wazuh-manager',
    ...DEPENDS.map(name => `depend = ${name}`),
    ...entries.filter(e => e.backup).map(e => `backup = ${e.rel}`),
    '',
  ].join('\n');
}

// pacman extracts with the owner numbers stored in the package, 0 here: the wazuh user and group are made on each
// device by Wazuh's %pre, so their numbers cannot be known here. And on an upgrade pacman leaves a folder it finds
// with the mode it had (4.14 had some at 750 that 5.0.0 has at 770). So after the files are in place every folder
// under /var/ossec, and every file not root's, gets the owner and mode the rpm's header gives (chmod also puts back
// a setuid or setgid bit, which chown clears). Only where the path resolves to itself: no link on the way, in the
// folders the wazuh user can write. Nothing runs as wazuh meanwhile: the agent is not started yet on an install,
// and Wazuh's %pre stops it on an upgrade.
const ROOT_DIR = '/var/ossec';
const OWNER_STEP = Object.freeze([
  '# pacman gives each file the owner numbers stored in the package (root) and leaves a folder it already finds',
  '# with the mode it had; rpm gives the owners and modes in its header. They are set here, before Wazuh\'s %post as',
  '# under rpm, only where the path is what the package put there: no link on the way, as Wazuh\'s own scripts take',
  '# care of in the folders its user can write.',
  '_pkg_set() {',
  '  local owner=$1 mode=$2 base path',
  '  shift 2',
  `  base=$(realpath -e ${ROOT_DIR}) || return 0`,
  '  for path; do',
  `    if [ "$(realpath -e -- "$path" 2>/dev/null)" != "$base\${path#${ROOT_DIR}}" ]; then`,
  '      echo "wazuh-agent: $path is missing or is not what the package put there (a link on the way): its owner and mode are left as they are." >&2',
  '      continue',
  '    fi',
  '    chown -h "$owner" "$path" && chmod "$mode" "$path"',
  '  done',
  '}',
]);

function ownerSteps(entries) {
  const groups = new Map();
  for (const e of entries) {
    const path = `/${e.rel}`;
    const rootOwned = e.user === 'root' && e.group === 'root';
    const inside = path === ROOT_DIR || path.startsWith(`${ROOT_DIR}/`);
    if (!inside) {
      if (!rootOwned) throw new Error(`${path} belongs to ${e.user}:${e.group} outside ${ROOT_DIR}, which this does not set.`);
      continue;
    }
    if (rootOwned && e.kind !== 'dir') continue;
    if (/['\\\x00-\x1f\x7f]/.test(path)) throw new Error(`${path} cannot go into the install script (a quote, a backslash or a control character).`);
    if (!ACCOUNT_RE.test(e.user) || !ACCOUNT_RE.test(e.group)) throw new Error(`${path} belongs to "${e.user}:${e.group}", which cannot go into the install script.`);
    const key = `${e.user}:${e.group} ${e.mode.toString(8)}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(`'${path}'`);
  }
  const steps = [...groups].map(([key, paths]) => `_pkg_set ${key} ${paths.join(' ')}`);
  return steps.length ? steps : [':'];
}

const MODE_STEP = Object.freeze([
  '# pacman leaves a folder it finds with the mode it had, and says so ("directory permissions differ"): before it',
  '# unpacks, each of Wazuh\'s folders already there gets the mode this package gives it. Quietly: one that is missing',
  '# (new in this version) or behind a link is left to the owner step, which names it.',
  '_pkg_mode() {',
  '  local mode=$1 base path',
  '  shift',
  `  base=$(realpath -e ${ROOT_DIR} 2>/dev/null) || return 0`,
  '  for path; do',
  `    if [ -d "$path" ] && [ "$(realpath -e -- "$path" 2>/dev/null)" = "$base\${path#${ROOT_DIR}}" ]; then chmod "$mode" "$path"; fi`,
  '  done',
  '}',
]);

function modeSteps(entries) {
  const groups = new Map();
  for (const e of entries) {
    const path = `/${e.rel}`;
    if (e.kind !== 'dir' || !(path === ROOT_DIR || path.startsWith(`${ROOT_DIR}/`))) continue;
    const key = e.mode.toString(8);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(`'${path}'`);
  }
  const steps = [...groups].map(([mode, paths]) => `_pkg_mode ${mode} ${paths.join(' ')}`);
  return steps.length ? steps : [':'];
}

// Wazuh's %post uses its installer folder and deletes it (rpm does not mind a listed file gone; pacman says so at each
// later upgrade, and pacman -Qk counts it missing), so a copy is taken before and put back after. /var/ossec is
// root's (the wazuh group reads it only), so nothing else can make or replace the copy.
const INSTALLER_DIR = `${ROOT_DIR}/packages_files`;
const INSTALLER_COPY = `${ROOT_DIR}/.pkg-installer`;
const INSTALLER_STEP = Object.freeze([
  '# Wazuh\'s %post uses its installer folder, then deletes it. pacman would find the files it lists gone and say so',
  '# at every later upgrade: the folder is put back as the package left it (root\'s only, as rpm installs it).',
  '_pkg_keep_installer() {',
  `  [ -d ${INSTALLER_DIR} ] || return 0`,
  `  rm -rf ${INSTALLER_COPY} && cp -a ${INSTALLER_DIR} ${INSTALLER_COPY}`,
  '}',
  '_pkg_put_back_installer() {',
  `  [ -d ${INSTALLER_COPY} ] || return 0`,
  `  rm -rf ${INSTALLER_DIR} && mv ${INSTALLER_COPY} ${INSTALLER_DIR}`,
  '}',
]);

// Each script in a subshell, so one script's `exit` ends that script only, as each is its own process under rpm.
function installScript(rpm, nevra, entries) {
  const step = (name, text) => [`_wazuh_${name}() (`, text == null ? ':' : text.replace(/\n$/, ''), ')'];
  return [
    `# Wazuh's own scripts from its rpm ${nevra}, run as rpm runs them: each in a subshell,`,
    `# with rpm's argument (1 on an install, 2 on an upgrade, 0 on a removal). Made by ${MADE_BY}.`,
    ...step('pre', rpm.scripts.pre),
    ...step('post', rpm.scripts.post),
    ...step('preun', rpm.scripts.preun),
    ...step('postun', rpm.scripts.postun),
    ...step('posttrans', rpm.scripts.posttrans),
    ...step('trigger_glibc', rpm.scripts.triggerinGlibc),
    ...OWNER_STEP,
    '_pkg_owners() {',
    ...ownerSteps(entries),
    '}',
    ...MODE_STEP,
    '_pkg_modes() {',
    ...modeSteps(entries),
    '}',
    ...INSTALLER_STEP,
    'pre_install() { _wazuh_pre 1; _pkg_modes; }',
    'post_install() { _pkg_owners; _pkg_keep_installer; _wazuh_post 1; _pkg_put_back_installer; _wazuh_trigger_glibc 1 1; _wazuh_posttrans; }',
    'pre_upgrade() { _wazuh_pre 2; _pkg_modes; }',
    'post_upgrade() { _pkg_owners; _pkg_keep_installer; _wazuh_post 2; _pkg_put_back_installer; _wazuh_trigger_glibc 2 1; _wazuh_posttrans; }',
    'pre_remove() { _wazuh_preun 0; }',
    'post_remove() { _wazuh_postun 0; }',
    '',
  ].join('\n');
}

/**
 * The pacman package (an uncompressed tar) made from an rpm's bytes. `replace` maps a file the rpm ships
 * ("/var/ossec/lib/libsysinfo.so") to `{ data, mtime, why, summary }`: the file takes those bytes and that time and
 * keeps the rpm's mode, owner and group; `why` goes into .PKGINFO beside its path, `summary` at the end of pkgdesc.
 * `release` is this repository's release of the package (PACKAGE_RELEASE).
 */
export function archPackage(rpmBuffer, { replace = {}, release = PACKAGE_RELEASE } = {}) {
  if (!Number.isInteger(release) || release < 1) throw new Error(`The package's release is a whole number from 1, not ${release}.`);
  const rpm = readRpm(rpmBuffer);
  const nevra = `${rpm.name}-${rpm.version}-${rpm.release}.${rpm.arch}`;
  const shipped = new Set(rpm.files
    .filter(f => f.kind === 'file' && !(f.flags & FILE_GHOST) && !f.path.startsWith(LEFT_OUT))
    .map(f => f.path));
  for (const [path, r] of Object.entries(replace)) {
    if (!shipped.has(path)) throw new Error(`${path} is to be replaced, but it is not in the rpm as a file the package ships.`);
    if (!Buffer.isBuffer(r?.data) || !Number.isInteger(r.mtime) || !r.why || !r.summary) {
      throw new Error(`${path}'s replacement needs its bytes, its time, why and a summary.`);
    }
    if (/[\n\r]/.test(r.why + r.summary)) throw new Error(`${path}'s replacement: why and summary are one line each.`);
  }
  const entries = [];
  for (const file of rpm.files) {
    const rel = file.path.replace(/^\/+/, '');
    if (file.path.startsWith(LEFT_OUT)) continue;
    const owner = { mode: file.mode, user: file.user, group: file.group, mtime: file.mtime };
    if (file.flags & FILE_GHOST) {
      if (file.kind === 'file' && file.path.startsWith(KEPT_GHOSTS)) entries.push({ rel, kind: 'file', ...owner, data: Buffer.alloc(0), backup: true });
      continue;
    }
    if (file.kind === 'dir') {
      entries.push({ rel, kind: 'dir', ...owner });
      continue;
    }
    const data = rpm.payload.get(file.path);
    if (!data) throw new Error(`${file.path} is in the rpm's file list but not in its payload.`);
    if (data.length !== file.size) throw new Error(`${file.path} is ${data.length} bytes in the rpm's payload, not the ${file.size} its header says.`);
    const replacement = Object.hasOwn(replace, file.path) ? replace[file.path] : null;
    // Kept on an upgrade (backup) only where rpm keeps the device's copy: %config(noreplace). A plain %config rpm
    // replaces, keeping the old copy aside; pacman would do the opposite (the new one beside as .pacnew).
    entries.push({
      rel, kind: 'file', ...owner, ...(replacement && { mtime: replacement.mtime }), data: replacement?.data ?? data,
      backup: Boolean(file.flags & FILE_NOREPLACE),
    });
  }
  // The folders above the rpm's own (etc/, usr/lib/systemd/system/, var/): root 0755, as Arch has them.
  const held = new Set(entries.map(e => e.rel));
  for (const e of [...entries]) {
    for (let cut = e.rel.lastIndexOf('/'); cut > 0; cut = e.rel.lastIndexOf('/', cut - 1)) {
      const rel = e.rel.slice(0, cut);
      if (held.has(rel)) continue;
      held.add(rel);
      entries.push({ rel, kind: 'dir', mode: 0o755, user: 'root', group: 'root', mtime: rpm.buildTime });
    }
  }
  entries.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));

  const blocks = [];
  const file = (fullName, data, { mode, mtime, user = 'root', group = 'root' }) => {
    blocks.push(tarHeader({ fullName, size: data.length, mode, mtime, uname: user, gname: group }), data);
    if (data.length % BLOCK) blocks.push(Buffer.alloc(BLOCK - (data.length % BLOCK)));
  };
  file('.PKGINFO', Buffer.from(pkgInfo(rpm, entries, nevra, release, replace)), { mode: 0o644, mtime: rpm.buildTime });
  file('.INSTALL', Buffer.from(installScript(rpm, nevra, entries)), { mode: 0o644, mtime: rpm.buildTime });
  for (const e of entries) {
    if (e.kind === 'dir') blocks.push(tarHeader({ fullName: `${e.rel}/`, mode: e.mode, mtime: e.mtime, type: '5', uname: e.user, gname: e.group }));
    else file(e.rel, e.data, e);
  }
  blocks.push(Buffer.alloc(2 * BLOCK));
  return Buffer.concat(blocks);
}
