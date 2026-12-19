// packages/arch/test/rpm-fixture.mjs
// An rpm writer for the tests: lead, empty signature header, main header, gzip cpio (newc) payload, with the tags
// the reader uses.
import zlib from 'node:zlib';

export const CONFIG = 0x1;
export const MISSINGOK = 0x8;
export const NOREPLACE = 0x10;
export const GHOST = 0x40;
export const TRIGGERIN = 1 << 16;
export const BUILT = 1797013290;

function rpmHeader(entries) {
  const sorted = [...entries].sort((a, b) => a.tag - b.tag);
  const index = [];
  const store = [];
  let size = 0;
  for (const { tag, type, value } of sorted) {
    let bytes;
    let count;
    if (type === 3) {
      bytes = Buffer.alloc(2 * value.length);
      value.forEach((v, i) => bytes.writeUInt16BE(v, 2 * i));
      count = value.length;
    } else if (type === 4) {
      bytes = Buffer.alloc(4 * value.length);
      value.forEach((v, i) => bytes.writeUInt32BE(v, 4 * i));
      count = value.length;
    } else if (type === 6) {
      bytes = Buffer.from(`${value}\0`);
      count = 1;
    } else {
      bytes = Buffer.from(value.map(v => `${v}\0`).join(''));
      count = value.length;
    }
    const align = type === 3 ? 2 : type === 4 ? 4 : 1;
    const pad = (align - (size % align)) % align;
    if (pad) { store.push(Buffer.alloc(pad)); size += pad; }
    const entry = Buffer.alloc(16);
    entry.writeUInt32BE(tag, 0);
    entry.writeUInt32BE(type, 4);
    entry.writeUInt32BE(size, 8);
    entry.writeUInt32BE(count, 12);
    index.push(entry);
    store.push(bytes);
    size += bytes.length;
  }
  const head = Buffer.alloc(16);
  head.writeUInt32BE(0x8eade801, 0);
  head.writeUInt32BE(index.length, 8);
  head.writeUInt32BE(size, 12);
  return Buffer.concat([head, ...index, ...store]);
}

function cpio(entries, magic) {
  const out = [];
  let at = 0;
  const push = (buf) => { out.push(buf); at += buf.length; };
  const align = () => { const pad = (4 - (at % 4)) % 4; if (pad) push(Buffer.alloc(pad)); };
  for (const { name, mode, nlink = 1, mtime = 0, data = Buffer.alloc(0) } of [...entries, { name: 'TRAILER!!!', mode: 0 }]) {
    const fields = [1, mode, 0, 0, nlink, mtime, data.length, 0, 0, 0, 0, Buffer.byteLength(name) + 1, 0];
    push(Buffer.from(magic + fields.map(f => f.toString(16).padStart(8, '0')).join(''), 'ascii'));
    push(Buffer.from(`${name}\0`));
    align();
    push(data);
    align();
  }
  return Buffer.concat(out);
}

const TYPE_BITS = { file: 0o100000, dir: 0o040000, link: 0o120000 };

export function makeRpm({
  files = sampleFiles(), scripts = sampleScripts(), progs = {}, triggers = [{ name: 'glibc', flags: TRIGGERIN, script: 'echo localtime' }],
  compressor = 'gzip', cpioMagic = '070701', pretrans = null, caps = null,
} = {}) {
  const dirs = [];
  const dirIndex = [];
  const bases = [];
  for (const f of files) {
    const cut = f.path.lastIndexOf('/') + 1;
    const dir = f.path.slice(0, cut);
    if (!dirs.includes(dir)) dirs.push(dir);
    dirIndex.push(dirs.indexOf(dir));
    bases.push(f.path.slice(cut));
  }
  const data = f => Buffer.from(f.data ?? '');
  const tags = [
    { tag: 1000, type: 6, value: 'wazuh-agent' },
    { tag: 1001, type: 6, value: '5.0.0' },
    { tag: 1002, type: 6, value: '1' },
    { tag: 1006, type: 4, value: [BUILT] },
    { tag: 1022, type: 6, value: 'x86_64' },
    { tag: 1124, type: 6, value: 'cpio' },
    { tag: 1125, type: 6, value: compressor },
    { tag: 1028, type: 4, value: files.map(f => (f.kind === 'file' && !(f.flags & GHOST) ? data(f).length : 0)) },
    { tag: 1030, type: 3, value: files.map(f => TYPE_BITS[f.kind] | f.mode) },
    { tag: 1034, type: 4, value: files.map(f => f.mtime ?? 1000) },
    { tag: 1037, type: 4, value: files.map(f => f.flags ?? 0) },
    { tag: 1039, type: 8, value: files.map(f => f.user ?? 'root') },
    { tag: 1040, type: 8, value: files.map(f => f.group ?? 'root') },
    { tag: 1116, type: 4, value: dirIndex },
    { tag: 1117, type: 8, value: bases },
    { tag: 1118, type: 8, value: dirs },
  ];
  const scriptTags = { pre: [1023, 1085], post: [1024, 1086], preun: [1025, 1087], postun: [1026, 1088], posttrans: [1152, 1154] };
  for (const [name, [tag, progTag]] of Object.entries(scriptTags)) {
    if (scripts[name] == null) continue;
    tags.push({ tag, type: 6, value: scripts[name] }, { tag: progTag, type: 6, value: progs[name] ?? '/bin/sh' });
  }
  if (pretrans) tags.push({ tag: 1151, type: 6, value: pretrans }, { tag: 1153, type: 6, value: '/bin/sh' });
  if (caps) tags.push({ tag: 5010, type: 8, value: files.map((_, i) => caps[i] ?? '') });
  if (triggers.length) {
    tags.push(
      { tag: 1065, type: 8, value: triggers.map(t => t.script) },
      { tag: 1066, type: 8, value: triggers.map(t => t.name) },
      { tag: 1067, type: 8, value: triggers.map(() => '') },
      { tag: 1068, type: 4, value: triggers.map(t => t.flags) },
      { tag: 1069, type: 4, value: triggers.map((_, i) => i) },
      { tag: 1092, type: 8, value: triggers.map(() => '/bin/sh') },
    );
  }
  const payload = cpio(files.filter(f => !(f.flags & GHOST)).map(f => ({
    name: `.${f.path}`, mode: TYPE_BITS[f.kind] | f.mode, nlink: f.nlink ?? (f.kind === 'dir' ? 2 : 1), mtime: f.mtime ?? 1000,
    data: f.kind === 'file' ? data(f) : Buffer.alloc(0),
  })), cpioMagic);
  const lead = Buffer.alloc(96);
  lead.writeUInt32BE(0xedabeedb, 0);
  const signature = rpmHeader([]);
  const pad = Buffer.alloc((8 - ((lead.length + signature.length) % 8)) % 8);
  return Buffer.concat([lead, signature, pad, rpmHeader(tags), zlib.gzipSync(payload)]);
}

export function sampleFiles() {
  return [
    { path: '/etc/rc.d/init.d/wazuh-agent', kind: 'file', mode: 0o755, flags: CONFIG | MISSINGOK, data: '#!/bin/sh\n' },
    { path: '/usr/lib/systemd/system/wazuh-agent.service', kind: 'file', mode: 0o644, data: '[Unit]\n' },
    { path: '/var/ossec', kind: 'dir', mode: 0o750, group: 'wazuh' },
    { path: '/var/ossec/bin', kind: 'dir', mode: 0o750, group: 'wazuh' },
    { path: '/var/ossec/bin/wazuh-control', kind: 'file', mode: 0o750, group: 'wazuh', mtime: 1001, data: '#!/bin/sh\necho control\n' },
    { path: '/var/ossec/etc', kind: 'dir', mode: 0o770, user: 'wazuh', group: 'wazuh' },
    { path: '/var/ossec/etc/client.keys', kind: 'file', mode: 0o640, group: 'wazuh', flags: CONFIG | NOREPLACE, data: '' },
    { path: '/var/ossec/etc/internal_options.conf', kind: 'file', mode: 0o640, group: 'wazuh', flags: CONFIG, data: 'x=1\n' },
    { path: '/var/ossec/etc/ossec.conf', kind: 'file', mode: 0o640, group: 'wazuh', flags: GHOST },
    { path: '/var/ossec/logs', kind: 'dir', mode: 0o770, user: 'wazuh', group: 'wazuh' },
    { path: '/var/ossec/logs/ossec.log', kind: 'file', mode: 0o660, user: 'wazuh', group: 'wazuh', flags: GHOST },
  ];
}

export function sampleScripts() {
  return {
    pre: 'echo pre $1',
    post: 'echo post $1\ncat <<EOF\n) not the end\nEOF\nexit 0',
    preun: 'echo preun $1',
    postun: 'echo postun $1',
    posttrans: 'echo posttrans',
  };
}
