#!/usr/bin/env node
// packages/arch/make-sources.mjs
// The sources of everything in the package, as one tar beside it in the release: Wazuh at this branch's commit, and
// each third-party part Wazuh's agent build takes in, as Wazuh's own dependency pool publishes its sources. The parts
// are found in Wazuh's dry run of `make deps` and checked against PARTS, so a part Wazuh adds or drops stops the
// release instead of leaving its sources out. Each download is checked against sources.sha256: a first run writes it
// and stops, to be reviewed and committed.
//
//   node packages/arch/make-sources.mjs <wazuh-agent rpm> <out dir>
//
// The rpm names the package (its version and release); it is checked against pins.json. The tar is written into
// <out dir> and the script prints `file=… sha256=… bytes=…`.
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readRpm } from './arch-package.mjs';
import { tarHeader } from './tar.mjs';

/**
 * Each third-party part of the agent's build, with its licence as its own files give it (the full text is in its
 * archive). `upstream` is where its sources are for a part Wazuh's pool publishes none of.
 */
export const PARTS = Object.freeze({
  'audit-userspace': { licence: 'GPL-2.0, its library LGPL-2.1 (COPYING, COPYING.LIB)' },
  bzip2: { licence: 'the bzip2 licence, BSD-style (LICENSE)' },
  cJSON: { licence: 'MIT (LICENSE)' },
  curl: { licence: 'the curl licence, MIT-style (COPYING)' },
  dbus: { licence: 'AFL-2.1 or GPL-2.0-or-later (COPYING)' },
  flatbuffers: { licence: 'Apache-2.0 (LICENSE)' },
  'http-request': { licence: 'GPL-2.0 or AGPL-3.0-or-later (COPYING)' },
  'jwt-cpp': { licence: 'MIT (LICENSE)' },
  'libbpf-bootstrap': { licence: 'the libbpf.so the agent ships is libbpf, LGPL-2.1-only OR BSD-2-Clause (LICENSE in libbpf, its submodule); its own files BSD-3-Clause (LICENSE)', upstream: 'https://github.com/libbpf/libbpf-bootstrap' },
  libdb: { licence: 'AGPL-3.0, its examples under their own (LICENSE)' },
  libpcre2: { licence: 'BSD-3-Clause, with an exemption for binaries (LICENCE)' },
  libyaml: { licence: 'MIT (LICENSE)' },
  lua: { licence: 'MIT (at the end of lua.h)' },
  nlohmann: { licence: 'MIT (SPDX lines in its headers)' },
  openssl: { licence: 'Apache-2.0 (LICENSE.txt)' },
  popt: { licence: 'MIT (COPYING)' },
  procps: { licence: 'LGPL-2.0 (COPYING)' },
  rapidjson: { licence: 'MIT, some parts under their own (license.txt)' },
  rpm: { licence: 'GPL-2.0, its libraries also LGPL-2.0 (COPYING)' },
  sqlite: { licence: 'public domain (at the head of sqlite3.c)' },
  zlib: { licence: 'the zlib licence (LICENSE)' },
  zstd: { licence: 'BSD-3-Clause or GPL-2.0 (LICENSE, COPYING)' },
});
// The test frameworks are built for Wazuh's tests only: none of their code is in the package.
const TEST_ONLY = new Set(['googletest', 'benchmark']);
const POOL_SOURCE = /https:\/\/packages\.wazuh\.com\/deps\/pool\/([^/\s"']+)\/([^/\s"']+)\/sources\/\1\.tar\.gz/g;
const HTTP_HELPER = /https:\/\/github\.com\/wazuh\/wazuh-http-request\/tarball\/([0-9a-f]{40})/;

// name -> { version, url } of each part a dry run downloads the sources of.
function sourcesFromDryRun(text) {
  const parts = new Map();
  for (const [url, name, ref] of text.matchAll(POOL_SOURCE)) {
    if (!TEST_ONLY.has(name)) parts.set(name, { version: ref.replace(/-[0-9a-f]{12}$/, ''), url });
  }
  const helper = text.match(HTTP_HELPER);
  if (helper) parts.set('http-request', { version: helper[1].slice(0, 12), url: helper[0] });
  return parts;
}

/** The names of the parts a dry run of `make deps` takes the sources of, without the test frameworks. */
export function partsFromDryRun(text) {
  return [...sourcesFromDryRun(text).keys()].sort();
}

/** Stops, naming each part found and not expected, and each expected and not found. */
export function checkParts(expected, found) {
  const added = found.filter(name => !expected.includes(name));
  const gone = expected.filter(name => !found.includes(name));
  const problems = [];
  if (added.length) problems.push(`Wazuh's build now takes in ${added.join(', ')}, not listed in make-sources.mjs: add each with its licence`);
  if (gone.length) problems.push(`make-sources.mjs lists ${gone.join(', ')}, which Wazuh's build no longer takes in: take each out`);
  if (problems.length) throw new Error(`${problems.join('; ')}.`);
}

const sha256 = buf => crypto.createHash('sha256').update(buf).digest('hex');

function run(cmd, args, options = {}) {
  const result = spawnSync(cmd, args, { maxBuffer: 1 << 30, ...options });
  if (result.status !== 0) throw new Error(`${cmd} ${args.join(' ')} failed: ${String(result.stderr ?? '').trim()}`);
  return result.stdout;
}

// The file at `url`, kept under `cache` by its address; null when the server refuses it (403 or 404).
async function download(url, cache) {
  const kept = path.join(cache, url.replace(/^https:\/\//, ''));
  if (fs.existsSync(kept)) return { key: path.relative(cache, kept), data: fs.readFileSync(kept) };
  const res = await fetch(url, { redirect: 'follow' });
  if (res.status === 403 || res.status === 404) return null;
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  const data = Buffer.from(await res.arrayBuffer());
  fs.mkdirSync(path.dirname(kept), { recursive: true });
  fs.writeFileSync(`${kept}.part`, data);
  fs.renameSync(`${kept}.part`, kept);
  return { key: path.relative(cache, kept), data };
}

function readme({ pkg, commit, wazuhFile, parts, missing }) {
  const width = Math.max(...parts.map(p => p.name.length));
  return [
    `The sources of ${pkg} for Arch, CachyOS and Manjaro (github.com/mabelisle/wazuh, branch arch, packages/arch).`,
    '',
    wazuhFile,
    `  Wazuh at commit ${commit}: Wazuh's release with two fixes, and packages/arch, which makes the package.`,
    '  Its licences are in its LICENSE; THIRD-PARTY-NOTICES lists the parts below.',
    '',
    'third-party/',
    '  Each part Wazuh\'s agent build takes in, as Wazuh\'s dependency pool publishes its sources. Its licence text',
    '  is inside its archive; in short:',
    ...parts.map(p => `  ${p.name.padEnd(width)}  ${p.version.padEnd(14)}  ${PARTS[p.name].licence}`),
    ...(missing.length
      ? ['', 'Not here:', ...missing.map(p => `  ${p.name} ${p.version}: Wazuh's pool publishes no sources for it. Its sources: ${PARTS[p.name].upstream}. Licence: ${PARTS[p.name].licence}.`)]
      : []),
    '',
  ].join('\n');
}

async function main([rpmFile, outDir]) {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const repo = String(run('git', ['-C', here, 'rev-parse', '--show-toplevel'])).trim();
  const work = path.join(here, 'work');
  const lockFile = path.join(here, 'sources.sha256');
  const pins = JSON.parse(fs.readFileSync(path.join(here, 'pins.json'), 'utf8'));

  const rpmData = fs.readFileSync(rpmFile);
  if (sha256(rpmData) !== pins.rpm.sha256) throw new Error(`${pins.rpm.file} does not match its pin.`);
  const rpm = readRpm(rpmData);
  const pkg = `${rpm.name}-${rpm.version}-${rpm.release}.${pins.release}`;
  const commit = String(run('git', ['-C', repo, 'rev-parse', 'HEAD'])).trim();

  // Wazuh's dry run, in a copy of the commit read as a release tarball.
  const tree = path.join(work, 'sources-tree');
  fs.rmSync(tree, { recursive: true, force: true });
  fs.mkdirSync(tree, { recursive: true });
  run('tar', ['-x', '-C', tree], { input: run('git', ['-C', repo, 'archive', commit, 'src', 'tools', 'VERSION.json']) });
  const dryRun = String(run('make', ['-n', '-C', path.join(tree, 'src'), 'deps', 'TARGET=agent'], { env: { ...process.env, GIT_CEILING_DIRECTORIES: work } }));
  fs.rmSync(tree, { recursive: true, force: true });
  const found = sourcesFromDryRun(dryRun);
  checkParts(Object.keys(PARTS), [...found.keys()]);

  const cache = path.join(work, 'sources-cache');
  const parts = [];
  const missing = [];
  for (const name of [...found.keys()].sort()) {
    const { version, url } = found.get(name);
    const got = await download(url, cache);
    if (!got && PARTS[name].upstream) missing.push({ name, version });
    else if (!got) throw new Error(`${name}: Wazuh's pool refuses its sources (${url}), and make-sources.mjs knows no other place for them.`);
    else parts.push({ name, version, ...got });
  }
  const lock = parts.map(p => `${sha256(p.data)}  ${p.key}`).sort((a, b) => (a.slice(66) < b.slice(66) ? -1 : 1)).join('\n') + '\n';
  if (!fs.existsSync(lockFile)) {
    fs.writeFileSync(lockFile, lock);
    console.log(`sources.sha256 written (${parts.length} files): review and commit it, then run again`);
    process.exit(1);
  }
  if (fs.readFileSync(lockFile, 'utf8') !== lock) {
    throw new Error(`The downloaded sources are not the files sources.sha256 names: compare it with\n${lock}`);
  }

  if (String(run('git', ['-C', repo, 'status', '--porcelain'])).trim()) throw new Error('The repository has changes not committed: the sources are of a commit.');
  const mtime = Number(String(run('git', ['-C', repo, 'log', '-1', '--format=%ct', commit])).trim());
  const wazuhFile = `wazuh-${commit.slice(0, 7)}.tar.gz`;
  const entries = [
    { name: 'README.txt', data: Buffer.from(readme({ pkg, commit, wazuhFile, parts, missing })) },
    { name: wazuhFile, data: run('git', ['-C', repo, 'archive', '--format=tar.gz', '--prefix=wazuh/', commit]) },
    ...parts.map(p => ({ name: `third-party/${p.name}-${p.version}-source.tar.gz`, data: p.data })),
  ];
  const file = `${pkg}-sources.tar`;
  fs.mkdirSync(outDir, { recursive: true });
  const out = path.join(outDir, file);
  const fd = fs.openSync(out, 'w');
  const hash = crypto.createHash('sha256');
  const write = buf => { fs.writeSync(fd, buf); hash.update(buf); };
  write(tarHeader({ fullName: 'third-party/', mode: 0o755, mtime, type: '5' }));
  for (const e of entries) {
    write(tarHeader({ fullName: e.name, size: e.data.length, mode: 0o644, mtime }));
    write(e.data);
    if (e.data.length % 512) write(Buffer.alloc(512 - (e.data.length % 512)));
  }
  write(Buffer.alloc(1024));
  fs.closeSync(fd);
  console.log(`file=${file} sha256=${hash.digest('hex')} bytes=${fs.statSync(out).size}`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  if (process.argv.length !== 4) {
    console.error('usage: node packages/arch/make-sources.mjs <wazuh-agent rpm> <out dir>');
    process.exit(2);
  }
  main(process.argv.slice(2)).catch(err => {
    console.error(`make-sources.mjs: ${err.message}`);
    process.exit(1);
  });
}
