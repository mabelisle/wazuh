#!/usr/bin/env node
// packages/arch/make-package.mjs
// The pacman package as the release ships it: Wazuh's rpm, with /var/ossec/lib/libsysinfo.so replaced by the one
// build-library.sh made from this branch. Both are checked against pins.json first; the same pair always makes the
// same bytes.
//
//   node packages/arch/make-package.mjs <wazuh-agent rpm> <libsysinfo.so> <out dir>
//
// It writes the package into <out dir> and prints `file=… sha256=… bytes=…`.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { archPackage, readRpm } from './arch-package.mjs';

export const LIBRARY_PATH = '/var/ossec/lib/libsysinfo.so';

const sha256 = buf => crypto.createHash('sha256').update(buf).digest('hex');

function checkPin(label, data, pin) {
  if (sha256(data) !== pin.sha256 || (pin.bytes != null && data.length !== pin.bytes)) {
    throw new Error(`${label} does not match its pin: sha256 ${sha256(data)}, ${data.length} bytes; pins.json has ${pin.sha256}${pin.bytes != null ? `, ${pin.bytes} bytes` : ''}.`);
  }
}

/** The package's file name and bytes, from the rpm and the library pins.json names. */
export function makePackage({ rpm, library, pins }) {
  if (!pins.library) throw new Error('pins.json has no library pinned: build it with build-library.sh and pin it first.');
  checkPin(pins.rpm.file, rpm, pins.rpm);
  checkPin(path.basename(LIBRARY_PATH), library, pins.library);
  const built = new Date(pins.library.builtAt * 1000).toISOString().slice(0, 10);
  const data = archPackage(rpm, {
    release: pins.release,
    replace: {
      [LIBRARY_PATH]: {
        data: library,
        mtime: pins.library.builtAt,
        why: `rebuilt from ${pins.wazuh.tag} with two fixes (the OS without a version number, the pacman packages) on ${built} UTC`,
        summary: `${path.basename(LIBRARY_PATH)} rebuilt with two fixes`,
      },
    },
  });
  const { name, version, release, arch } = readRpm(rpm);
  return { file: `${name}-${version}-${release}.${pins.release}-${arch}.pkg.tar`, data };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const [rpmFile, libraryFile, outDir] = process.argv.slice(2);
  if (!outDir) {
    console.error('usage: node packages/arch/make-package.mjs <wazuh-agent rpm> <libsysinfo.so> <out dir>');
    process.exit(2);
  }
  try {
    const pins = JSON.parse(fs.readFileSync(new URL('./pins.json', import.meta.url), 'utf8'));
    const { file, data } = makePackage({ rpm: fs.readFileSync(rpmFile), library: fs.readFileSync(libraryFile), pins });
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(path.join(outDir, file), data);
    console.log(`file=${file} sha256=${sha256(data)} bytes=${data.length}`);
  } catch (err) {
    console.error(`make-package.mjs: ${err.message}`);
    process.exit(1);
  }
}
