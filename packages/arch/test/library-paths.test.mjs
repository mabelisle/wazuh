// The rebuilt library names no folder of the computer that built it (packages/arch/library-paths.sh): its search path
// is Wazuh's $ORIGIN alone, a RUNPATH, and none of its strings holds a folder it is given. The libraries here are built
// with this computer's cc, as CMake's link would make them.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

const SCRIPT = path.join(import.meta.dirname, '..', 'library-paths.sh');
const noCc = spawnSync('cc', ['--version']).status !== 0 && 'no cc on this computer';
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'library-paths-'));
test.after(() => fs.rmSync(dir, { recursive: true, force: true }));
const WORK = path.join(dir, 'work');
const HOME = path.join(dir, 'home', 'someone');
const build = (name, link, source = 'int f(void) { return 1; }\n') => {
  const c = path.join(dir, `${name}.c`);
  const so = path.join(dir, `${name}.so`);
  fs.writeFileSync(c, source);
  const made = spawnSync('cc', ['-shared', '-fPIC', '-o', so, c, ...link], { encoding: 'utf8' });
  assert.equal(made.status, 0, made.stderr);
  return so;
};
const check = (lib, ...folders) => spawnSync('bash', [SCRIPT, lib, ...folders], { encoding: 'utf8' });
const RUNPATH = '-Wl,--enable-new-dtags';

test('library-paths.sh: a RUNPATH of $ORIGIN alone, naming no folder given, passes', { skip: noCc }, () => {
  const result = check(build('origin', [RUNPATH, '-Wl,-rpath,$ORIGIN']), WORK, HOME);
  assert.equal(result.stderr, '');
  assert.equal(result.status, 0);
});

test('library-paths.sh: the build tree after $ORIGIN, as CMake links it, fails, naming the search path and the folder', { skip: noCc }, () => {
  const tree = `${WORK}/ship/src:${WORK}/ship/src/build/lib`;
  const lib = build('cmake', [RUNPATH, '-Wl,-rpath,$ORIGIN', `-Wl,-rpath,${tree}`]);
  const result = check(lib, WORK, HOME);
  assert.equal(result.status, 1);
  assert.equal(result.stderr, `library-paths.sh: ${lib}: its search path is $ORIGIN:${tree}, not $ORIGIN alone\n`
    + `library-paths.sh: ${lib}: 1 of its strings name ${WORK}\n`);
});

test('library-paths.sh: a folder in any other string of the library fails', { skip: noCc }, () => {
  const lib = build('string', [RUNPATH, '-Wl,-rpath,$ORIGIN'], `const char *where(void) { return "${HOME}/wazuh/src/x.cpp"; }\n`);
  const result = check(lib, WORK, HOME);
  assert.equal(result.status, 1);
  assert.equal(result.stderr, `library-paths.sh: ${lib}: 1 of its strings name ${HOME}\n`);
});

test('library-paths.sh: an RPATH in place of the RUNPATH, or no search path, fails', { skip: noCc }, () => {
  const old = build('rpath', ['-Wl,--disable-new-dtags', '-Wl,-rpath,$ORIGIN']);
  assert.equal(check(old, WORK).stderr, `library-paths.sh: ${old}: it has an RPATH ($ORIGIN): the library is to have a RUNPATH of $ORIGIN alone\n`);
  assert.equal(check(old, WORK).status, 1);
  const none = build('none', []);
  assert.equal(check(none, WORK).stderr, `library-paths.sh: ${none}: it has no search path: it needs $ORIGIN to find Wazuh's libraries beside it\n`);
  assert.equal(check(none, WORK).status, 1);
});

test('library-paths.sh: an empty folder would match every string: refused', { skip: noCc }, () => {
  const result = check(build('empty', [RUNPATH, '-Wl,-rpath,$ORIGIN']), WORK, '');
  assert.equal(result.status, 2);
  assert.match(result.stderr, /usage: library-paths\.sh <library> <folder>\.\.\./);
});
