// packages/arch/tar.mjs
// One ustar (POSIX.1-1988) header block, which every tar reads. The package's entries are written with it.

const BLOCK = 512;

function octal(value, length) {
  return `${value.toString(8).padStart(length - 1, '0')}\0`;
}

// ustar holds a path in two fields: the last 100 bytes (name) and up to 155
// before a "/" (prefix). A longer path is cut at a "/" that fits both.
function splitPath(fullName) {
  if (Buffer.byteLength(fullName) <= 100) return { name: fullName, prefix: '' };
  for (let i = fullName.indexOf('/'); i !== -1; i = fullName.indexOf('/', i + 1)) {
    const prefix = fullName.slice(0, i);
    const name = fullName.slice(i + 1);
    if (name && Buffer.byteLength(prefix) <= 155 && Buffer.byteLength(name) <= 100) return { name, prefix };
  }
  throw new Error(`This path is too long for the package (a file name over 100 characters, or folders over 155): ${fullName}`);
}

/**
 * One ustar header block. `type` '0' is a file, '5' a folder; owner and group are named, their numbers 0 (root),
 * so a name the system lacks falls back to root.
 */
export function tarHeader({ fullName, size = 0, mode, mtime, type = '0', uname = 'root', gname = 'root' }) {
  const { name, prefix } = splitPath(fullName);
  const block = Buffer.alloc(BLOCK);
  block.write(name, 0, 100, 'utf8');
  block.write(octal(mode, 8), 100, 8, 'ascii');
  block.write(octal(0, 8), 108, 8, 'ascii'); // owner: root
  block.write(octal(0, 8), 116, 8, 'ascii'); // group: root
  block.write(octal(size, 12), 124, 12, 'ascii');
  block.write(octal(mtime, 12), 136, 12, 'ascii');
  block.write('        ', 148, 8, 'ascii'); // the checksum counts its own field as spaces
  block.write(type, 156, 1, 'ascii');
  block.write('ustar\0', 257, 6, 'ascii');
  block.write('00', 263, 2, 'ascii');
  block.write(uname, 265, 32, 'ascii');
  block.write(gname, 297, 32, 'ascii');
  block.write(prefix, 345, 155, 'utf8');
  let sum = 0;
  for (const byte of block) sum += byte;
  block.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');
  return block;
}
