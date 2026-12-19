# wazuh-agent for Arch, CachyOS and Manjaro

This branch (`arch`) is Wazuh's newest release with two fixes to the agent. This folder turns Wazuh's own x86_64 rpm
into a pacman package, with one library rebuilt from this branch. The releases of this repository named
`arch-<version>` carry the package and the sources of everything in it.

Wazuh publishes no package for Arch-family systems. The AUR's `wazuh-agent` stopped at 4.14.

## Why

Wazuh 5.0.0's agent, on Arch and the systems built on it, reports two things wrong:

1. **No operating system.** These systems are rolling releases: `/etc/os-release` has no version number. The agent
   keeps the OS in a table whose key includes the version, so the row is refused and no OS is reported at all.
   The fix reports the OS with an unknown version.
2. **No pacman packages.** 5.0.0 reads dpkg, rpm and snap only; the pacman reader of 4.x was removed with its
   library. The fix reads pacman's local database (`/var/lib/pacman/local/*/desc`, a plain text format) without
   any library.

The two commits after the release tag on this branch are the fixes, each with its tests.

## What the package changes

Everything in the package is Wazuh's rpm as Wazuh built it, its install scripts included, except:

- `/var/ossec/lib/libsysinfo.so` is rebuilt from this branch. `.PKGINFO` says so, with the date it was built.
- It depends on `glibc>=2.38`, which the rebuilt library needs. On an older system pacman refuses it only when no
  repository offers a newer glibc; otherwise it offers to upgrade glibc along with it. Check first with
  `pacman -T "glibc>=2.38"` (it prints what is missing) and update the system on its own.

The package is not compressed, and the same rpm and library always make the same bytes.

## Making it again

From the repository's root, with Wazuh's rpm downloaded (`pins.json` has its address and SHA-256):

```sh
packages/arch/build-library.sh <wazuh-agent rpm>                                  # the library, into packages/arch/work/
node packages/arch/make-package.mjs <wazuh-agent rpm> packages/arch/work/libsysinfo.so <out dir>
node packages/arch/make-sources.mjs <wazuh-agent rpm> <out dir>
```

- `build-library.sh` downloads what Wazuh's build downloads, checks each file against `deps.sha256`, then builds with
  the network cut off (`unshare --net`, no root needed), and with no compiler flags from the environment. It runs
  the data provider's tests, and checks that the library needs nothing the rpm's own runtime does not offer (glibc
  2.38 at most). CMake adds the build tree's folders to the library's search path, after Wazuh's `$ORIGIN`, and
  takes them out only when it installs, which Wazuh's build does not do: the script links the library again
  without them, and `library-paths.sh` checks that its search path is `$ORIGIN` alone and that it names neither the
  build folder nor the home folder. Its last line is the library's SHA-256, size and build time.
- A build is not identical to the byte. **A rebuilt library changes its pin**: put the new values in `pins.json`'s
  `library`, and the package is a new release.
- `make-package.mjs` refuses an rpm or a library that does not match its pin.
- `make-sources.mjs` stops if Wazuh's build takes in a part it does not list, or no longer takes in one it lists.

`node --test packages/arch/test/` runs the tests of the three scripts.

## Moving to a new Wazuh release

1. Rebase `arch` onto the new release's tag; resolve the two fixes if they conflict.
2. Run the data provider's tests (`make -C src/build/data_provider`, then `ctest -L data_provider`).
3. Update `pins.json`: the `wazuh` tag and commit, and the new rpm's file, address and SHA-256. Delete
   `deps.sha256` and `sources.sha256`, run each script once to write them, read them, and commit them.
4. Build the library, pin it, make the package and the sources.
5. Try the agent on an Arch-family system (the OS and the pacman packages are reported), and the package with
   pacman: an upgrade from the last release keeps the configuration and the key, and an older glibc is refused
   when no repository offers a newer one.
6. `release` stays as it is when only the Wazuh version moves: the package's version then starts from Wazuh's
   (`5.0.1-1.3`). Raise it when what this folder makes from the same rpm changes, in `pins.json` and in
   `arch-package.mjs` (a test holds the two together).

## Sources and licences

Wazuh is under the licences in [`LICENSE`](../../LICENSE). The package and the scripts here are under the same terms.

Each release carries `wazuh-agent-<version>-sources.tar`: this branch at the release's commit, and the sources of
each third-party part Wazuh's agent build takes in, as Wazuh's own dependency pool publishes them, with a
`README.txt` listing each part, its version and its licence. Wazuh's pool publishes no sources for
`libbpf-bootstrap`; the `README.txt` says where they are.

## Where the fixes stand at Wazuh

Sent on 2026-12-19, to Wazuh's `5.0.1` branch:

| Fix | Issue | Pull request | Branch here |
|---|---|---|---|
| The OS without a version number | [#42817](https://github.com/wazuh/wazuh/issues/42817) | [#42819](https://github.com/wazuh/wazuh/pull/42819) | `fix/os-version-without-version-id` |
| The pacman packages | [#42818](https://github.com/wazuh/wazuh/issues/42818) | [#42820](https://github.com/wazuh/wazuh/pull/42820) | `feat/pacman-packages` |

When a Wazuh release carries both fixes, this branch and its packages are no longer needed: the last release here
says which Wazuh release to use instead.

## Support

Provided as is, without warranty. This folder only repacks Wazuh's agent with the two fixes above: problems with
the agent itself go to Wazuh.
