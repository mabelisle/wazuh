#!/usr/bin/env bash
# Builds libsysinfo.so for the Arch package (README.md): Wazuh's agent at this branch's commit, built from the
# inputs Wazuh's own `make deps` downloads, each checked against deps.sha256, with the network cut off, then
# checked against the runtime Wazuh's rpm ships.
#
#   packages/arch/build-library.sh <wazuh-agent rpm> [<workdir>]
#
# First run, with no deps.sha256: downloads what `make deps` fetches, writes deps.sha256 and stops. Review it,
# commit it, and run again. Each later run checks the downloads against it, builds twice (once with the data
# provider's tests, once to ship, without test code), checks the shipped library, and prints the values for
# pins.json's "library". A build is not identical to the byte: the library that was tried and released is the
# one that counts, and this script is how it was made.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(git -C "$HERE" rev-parse --show-toplevel)
RPM=$(realpath "${1:?usage: build-library.sh <wazuh-agent rpm> [<workdir>]}")
WORK=$(realpath -m "${2:-$HERE/work}")
LOCK=$HERE/deps.sha256
JOBS=${JOBS:-$(nproc)}
REAL_CURL=$(command -v curl)
MIRROR=$WORK/mirror
SHIM=$WORK/shim

die() { echo "build-library.sh: $*" >&2; exit 1; }
say() { echo "== $*"; }
pin() { node -e 'const p = require(process.argv[1]); console.log(process.argv[2].split(".").reduce((o, k) => o[k], p))' "$HERE/pins.json" "$1"; }

# The trees below are copies of a commit, not this repository: Wazuh's make then reads them as a release tarball.
export GIT_CEILING_DIRECTORIES=$WORK
# Wazuh's googletest 1.11.0 asks for a CMake older than 3.5, which CMake 4 refuses unless told to try anyway.
export CMAKE_POLICY_VERSION_MINIMUM=3.5
# Inside the build's namespace only one user exists: archives are unpacked as that user, not as their owners.
export TAR_OPTIONS=--no-same-owner
# Wazuh's make and CMake add the compiler flags of the environment to their own: a shell that exports makepkg.conf's
# (-march=native among them) would make a library for this computer's processor only.
unset CFLAGS CXXFLAGS CPPFLAGS LDFLAGS

# ---- inputs
[ "$(sha256sum "$RPM" | cut -d' ' -f1)" = "$(pin rpm.sha256)" ] || die "$RPM does not match pins.json's rpm.sha256"
git -C "$REPO" diff --quiet HEAD -- src || die "src/ has changes not committed: the library is built from a commit"
COMMIT=$(git -C "$REPO" rev-parse HEAD)
mkdir -p "$WORK" "$MIRROR" "$SHIM"

# curl as `make deps` calls it (-o <file> ... <url>), through the mirror. SHIM_MODE=record downloads what the
# mirror lacks and keeps it; SHIM_MODE=serve answers from the mirror only, a file it lacks as an HTTP 404.
cat > "$SHIM/curl" <<'SH'
#!/usr/bin/env bash
out= url= code=
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
  case ${args[i]} in
    -o) out=${args[i + 1]} ;;
    -w) code=${args[i + 1]} ;;
    http://* | https://*) url=${args[i]} ;;
  esac
done
[ -n "$url" ] && [ -n "$out" ] || { echo "curl stand-in: not a download: $*" >&2; exit 2; }
key=${url#*://}
kept=$SHIM_MIRROR/${key%%\?*}
if [ ! -f "$kept" ] && [ "$SHIM_MODE" = record ]; then
  mkdir -p "$(dirname "$kept")"
  if "$SHIM_REAL_CURL" -fsSL --retry 3 --connect-timeout 20 -o "$kept.part" "$url"; then mv "$kept.part" "$kept"; else rm -f "$kept.part"; fi
fi
if [ -f "$kept" ]; then
  cp "$kept" "$out"
  echo "$SHIM_MODE kept $url" >> "$SHIM_MIRROR/.log"
  [ -z "$code" ] || printf 200
  exit 0
fi
echo "$SHIM_MODE none $url" >> "$SHIM_MIRROR/.log"
[ -z "$code" ] || printf 404
exit 22
SH
chmod +x "$SHIM/curl"

tree() { rm -rf "$1" && mkdir -p "$1" && git -C "$REPO" archive "$COMMIT" | tar -x -C "$1"; }
through() { env PATH="$SHIM:$PATH" SHIM_MODE="$1" SHIM_MIRROR="$MIRROR" SHIM_REAL_CURL="$REAL_CURL" "${@:2}"; }
offline() { unshare --map-root-user --net env PATH="$SHIM:$PATH" SHIM_MODE=serve SHIM_MIRROR="$MIRROR" SHIM_REAL_CURL=/bin/false "$@"; }
# The HTTP helper's CMake downloads, while it configures, each library it needs that external/ lacks (cpp-httplib),
# from Wazuh's site at its own default address. They are fetched here and unpacked where it looks, as it would.
helper_deps() { # <src dir> <how: through record | offline>
  local src=$1 cm=$1/shared_modules/http-request/CMakeLists.txt v name url
  shift
  v=$(sed -n 's/^ *set(EXTERNAL_DEPS_VERSION "\([0-9]*\)")$/\1/p' "$cm")
  grep -qF 'set(RESOURCES_URL "https://packages.wazuh.com/deps/${EXTERNAL_DEPS_VERSION}/libraries/sources")' "$cm" &&
    grep -qF 'set(PRECOMPILED_RESOURCES_URL "https://packages.wazuh.com/deps/${EXTERNAL_DEPS_VERSION}/libraries/linux/amd64")' "$cm" &&
    [ -n "$v" ] || die "the HTTP helper's download addresses are not the ones this script knows: $cm"
  for name in $(sed -n 's/^set(EXTERNAL_RES \(.*\))$/sources:\1/p; s/^set(PRECOMPILED_EXTERNAL_RES \(.*\))$/linux\/amd64:\1/p' "$cm" |
    awk -F: '{ n = split($2, a, " "); for (i = 1; i <= n; i++) print $1 "/" a[i] }'); do
    [ ! -e "$src/external/${name##*/}" ] || continue
    url=https://packages.wazuh.com/deps/$v/libraries/$name.tar.gz
    "$@" curl -o "$src/external/${name##*/}.tar.gz" "$url" || die "the HTTP helper's ${name##*/} could not be had: $url"
    tar -xzf "$src/external/${name##*/}.tar.gz" -C "$src/external" && rm "$src/external/${name##*/}.tar.gz"
  done
}
listed() { (cd "$MIRROR" && find . -type f ! -name .log ! -name '*.part' | sed 's#^\./##' | LC_ALL=C sort | xargs -r -d '\n' sha256sum); }

# ---- fetch: what Wazuh's make deps downloads
say "fetch: what make deps downloads, into $MIRROR"
tree "$WORK/fetch"
through record make -C "$WORK/fetch/src" deps TARGET=agent > "$WORK/fetch.log" 2>&1 || die "make deps failed: $WORK/fetch.log"
helper_deps "$WORK/fetch/src" through record
rm -rf "$WORK/fetch"
listed > "$WORK/mirror.sha256"
if [ ! -f "$LOCK" ]; then
  cp "$WORK/mirror.sha256" "$LOCK"
  echo "deps.sha256 written ($(wc -l < "$LOCK") files): review and commit it, then run again"
  exit 1
fi
diff <(cut -c67- "$LOCK") <(cut -c67- "$WORK/mirror.sha256") > "$WORK/mirror.diff" || die "the downloads are not the files deps.sha256 names: $WORK/mirror.diff"
(cd "$MIRROR" && sha256sum --quiet -c "$LOCK") || die "a download does not match deps.sha256"

# ---- build, with the network cut off
say "test build (data provider tests), offline"
tree "$WORK/test"
offline make -C "$WORK/test/src" deps TARGET=agent > "$WORK/test.log" 2>&1 || die "make deps (offline) failed: $WORK/test.log"
helper_deps "$WORK/test/src" offline
# Wazuh's C unit tests need cmocka; where it is missing they fail to build, and -k builds the rest.
offline make -C "$WORK/test/src" -j"$JOBS" -k TARGET=agent TEST=1 >> "$WORK/test.log" 2>&1 || true
offline make -C "$WORK/test/src/build/data_provider" -j"$JOBS" >> "$WORK/test.log" 2>&1 || die "the data provider did not build: $WORK/test.log"
# ServicesTests' ReturnsNoUnitsWithoutSystemd crashes on unmodified Wazuh 5.0.0 built with GCC 16: that program
# runs without it.
(cd "$WORK/test/src/build" \
  && ctest -L data_provider -E '^ServicesTests$' --output-on-failure \
  && ./bin/extended_sources_services_unit_test --gtest_filter=-SystemdUnitsProviderTest.ReturnsNoUnitsWithoutSystemd) \
  > "$WORK/test-run.log" 2>&1 || die "the data provider's tests failed: $WORK/test-run.log"
grep -E "tests passed|PASSED" "$WORK/test-run.log"

say "ship build (no test code), offline"
tree "$WORK/ship"
offline make -C "$WORK/ship/src" deps TARGET=agent > "$WORK/ship.log" 2>&1 || die "make deps (offline) failed: $WORK/ship.log"
helper_deps "$WORK/ship/src" offline
offline make -C "$WORK/ship/src" -j"$JOBS" TARGET=agent >> "$WORK/ship.log" 2>&1 || die "the agent did not build: $WORK/ship.log"
# CMake adds the build tree's folders to the library's search path, after Wazuh's own $ORIGIN, and takes them out
# only on `cmake --install`, which Wazuh's make does not run. The library is linked again by CMake's own link
# script, without them, so that it names no folder of this computer (library-paths.sh checks).
DP=$WORK/ship/src/build/data_provider
tr ' ' '\n' < "$DP/CMakeFiles/sysinfo.dir/link.txt" | awk -v tree="-Wl,-rpath,$WORK/" 'index($0, tree) == 1 { n++; next } { print } END { exit n != 1 }' |
  paste -sd' ' > "$DP/CMakeFiles/sysinfo.dir/link-ship.txt" || die "the link script does not hold one search path of the build tree: $DP"
offline cmake -E chdir "$DP" cmake -E cmake_link_script CMakeFiles/sysinfo.dir/link-ship.txt >> "$WORK/ship.log" 2>&1 || die "linking again failed: $WORK/ship.log"
BUILT=$WORK/ship/src/build/lib/libsysinfo.so
LIB=$WORK/libsysinfo.so
strip --strip-unneeded -o "$LIB" "$BUILT"

# ---- checks
say "checks"
problems=()
RT=$WORK/rpm-runtime
rm -rf "$RT" && mkdir -p "$RT"
bsdtar -xf "$RPM" -C "$RT" ./var/ossec/lib/libstdc++.so.6 ./var/ossec/lib/libgcc_s.so.1
defined() { objdump -p "$1" | awk '/^Version definitions:/ { d = 1; next } /^Version References:/ { d = 0 } d && NF >= 4 { print $4 }'; }
while read -r from version; do
  case $from in
    libc.so.6 | libm.so.6 | ld-linux-x86-64.so.2)
      v=${version#GLIBC_}
      if [ "$v" = "$version" ] || [ "$(printf '%s\n2.38\n' "$v" | sort -V | tail -1)" != 2.38 ]; then
        problems+=("needs $version from $from: above GLIBC_2.38")
      fi ;;
    libstdc++.so.6 | libgcc_s.so.1)
      defined "$RT/var/ossec/lib/$from" | grep -qxF "$version" || problems+=("needs $version from $from: Wazuh's rpm does not offer it") ;;
    *) problems+=("needs $version from $from: a library this check does not know") ;;
  esac
done < <(objdump -p "$LIB" | awk '/^Version References:/ { r = 1; next } r && /required from/ { f = $3; sub(/:$/, "", f); next } r && NF == 4 { print f, $4 }')
for needed in $(readelf -d "$LIB" | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p'); do
  case $needed in
    libwazuhext.so | libstdc++.so.6 | libm.so.6 | libgcc_s.so.1 | libc.so.6 | ld-linux-x86-64.so.2) ;;
    *) problems+=("loads $needed, which Wazuh's own library does not") ;;
  esac
done
nm "$BUILT" | grep -q __gcov && problems+=("holds coverage code (__gcov)")
"$HERE/library-paths.sh" "$LIB" "$WORK" "$HOME" || problems+=("names a folder of this computer (above)")
# Third-party code on the library's link line: Berkeley DB, dbus and the HTTP helper are built in, as in Wazuh's own
# library; OpenSSL's libcrypto.a is listed too, but its functions come from libwazuhext.so at run time.
LINK=$WORK/ship/src/build/data_provider/CMakeFiles/sysinfo.dir/link.txt
inputs=$(tr ' ' '\n' < "$LINK" | grep -E '\.a$|^-l' | grep -vE '^\.\./lib/|^-l(pthread|dl|rt|m)$' | sed "s#^$WORK/ship/src/##" | LC_ALL=C sort -u | tr '\n' ' ')
[ "$inputs" = "-ldb -ldbus-1 ../shared_modules/http-request/liburlrequest.a external/openssl/libcrypto.a " ] || problems+=("third-party inputs on the link line: $inputs")
nm --defined-only "$BUILT" | grep -qE ' [TtDdBbRr] (EVP_|OPENSSL_|ossl_|CRYPTO_)' && problems+=("OpenSSL code is built in")
if [ ${#problems[@]} -gt 0 ]; then printf 'build-library.sh: %s\n' "${problems[@]}" >&2; exit 1; fi
echo "third-party code built in: Berkeley DB, dbus, Wazuh's HTTP helper"
rm -rf "$WORK/test" "$WORK/rpm-runtime"
echo "commit=$COMMIT"
echo "sha256=$(sha256sum "$LIB" | cut -d' ' -f1) bytes=$(stat -c %s "$LIB") builtAt=$(date +%s)"
