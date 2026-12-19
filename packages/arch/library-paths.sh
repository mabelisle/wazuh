#!/usr/bin/env bash
# Checks that a library built for the package names no folder of the computer that built it (README.md):
#
#   packages/arch/library-paths.sh <library> <folder>...
#
# Its search path must be Wazuh's own $ORIGIN alone, a RUNPATH as the released library has (it finds the libraries
# Wazuh ships beside it there), and none of its strings may hold one of the folders given: the build's work folder,
# the home folder. Prints each problem and exits 1 on any.
set -euo pipefail

usage() { echo "usage: library-paths.sh <library> <folder>..." >&2; exit 2; }
LIB=${1:-}
[ -n "$LIB" ] && [ $# -ge 2 ] || usage
shift
for folder in "$@"; do [ -n "$folder" ] || usage; done

problems=()
dynamic=$(readelf -d "$LIB")
runpath=$(sed -n 's/.*(RUNPATH) *Library runpath: \[\(.*\)\]$/\1/p' <<< "$dynamic")
rpath=$(sed -n 's/.*(RPATH) *Library rpath: \[\(.*\)\]$/\1/p' <<< "$dynamic")
[ -z "$rpath" ] || problems+=("it has an RPATH ($rpath): the library is to have a RUNPATH of \$ORIGIN alone")
if [ -n "$runpath" ]; then
  [ "$runpath" = '$ORIGIN' ] || problems+=("its search path is $runpath, not \$ORIGIN alone")
elif [ -z "$rpath" ]; then
  problems+=("it has no search path: it needs \$ORIGIN to find Wazuh's libraries beside it")
fi
for folder in "$@"; do
  n=$(strings -a "$LIB" | grep -cF -- "$folder" || true)
  [ "$n" = 0 ] || problems+=("$n of its strings name $folder")
done
for problem in ${problems[@]+"${problems[@]}"}; do printf 'library-paths.sh: %s: %s\n' "$LIB" "$problem" >&2; done
[ ${#problems[@]} -eq 0 ]
