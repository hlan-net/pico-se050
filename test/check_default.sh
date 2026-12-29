#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# The default build holds verified commands only (CONTRIBUTING.md,
# "Verified and unverified"). Give it what the default build made, a
# library or object files: it fails if they define
#
#  - a function that src/se050_unverified.h declares, or
#  - a command that docs/status.md has as unverified. The transport's
#    functions (se050_t1_...) are not commands and may be: see "Transport"
#    there.
#
#   sh test/check_default.sh build-cmake/libpico_se050.a
#
# With --unverified, give it what a build with SE050_UNVERIFIED made: it
# fails unless they define every function that src/se050_unverified.h
# declares.
#
#   sh test/check_default.sh --unverified build-cmake-unverified/libpico_se050.a
#
# The header may declare nothing, and the table may have no unverified
# command. So that this is not mistaken for a reader that finds nothing,
# both are first read for something that is there: se050_p256.h for its
# functions, the table for its verified commands.
set -eu
mode=default
if [ "$1" = --unverified ]; then mode=unverified; shift; fi
root=$(dirname "$0")/..

defined=$(nm "$@" | sed -n 's/^[0-9a-f]* [A-TV-Z] \(se050_[a-z0-9_]*\)$/\1/p' | sort -u)
for must in se050_select se050_read_object se050_p256_generate se050_p256_generate_with_policy; do
  echo "$defined" | grep -qx "$must" || { echo "check_default: $must is not in $*: is this the library?"; exit 1; }
done

# a header without its comments: every name before a "(" or a "["
declares() {
  header=$1
  awk '{
    line = $0; code = ""
    while (line != "") {
      if (comment) {
        if (!(i = index(line, "*/"))) break
        comment = 0
      } else {
        if (!(i = index(line, "/*"))) { code = code line; break }
        code = code substr(line, 1, i - 1) " "
        comment = 1
      }
      line = substr(line, i + 2)
    }
    print code
  }' "$header" |
    grep -v '^ *#' | grep -oE 'se050_[a-z0-9_]+ *[[(]' | tr -d ' [(' || true
}
# the commands docs/status.md has at a level
at_level() {
  level=$1
  grep -E "\\| *$level *\\|" "$root/docs/status.md" | grep -oE '^\| *`se050_[a-z0-9_]+`' | tr -d '|` ' |
    grep -v '^se050_t1_' || true
}

[ -r "$root/src/se050_unverified.h" ] || { echo "check_default: no src/se050_unverified.h"; exit 1; }
declares "$root/src/se050_p256.h" | grep -qx se050_p256_generate_with_policy ||
  { echo "check_default: found no se050_p256_generate_with_policy in src/se050_p256.h"; exit 1; }
at_level verified | grep -qx se050_select || { echo "check_default: found no verified se050_select in docs/status.md"; exit 1; }
declared=$(declares "$root/src/se050_unverified.h")
listed=$(at_level unverified)

bad=0
if [ "$mode" = unverified ]; then
  for f in $declared; do
    echo "$defined" | grep -qx "$f" || { echo "check_default: $f is declared in src/se050_unverified.h and is not in $*"; bad=1; }
  done
  [ "$bad" = 0 ] || exit 1
  [ -n "$declared" ] || { echo "unverified build: se050_unverified.h declares no command now"; exit 0; }
  echo "unverified build: all $(echo $declared | wc -w | tr -d ' ') functions of se050_unverified.h are in it"
  exit 0
fi
for f in $declared $listed; do
  if echo "$defined" | grep -qx "$f"; then
    echo "check_default: $f is unverified and is in the default build"
    bad=1
  fi
done
[ "$bad" = 0 ] || exit 1
echo "default build: $(echo "$defined" | wc -l | tr -d ' ') se050_ symbols, none of an unverified command"
