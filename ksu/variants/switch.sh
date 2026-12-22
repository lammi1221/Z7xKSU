#!/bin/sh
# usage: ./variants/switch.sh strict|diag
set -e
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(dirname "$here")
case "${1:-}" in
  strict) src="$here/sucompat_z5_strict.c" ;;
  diag)   src="$here/sucompat_diag.c" ;;
  *) echo "usage: $0 strict|diag" >&2; exit 2 ;;
esac
cp -f "$src" "$root/feature/sucompat.c"
echo "installed $(basename "$src") -> feature/sucompat.c"
