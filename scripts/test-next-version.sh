#!/usr/bin/env bash
# Tests scripts/next-version.sh against throw-away repositories. Touches nothing else.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
script="$here/next-version.sh"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
failures=0

run() { # version-file-content tag... -> prints "ok <stdout>" or "fail <stderr>"
  local content="$1"; shift
  local d; d="$(mktemp -d -p "$work")"
  ( cd "$d" && git init -q . && git -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m x \
      && printf '%b' "$content" > VERSION \
      && for t in "$@"; do git tag "$t"; done \
      && out="$(bash "$script" 2>&1)" && echo "ok $out" || echo "fail $out" )
}
expect() { # description expected-prefix actual
  if [[ "$3" == "$2"* ]]; then echo "  ok: $1"; else echo "  FAIL: $1 (wanted '$2', got '$3')"; failures=$((failures + 1)); fi
}

expect "no tags: starts at patch 0"                         "ok 0.1.0"  "$(run '0.1\n')"
expect "next patch after v0.1.0"                            "ok 0.1.1"  "$(run '0.1\n' v0.1.0)"
expect "patches compare as numbers (9 -> 10)"               "ok 0.1.10" "$(run '0.1\n' v0.1.2 v0.1.9)"
expect "raising MINOR resets the patch"                     "ok 0.2.0"  "$(run '0.2\n' v0.1.0 v0.1.7)"
expect "raising MAJOR resets the patch"                     "ok 1.0.0"  "$(run '1.0' v0.9.4)"
expect "tags that are not releases are ignored"             "ok 0.1.3"  "$(run '0.1' v0.1.2 v1 vfoo v0.1.9-rc1 0.1.8 latest)"
expect "CRLF and spaces in VERSION are tolerated"           "ok 0.1.1"  "$(run ' 0.1 \r\n' v0.1.0)"
expect "lowering VERSION below a release is refused"        "fail"      "$(run '0.1\n' v0.2.0)"
expect "VERSION with a patch part is refused"               "fail"      "$(run '0.1.0\n')"
expect "VERSION that is not a number is refused"            "fail"      "$(run 'dev\n')"
expect "empty VERSION is refused"                           "fail"      "$(run '')"
expect "leading zero is refused"                            "fail"      "$(run '0.01\n')"

echo
if [ "$failures" -eq 0 ]; then echo "PASS"; else echo "$failures failed"; fi
[ "$failures" -eq 0 ]
