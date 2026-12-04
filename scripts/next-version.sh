#!/usr/bin/env bash
# Prints the next release version, X.Y.Z, for the repository in the current folder.
#
# VERSION holds MAJOR.MINOR and is the only part a person (or a coding agent) edits: raise it when a change adds a feature
# or breaks compatibility. The patch number is never written down in the repository: it is the highest existing tag
# vMAJOR.MINOR.* plus one, or 0 when VERSION has just been raised. Nothing is committed back to main.
#
#   scripts/next-version.sh [path-to-VERSION]
#
# Reads local tags only (the workflow fetches them first). Fails, printing why on stderr, when VERSION is not MAJOR.MINOR or is
# lower than a release that already exists (that would publish an older version as the newest).
set -euo pipefail

die() { echo "next-version: $*" >&2; exit 1; }

file="${1:-VERSION}"
[ -f "$file" ] || die "$file not found"
base="$(tr -d ' \t\r\n' < "$file")"
num='(0|[1-9][0-9]*)'
[[ "$base" =~ ^$num\.$num$ ]] || die "$file must hold MAJOR.MINOR only (for example 0.2), not '$base'"

highest=""     # the highest release tag of any line
patch=-1       # the highest patch released on this MAJOR.MINOR
while IFS= read -r tag; do
  v="${tag#v}"
  [[ "$v" =~ ^$num\.$num\.$num$ ]] || continue
  if [ -z "$highest" ] || [ "$(printf '%s\n%s\n' "$highest" "$v" | sort -V | tail -1)" = "$v" ]; then highest="$v"; fi
  if [ "${v%.*}" = "$base" ] && [ "${v##*.}" -gt "$patch" ]; then patch="${v##*.}"; fi
done < <(git tag -l 'v*')

if [ -n "$highest" ] && [ "$(printf '%s\n%s\n' "${highest%.*}" "$base" | sort -V | tail -1)" != "$base" ]; then
  die "$file says $base but v$highest already exists; raise it, or fix the file"
fi
echo "$base.$((patch + 1))"
