#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Publishes busbar-semconv, our own semantic-convention registry (origin ours), as the GitLab generic
# package busbar-semconv/<version> of this project: exactly the files busbar-semconv.pin names, byte for
# byte from registry/, at the version it names. The gating Weaver run (rig.rs) resolves the registry by
# that version and those sha256s, never from the working tree.
#
# For this repository's CI on qa/main (a protected-branch job; it needs no build). Publishing is
# idempotent and immutable: a file already published with the pinned digest is left alone; one
# published with any other digest fails the job (a changed registry is a new version, never a
# republication). Every source file must match its pin first.
#
#   CI_API_V4_URL, CI_PROJECT_ID, CI_JOB_TOKEN   GitLab's own job variables
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PIN="$HERE/busbar-semconv.pin"
: "${CI_API_V4_URL:?}" "${CI_PROJECT_ID:?}" "${CI_JOB_TOKEN:?}"

say() { printf 'busbar-semconv: %s\n' "$*" >&2; }
sha() { sha256sum "$1" | cut -d' ' -f1; }

version="$(awk -F '\t' '$1 == "version" { print $2 }' "$PIN")"
case "$version" in '' | *[!0-9.]* | .* | *. | *..*) say "the pin names no x.y.z version"; exit 1 ;; esac
grep -qx "schema_url: https://forge.example/schemas/busbar-semconv/$version" "$HERE/registry/manifest.yaml" \
  || { say "registry/manifest.yaml does not state version $version"; exit 1; }

rows="$(awk -F '\t' '!/^#/ && NF == 2 && $1 != "version" { print $1 "\t" $2 }' "$PIN")"
[ -n "$rows" ] || { say "the pin names no file"; exit 1; }
while IFS=$'\t' read -r name want; do
  case "$name" in '' | .* | */*) say "bad file name in the pin: $name"; exit 1 ;; esac
  [ -f "$HERE/registry/$name" ] && [ ! -L "$HERE/registry/$name" ] \
    || { say "registry/$name is not a regular file"; exit 1; }
  got="$(sha "$HERE/registry/$name")"
  [ "$got" = "$want" ] || { say "registry/$name is $got, the pin says $want: bump the version"; exit 1; }
done <<<"$rows"

H="$(mktemp)"
D="$(mktemp -d)"
trap 'rm -rf "$H" "$D"' EXIT
chmod 600 "$H"
printf 'JOB-TOKEN: %s\n' "$CI_JOB_TOKEN" > "$H"
base="$CI_API_V4_URL/projects/$CI_PROJECT_ID/packages/generic/busbar-semconv/$version"

while IFS=$'\t' read -r name want; do
  code="$(curl -sS -H "@$H" -o "$D/$name" -w '%{http_code}' "$base/$name")" || code="${code:-000}"
  case "$code" in
    200)
      got="$(sha "$D/$name")"
      [ "$got" = "$want" ] \
        || { say "$version/$name is already published as $got, not $want: never republished"; exit 1; }
      say "$version/$name already published ($want)"
      ;;
    404)
      curl -sS --fail -H "@$H" --upload-file "$HERE/registry/$name" "$base/$name" > "$D/upload-$name.json"
      curl -sS --fail -H "@$H" -o "$D/check-$name" "$base/$name"
      got="$(sha "$D/check-$name")"
      [ "$got" = "$want" ] || { say "$version/$name read back as $got, not $want"; exit 1; }
      say "published $version/$name ($want)"
      ;;
    *) say "reading $version/$name answered HTTP $code"; exit 1 ;;
  esac
done <<<"$rows"
say "busbar-semconv $version published: $base"
