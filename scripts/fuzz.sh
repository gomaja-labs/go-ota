#!/usr/bin/env bash
# Run every package's native Go fuzz targets separately.
set -euo pipefail
cd "$(dirname "$0")/.."
duration=${FUZZTIME:-5s}
parallel=${FUZZ_PARALLEL:-4}
packages=$(go list ./...)
count=0
for package in $packages; do
  targets=$(go test -list '^Fuzz' "$package")
  while IFS= read -r name; do
    [[ $name =~ ^Fuzz[[:alnum:]_]+$ ]] || continue
    printf '\n%s %s\n' "$package" "$name"
    go test -count=1 -run '^$' -fuzz "^$name$" -fuzztime "$duration" -parallel "$parallel" "$package"
    count=$((count+1))
  done <<< "$targets"
done
if ((count == 0)); then
  echo "No fuzz targets found" >&2
  exit 1
fi
printf '\n%d fuzz targets passed\n' "$count"
