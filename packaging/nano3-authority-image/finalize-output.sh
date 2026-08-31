#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: $0 OUTPUT_DIRECTORY" >&2
    exit 2
fi

output=$1
test -d "$output"
temporary=$(mktemp "$output/.SHA256SUMS.XXXXXX")
cleanup() {
    rm -f -- "$temporary"
}
trap cleanup EXIT HUP INT TERM

find "$output" -maxdepth 1 -type f \
    ! -name SHA256SUMS ! -name '.SHA256SUMS.*' -printf '%f\n' \
    | LC_ALL=C sort \
    | while IFS= read -r artifact
      do
          (cd "$output" && sha256sum "$artifact")
      done \
    > "$temporary"
chmod 0444 "$temporary"
mv -f -- "$temporary" "$output/SHA256SUMS"
trap - EXIT HUP INT TERM
