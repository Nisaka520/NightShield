#!/usr/bin/env bash
# Run from the checkout. Never use a system temporary directory for fixtures.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
source_dir="$PWD/recovery-c"
mkdir -p "$PWD/target"
base="$PWD/target"
case_dir=$(mktemp -d "$base/posix.XXXXXXXX")
cleanup() {
    cd "$base"
    if [[ "$case_dir" == "$base"/posix.???????? && ! -L "$case_dir" ]]; then
        rm -rf -- "$case_dir"
    fi
}
trap cleanup EXIT
cd "$case_dir"
flags=(-std=c99 -O2 -Wall -Wextra -Werror)
if [[ $(uname -s) == Darwin ]]; then
    cc=clang
    flags+=(-Wno-sign-compare) # macOS dev_t is signed, unlike the stored uint64_t.
    for lib in argon2 libsodium; do
        prefix=$(brew --prefix "$lib")
        flags+=("-I$prefix/include" "-L$prefix/lib")
    done
else
    cc=gcc
fi
"$cc" "${flags[@]}" "$source_dir/uv_recover.c" -largon2 -lsodium -o uv_recover
"$cc" "${flags[@]}" "$source_dir/tests/vectors.c" -largon2 -lsodium -o vectors
if [[ $(uname -s) == Darwin ]]; then
    clang -std=c99 -O2 -Wall -Wextra -Werror "$source_dir/tests/posix_console.c" -o driver
else
    gcc -std=c99 -O2 -Wall -Wextra -Werror "$source_dir/tests/posix_console.c" -lutil -o driver
fi
test -s uv_recover
shasum -a 256 uv_recover
./vectors
shasum -a 256 ./*.vault ./*.uvenc ./*.bin > inputs.sha256
./driver ./uv_recover view history.vault
./driver ./uv_recover verify dual.vault --keyfile factor.bin
./driver ./uv_recover verify tree.uvenc --keyfile factor.bin
./driver ./uv_recover extract tree.uvenc restored --keyfile factor.bin
python -I -B - <<'PY'
from pathlib import Path
root = Path("restored/资料")
content = root.joinpath("a.bin").read_bytes()
if content != (bytes(range(251)) * 4200)[:2**20+1] or list((root/"空").iterdir()):
    raise SystemExit("Archive output differs")
PY
for item in escape.bin device.bin case.bin badseed.vault; do
    rc=0
    ./driver ./uv_recover verify "$item" || rc=$?
    test "$rc" = 1
done
shasum -a 256 -c inputs.sha256
