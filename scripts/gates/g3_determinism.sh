#!/usr/bin/env bash
# Example: --command '"$REPO_ROOT/tool" -o "$ARTIFACT"' --artifact out/code.aot
# Custom commands run in separate empty directories. ARTIFACT is an absolute
# path inside OUT_DIR; the --artifact argument must be relative to that directory.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
export REPO_ROOT=$PWD
usage() {
    echo 'Usage: g3_determinism.sh [--command CMD --artifact RELATIVE_PATH]' >&2
    exit 2
}
cmd='' artifact='' custom=$#
while (( $# )); do
    (( $# >= 2 )) || usage
    case $1 in
        --command) cmd=$2 ;;
        --artifact) artifact=$2 ;;
        *) usage ;;
    esac
    shift 2
done
if (( custom )); then
    [[ -n $cmd && -n $artifact && $artifact != /* && /$artifact/ != */../* ]] || usage
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
for run in 1 2; do
    dir="$work/$run"
    mkdir "$dir"
    if (( custom )); then
        (
            cd "$dir"
            export OUT_DIR=$PWD ARTIFACT="$PWD/$artifact"
            mkdir -p -- "$(dirname "$ARTIFACT")"
            bash -euo pipefail -c "$cmd"
            if [[ ! -f $ARTIFACT || -L $ARTIFACT ]]; then
                echo "FAIL missing regular artifact: $ARTIFACT" >&2
                exit 1
            fi
        )
    else
        cargo run --quiet -p cli -- --abi-check > "$dir/abi-check"
        cargo run --quiet -p cli -- --version > "$dir/version"
    fi
done
compare() {
    local first second
    first=$(sha256sum < "$work/1/$1")
    second=$(sha256sum < "$work/2/$1")
    if [[ $first != "$second" ]]; then
        echo "FAIL $1: SHA-256 ${first%% *} != ${second%% *}" >&2
        exit 1
    fi
    echo "PASS $1: SHA-256 ${first%% *} (2 runs)"
}
if (( custom )); then
    compare "$artifact"
else
    compare abi-check
    compare version
fi
