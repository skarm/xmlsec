#!/usr/bin/env bash
set -euo pipefail

go_bin=${GO:-go}
reports=$(mktemp -d)
trap 'rm -rf "$reports"' EXIT

run() {
    local log=$1
    shift
    if ! "$go_bin" test -json "$@" > "$log" 2>&1; then
        cat "$log"
        return 1
    fi
    if [[ ${XMLSEC_REQUIRE_INTEROP:-} == 1 ]]; then
        if ! "$go_bin" run ./tests/cmd/dev interop-check "$log"; then
            cat "$log"
            return 1
        fi
    else
        cat "$log"
    fi
}

mode=${XMLSEC_INTEROP_MODE:-all}
case "$mode" in all|transforms|native) ;; *) printf 'XMLSEC_INTEROP_MODE must be all, transforms or native\n' >&2; exit 1 ;; esac

parts=${XMLSEC_INTEROP_TRANSFORM_PARTS:-1}
part=${XMLSEC_INTEROP_TRANSFORM_PART:-1}
case "$parts:$part" in [1-8]:[1-8]) ;; *) printf 'Transform part and part count must be 1..8\n' >&2; exit 1 ;; esac
if ((part > parts)) || [[ $parts != 1 && $mode != transforms ]]; then
    printf 'Transform partitions require transforms mode and a part within the part count\n' >&2
    exit 1
fi

# Ask Go which tests are added by the build tag. Package-local tests do
# not register the -suite and -xmlsec1 flags of ./tests/interop.
tagged_tests() {
    local pkg=$1
    if [[ ${2:-existing} == new ]]; then
        : > "$reports/default"
    else
        "$go_bin" test -list '^Test' "$pkg" > "$reports/default"
    fi
    "$go_bin" test -tags=interop -list '^Test' "$pkg" > "$reports/tagged"
    awk '/^Test[[:alnum:]_]*$/ { if (FILENAME == ARGV[1]) seen[$0]=1; else if (!seen[$0]) print }' "$reports/default" "$reports/tagged"
}

run_native() {
    local pkg names module status
    # Compare package test files first, so unrelated packages need no test binary.
    local format='{{.ImportPath}} {{.TestGoFiles}} {{.XTestGoFiles}}'
    "$go_bin" list -f "$format" ./... > "$reports/base-packages"
    "$go_bin" list -tags=interop -f "$format" ./... > "$reports/tagged-packages"
    awk 'FILENAME == ARGV[1] {base[$1]=$0; next}
         $0 != base[$1] {print $1, (base[$1] == "" ? "new" : "existing")}' \
        "$reports/base-packages" "$reports/tagged-packages" > "$reports/packages"
    module=$("$go_bin" list -m -f '{{.Path}}')
    while read -r pkg status; do
        case "$pkg" in "$module/tests/interop"|"$module/transform") continue ;; esac
        tagged_tests "$pkg" "$status" > "$reports/names"
        names=$(paste -sd '|' "$reports/names")
        [[ -n $names ]] || continue
        run "$reports/${pkg//\//-}.jsonl" -tags=interop -count=1 -timeout=25m "$pkg" "-run=^($names)$"
    done < "$reports/packages"

    # The parent test runs this helper in both subprocess roles. Running it
    # directly would skip and fail the required zero-skip gate.
    run "$reports/interop.jsonl" -tags=interop -count=1 -timeout=25m ./tests/interop -skip='^TestLineProcessDiagnosticsProcess$' -args "$@"
}

if [[ $mode == native ]]; then
    run_native "$@"
    exit
fi

shards=${XMLSEC_INTEROP_SHARDS:-1}
case "$shards" in [1-8]) ;; *) printf 'XMLSEC_INTEROP_SHARDS must be 1..8\n' >&2; exit 1 ;; esac
parallel=${XMLSEC_INTEROP_PARALLEL:-1}
case "$parallel" in [1-8]) ;; *) printf 'XMLSEC_INTEROP_PARALLEL must be 1..8\n' >&2; exit 1 ;; esac
tagged_tests ./transform > "$reports/transform-names"
index=0
selected=0
while IFS= read -r name; do
    if ((index % parts + 1 == part)); then
        printf '%s\n' "$name" >> "$reports/transform-tests"
        selected=$((selected + 1))
    fi
    index=$((index + 1))
done < "$reports/transform-names"
[[ $selected -gt 0 ]] || { printf 'no transform comparisons selected\n' >&2; exit 1; }
printf 'Transform part %d/%d: %d of %d comparisons with %d workers and %d parallel subtests each\n' "$part" "$parts" "$selected" "$index" "$shards" "$parallel"

run_transform() {
    local name failed=0
    while IFS= read -r name; do
        # Claim the next test atomically. Workers take more work as they finish,
        # so large test tables cannot leave other workers idle for a whole shard.
        mkdir "$reports/claim-$name" 2>/dev/null || continue
        # Bound each comparison, rather than the accumulated time of unrelated
        # comparisons. Each invocation also has its own complete JSON stream.
        run "$reports/$name.jsonl" -tags=interop -count=1 -timeout=45m "-parallel=$parallel" ./transform "-run=^${name}$" || failed=1
    done < "$reports/transform-tests"
    return "$failed"
}

pids=()
for ((slot=0; slot<shards; slot++)); do
    run_transform &
    pids+=("$!")
done
failed=0
for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
[[ $failed == 0 ]] || exit 1
if [[ $mode == all ]]; then
    run_native "$@"
fi
