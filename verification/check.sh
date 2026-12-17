#!/bin/sh
# Tamarin may return success even when it finds a counterexample.
set -eu
cd "$(dirname "$0")"
log=$(mktemp)
trap 'rm -f "$log"' EXIT

verify() {
    theory=$1
    shift
    echo "Checking $theory"
    if ! tamarin-prover --prove --quiet --quit-on-warning --derivcheck-timeout=60 \
        --stop-on-trace=SEQDFS "$@" "$theory.spthy" +RTS -N1 -A16m -RTS >"$log" 2>&1
    then
        tail -n 50 "$log" >&2
        exit 1
    fi
    awk -v theory="$theory" '
        /^summary of summaries:/ { summary = 1 }
        summary && /\(all-traces\)|\(exists-trace\)|DiffLemma:/ {
            print
            checks++
            if (!/: verified /) failed = 1
            if (/DiffLemma:.*Observational_equivalence/) equivalence = 1
        }
        END { exit (!checks || failed || (theory == "privacy" && !equivalence)) }
    ' "$log"
}

verify adp
verify transport
verify probes
verify privacy --diff
