#!/bin/sh
# Runs the benchmark: each measure on this library's Zig API (olm), on its C
# API (olm-c), on libolm 3.2.16 and on vodozemac 0.12.0, for several rounds.
#
#     bench/run.sh [runs] [measure...]
#
# A program that lacks a measure prints `none` and exits 0, and gets no row
# for it, so that its cell in the table is empty: libolm's C API, which
# both C programs run, has none of the measures of vodozemac's parts that
# libolm lacks. vodozemac's measures of version 2 run on its bench-v2,
# built with the feature they need, and the rest on its bench, built
# without it, as matrix-rust-sdk builds vodozemac.
#
# BENCH_FLAGS passes options to the build of this library's programs and
# libolm's, such as `-Dcpu=baseline` for the build a distribution ships;
# vodozemac keeps the native processor that bench/vodozemac/.cargo sets,
# and runs a second time as vodozemac-generic, built for a generic x86-64,
# since its native build stalls in SHA-256 on some processors; the table
# compares our time with the faster of the two.
# It builds every program first, so the rounds time the source as it is.
# Each run of a measure is a pair under `perf stat`: one that only builds
# what the operations need, and one that also runs them, so the difference
# of their user-space instructions over the count is one operation's. The
# measured run prints the time of one operation from its own clock. The
# results go to .verify/bench/<time>/, and the table to standard output.
set -eu
cd "$(dirname "$0")/.."

runs=${1:-7}
[ $# -gt 0 ] && shift
# Each measure with its count of operations, enough for a tenth of a second
# or more on the fastest program; a measure of version 2, ending in -v2,
# takes the count of its measure of version 1. megolm-each-<n> and
# megolm-batch-<n> decrypt n messages in each operation, one by one or in
# one batch call, 2,000 messages in all. megolm-merge merges two copies of
# one session four indices apart. The pickles ending in -json are
# vodozemac's format, and dehydrate and rehydrate a dehydrated device
# (MSC3814). sas is one side of a verification by emoji, pk-encrypt and
# pk-decrypt a room key of key backup, and pk-sign a cross-signing
# signature. ecies-* and hpke-* are the secure channel of a QR login, of
# MSC4108 and MSC4388: -establish opens both ends, and the others send
# m.login.secrets, 370 bytes, one way on an open channel.
all="account:1000 otk50:50 outbound:500 inbound:500 olm-encrypt:10000 olm-decrypt:10000
olm-encrypt-v2:10000 olm-decrypt-v2:10000
megolm-encrypt:2000 megolm-decrypt:2000 megolm-encrypt-v2:2000 megolm-decrypt-v2:2000
megolm-merge:150000 advance-20:20000 advance-24:20000
pickle-session:20000 unpickle-session:20000 pickle-account:2000 unpickle-account:500
pickle-account-json:2000 unpickle-account-json:200
pickle-megolm-outbound-json:20000 unpickle-megolm-outbound-json:10000
pickle-megolm-inbound-json:20000 unpickle-megolm-inbound-json:25000
pickle-session-json:20000 unpickle-session-json:10000
dehydrate:50000 rehydrate:200
megolm-each-1:2000 megolm-batch-1:2000 megolm-each-10:200 megolm-batch-10:200
megolm-each-100:20 megolm-batch-100:20 megolm-each-1000:2 megolm-batch-1000:2
sas:1000 pk-encrypt:2000 pk-decrypt:2000 pk-sign:5000
ecies-establish:1500 ecies-encrypt:200000 ecies-decrypt:200000
hpke-establish:1500 hpke-seal:200000 hpke-open:200000"
if [ $# -gt 0 ]; then
    measures=
    for want in "$@"; do
        for entry in $all; do [ "${entry%%:*}" = "$want" ] && measures="$measures $entry"; done
    done
else
    measures=$all
fi
programs="olm:zig-out/bin/bench-olm olm-c:zig-out/bin/bench-olm-c libolm:zig-out/bin/bench-libolm vodozemac:bench/vodozemac/target/release/bench vodozemac-generic:bench/vodozemac/target/generic/release/bench"

flags=${BENCH_FLAGS:-}
# shellcheck disable=SC2086 # the flags are words
zig build bench-programs $flags

out=.verify/bench/$(date +%Y%m%d-%H%M%S)
mkdir -p "$out"
{
    echo "olm $(git rev-parse --short HEAD)$(git diff --quiet HEAD -- src bench build.zig || echo ' with changes')"
    echo "zig $(zig version)"
    echo "libolm 3.2.16, built by zig c++ -O3"
    echo "vodozemac 0.12.0, $(rustc --version), native and generic x86-64"
    echo "cpu $(sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo | head -1), $(nproc) threads"
    echo "runs $runs"
    echo "build flags: ${flags:-none, so the native processor}"
    echo "uptime before: $(uptime)"
} > "$out/context.txt"

for entry in $programs; do
    printf '%s\t' "${entry%%:*}" >> "$out/memory.tsv"
    "${entry#*:}" memory 1 1 | tr '\n' '\t' >> "$out/memory.tsv"
    echo >> "$out/memory.tsv"
done

instructions() {
    sed -n 's/^\([0-9]*\),.*instructions.*/\1/p' "$1"
}

printf 'round\tmeasure\tprogram\tcount\tsetup_instructions\tinstructions\tns_per_op\n' > "$out/raw.tsv"
round=1
while [ "$round" -le "$runs" ]; do
    for entry in $measures; do
        measure=${entry%%:*}
        count=${entry##*:}
        for program in $programs; do
            name=${program%%:*}
            path=${program#*:}
            case $name:$measure in
            vodozemac*:*-v2) path=$path-v2 ;;
            esac
            perf stat -x, -e instructions:u -o "$out/perf.txt" -- "$path" "$measure" "$count" 0 > "$out/setup.txt"
            # The program lacks the measure.
            if [ "$(cat "$out/setup.txt")" = none ]; then
                continue
            fi
            setup=$(instructions "$out/perf.txt")
            perf stat -x, -e instructions:u -o "$out/perf.txt" -- "$path" "$measure" "$count" 1 > "$out/ns.txt"
            total=$(instructions "$out/perf.txt")
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$round" "$measure" "$name" "$count" "$setup" "$total" "$(cat "$out/ns.txt")" >> "$out/raw.tsv"
        done
    done
    echo "round $round of $runs done" >&2
    round=$((round + 1))
done
rm -f "$out/perf.txt" "$out/ns.txt" "$out/setup.txt"
echo "uptime after: $(uptime)" >> "$out/context.txt"

python3 -I bench/summarize.py "$out" | tee "$out/table.md"
