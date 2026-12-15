"""Prints the tables of a run of bench/run.sh from its directory.

    python3 -I bench/summarize.py .verify/bench/<time>

For each measure and program it gives the median and the range over the
rounds of the instructions of one operation and its time, and beside them
how ours compares with vodozemac: in instructions with its native build,
and in time with the faster of its native and generic builds, since the
native one stalls in SHA-256 on some processors. The measures that decrypt several
messages in each operation, megolm-each-<n> and megolm-batch-<n>, go in
tables of their own, per message. Then the memory a session keeps.

A program that lacks a measure, such as libolm and our C API for the
parts of vodozemac that libolm lacks, prints `none` for it, and run.sh
records no row; its cell, and the ratio when ours or vodozemac's is
missing, show "—".
"""

import csv
import re
import statistics
import sys
from pathlib import Path

MANY = re.compile(r"^megolm-(each|batch)-(\d+)$")

PROGRAMS = ["olm", "olm-c", "libolm", "vodozemac", "vodozemac-generic"]
TITLES = {
    "olm": "ours, Zig",
    "olm-c": "ours, C API",
    "libolm": "libolm 3.2.16",
    "vodozemac": "vodozemac 0.12.0",
    "vodozemac-generic": "vodozemac 0.12.0, generic x86-64",
}


def instructions(value):
    return f"{value:,.0f}"


def microseconds(ns):
    us = ns / 1000
    return f"{us:.2f}" if us < 10 else f"{us:.1f}"


def cell(values, show):
    lo, mid, hi = min(values), statistics.median(values), max(values)
    return f"{show(mid)} ({show(lo)}–{show(hi)})"


def table(measures, results, key, show, unit):
    print(f"| {unit} | " + " | ".join(TITLES[p] for p in PROGRAMS) + " | ours ÷ vodozemac |")
    print("|---" * (len(PROGRAMS) + 2) + "|")
    for measure in measures:
        row = []
        for program in PROGRAMS:
            values = [r[key] for r in results.get((measure, program), [])]
            row.append(cell(values, show) if values else "—")
        ours = [r[key] for r in results.get((measure, "olm"), [])]
        # Time goes against the faster of vodozemac's builds, since its
        # native build stalls in SHA-256 on some processors; instructions
        # against its native build alone.
        builds = ["vodozemac", "vodozemac-generic"] if key == "ns" else ["vodozemac"]
        theirs = [[r[key] for r in results.get((measure, b), [])] for b in builds]
        best = min((statistics.median(values) for values in theirs if values), default=None)
        ratio = f"{statistics.median(ours) / best:.2f}" if ours and best else "—"
        print(f"| {measure} | " + " | ".join(row) + f" | {ratio} |")
    print()


def main():
    run = Path(sys.argv[1])
    print("```")
    print((run / "context.txt").read_text().rstrip())
    print("```")
    print()

    results = {}
    measures = []
    rounds = set()
    with open(run / "raw.tsv", newline="") as f:
        for row in csv.DictReader(f, delimiter="\t"):
            count = int(row["count"])
            many = MANY.match(row["measure"])
            if many:
                count *= int(many.group(2))
            key = (row["measure"], row["program"])
            if row["measure"] not in measures:
                measures.append(row["measure"])
            rounds.add(row["round"])
            results.setdefault(key, []).append(
                {
                    "instructions": (int(row["instructions"]) - int(row["setup_instructions"])) / count,
                    "ns": float(row["ns_per_op"]) * int(row["count"]) / count,
                }
            )

    print(f"Median (min–max) of {len(rounds)} runs. Instructions are user-space, by `perf stat`.")
    print("The ratio of instructions is against vodozemac's native build, and the ratio of time against")
    print("the faster of its native and generic builds for each measure.")
    print()
    single = [m for m in measures if not MANY.match(m)]
    many = [m for m in measures if MANY.match(m)]
    if single:
        table(single, results, "instructions", instructions, "instructions per operation")
        table(single, results, "ns", microseconds, "µs per operation")
    if many:
        print("Megolm decryption of n messages of one session, one by one (each) or in one batch call (batch).")
        print("libolm and vodozemac have no batch call, so their batch rows are n calls one by one.")
        print()
        table(many, results, "instructions", instructions, "instructions per message")
        table(many, results, "ns", microseconds, "µs per message")

    print("| bytes a session keeps | established | five chains of skipped keys |")
    print("|---|---|---|")
    for line in (run / "memory.tsv").read_text().splitlines():
        fields = line.rstrip("\t").split("\t")
        sizes = dict(field.split(" ") for field in fields[1:])
        print(f"| {TITLES[fields[0]]} | {sizes['established']} | {sizes['full']} |")


main()
