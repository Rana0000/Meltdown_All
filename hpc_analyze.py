#!/usr/bin/env python3
"""
hpc_analyze.py -- HPC Data Analysis for Meltdown Attack
=========================================================

Reads the CSV files produced by hpc_collect.sh and generates:
  - Mean and standard deviation per noise level
  - Comparison table: attack vs normal behavior
  - Simple anomaly detection based on cache-miss ratio

Usage:
    python3 hpc_analyze.py results/hpc_summary.csv
"""

import sys
import csv
import os
from collections import defaultdict

# =============================================================================
# CONFIGURATION
# =============================================================================

EVENTS = [
    "cycles",
    "instructions",
    "cache_misses",
    "cache_references",
    "branch_misses",
    "branch_instructions",
    "cpu_clock_ms",
]

# =============================================================================
# HELPERS
# =============================================================================

def mean(values):
    v = [float(x) for x in values if x and x != ""]
    return sum(v) / len(v) if v else 0.0

def stdev(values):
    v = [float(x) for x in values if x and x != ""]
    if len(v) < 2:
        return 0.0
    m = mean(v)
    return (sum((x - m) ** 2 for x in v) / (len(v) - 1)) ** 0.5

# =============================================================================
# MAIN
# =============================================================================

def main():
    if len(sys.argv) < 2:
        print(f"Usage: python3 {sys.argv[0]} results/hpc_summary.csv")
        sys.exit(1)

    csv_file = sys.argv[1]
    if not os.path.exists(csv_file):
        print(f"[!] File not found: {csv_file}")
        sys.exit(1)

    # Group rows by noise level
    data = defaultdict(lambda: defaultdict(list))

    with open(csv_file, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            noise = row["noise_level"]
            for event in EVENTS:
                val = row.get(event, "")
                if val and val != "":
                    data[noise][event].append(val)

    print("=" * 70)
    print(" HPC Analysis -- Meltdown Attack")
    print("=" * 70)
    print(f" Source: {csv_file}")
    print(f" Noise levels: {sorted(data.keys(), key=int)}")
    print("=" * 70)
    print()

    # Print stats per noise level
    for noise in sorted(data.keys(), key=int):
        label = "Baseline (no noise)" if noise == "1" else f"Noise level {noise}"
        print(f"[*] {label}")
        print(f"    {'Event':<25} {'Mean':>15} {'StdDev':>15} {'Samples':>8}")
        print(f"    {'-'*63}")
        for event in EVENTS:
            vals = data[noise][event]
            m  = mean(vals)
            sd = stdev(vals)
            n  = len(vals)
            print(f"    {event:<25} {m:>15.2f} {sd:>15.2f} {n:>8}")

        # Cache miss ratio -- key Meltdown indicator
        cmiss = mean(data[noise]["cache_misses"])
        cref  = mean(data[noise]["cache_references"])
        if cref > 0:
            ratio = cmiss / cref * 100
            print(f"\n    Cache miss ratio: {ratio:.2f}%")
            if ratio > 10:
                print("    [!] High cache miss ratio -- possible Meltdown activity")
            else:
                print("    [+] Normal cache miss ratio")
        print()

    # Comparison table across noise levels
    print("=" * 70)
    print(" Comparison: cache-misses across noise levels")
    print("=" * 70)
    print(f"  {'Noise':<10} {'Mean cache-misses':>20} {'StdDev':>15}")
    print(f"  {'-'*45}")
    for noise in sorted(data.keys(), key=int):
        m  = mean(data[noise]["cache_misses"])
        sd = stdev(data[noise]["cache_misses"])
        print(f"  {noise:<10} {m:>20.2f} {sd:>15.2f}")

    print()
    print("[+] Analysis complete.")
    print(f"[+] Results saved to: {os.path.dirname(csv_file)}/")

if __name__ == "__main__":
    main()
