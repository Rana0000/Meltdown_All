#!/bin/bash
# =============================================================================
# hpc_collect.sh -- HPC Data Collection for Meltdown Attack Analysis
# =============================================================================
#
# Implements Adam's experimental protocol:
#   - Runs the attack under perf with varying noise levels
#   - Records hardware performance counters (HPC) to CSV
#   - Repeats REP_COUNT times per noise level for statistical significance
#
# Usage:
#   chmod +x hpc_collect.sh
#   sudo ./hpc_collect.sh <offset>
#
# Example:
#   sudo ./hpc_collect.sh 0xffff966a80000000
#
# Output:
#   results/hpc_noise_<level>_rep_<N>.csv
#   results/hpc_summary.csv
#
# Requirements:
#   sudo apt install linux-perf
#   git clone https://github.com/embench/embench-iot  (for benchmarks)
# =============================================================================

set -e

# =============================================================================
# CONFIGURATION
# =============================================================================

# Physical map offset from kaslr
OFFSET="${1:-0xffff880000000000}"

# Target attack program
TARGET_PROGRAM="taskset 0x1 ./meltdown_all scan ${OFFSET} 1 2"

# HPC events to measure
# Adjust based on your CPU architecture (check: perf list)
EVENTS="cycles,instructions,cache-misses,cache-references,branch-misses,branch-instructions,cpu-clock"

# Noise levels: number of background benchmark processes
# 1 = baseline (no noise), 5, 10, 100 = increasing noise
NOISE_LEVELS=(1 5 10 100)

# Number of repetitions per noise level
REP_COUNT=1000

# Background benchmark to generate noise (from embench-iot)
# Falls back to 'stress' if embench-iot is not available
BENCHMARK_CMD=""
if [ -f "./embench-iot/build/src/md5sum/md5sum" ]; then
    BENCHMARK_CMD="./embench-iot/build/src/md5sum/md5sum"
elif command -v stress &>/dev/null; then
    BENCHMARK_CMD="stress --cpu 1 --timeout 9999"
else
    BENCHMARK_CMD="yes > /dev/null"  # fallback: simple CPU load
fi

# Output directory
OUTDIR="results"
mkdir -p "${OUTDIR}"

# Summary CSV header
SUMMARY="${OUTDIR}/hpc_summary.csv"
echo "noise_level,rep,cycles,instructions,cache_misses,cache_references,branch_misses,branch_instructions,cpu_clock_ms" \
    > "${SUMMARY}"

# =============================================================================
# HELPER FUNCTIONS
# =============================================================================

# Launch N background benchmark processes, return their PIDs
launch_noise() {
    local count=$1
    local pids=()
    for ((i=1; i<=count; i++)); do
        ${BENCHMARK_CMD} &>/dev/null &
        pids+=($!)
    done
    echo "${pids[@]}"
}

# Kill all background noise processes
kill_noise() {
    local pids=("$@")
    for pid in "${pids[@]}"; do
        kill "${pid}" 2>/dev/null || true
    done
    wait 2>/dev/null || true
}

# Parse perf stat output and extract a specific counter value
parse_perf() {
    local perf_out="$1"
    local event="$2"
    echo "${perf_out}" | grep "${event}" | awk '{gsub(/,/,""); print $1}' | head -1
}

# =============================================================================
# MAIN PROTOCOL
# =============================================================================

echo "============================================================"
echo " HPC Data Collection -- Meltdown Attack Analysis"
echo "============================================================"
echo " Offset      : ${OFFSET}"
echo " Target      : ${TARGET_PROGRAM}"
echo " Events      : ${EVENTS}"
echo " Noise levels: ${NOISE_LEVELS[*]}"
echo " Repetitions : ${REP_COUNT}"
echo " Benchmark   : ${BENCHMARK_CMD}"
echo " Output      : ${OUTDIR}/"
echo "============================================================"
echo ""

TOTAL=$((${#NOISE_LEVELS[@]} * REP_COUNT))
DONE=0

for noise_level in "${NOISE_LEVELS[@]}"; do

    echo "[*] Noise level: ${noise_level} background process(es)"
    echo "    Running ${REP_COUNT} repetitions..."

    # Per-noise-level CSV file
    NOISE_CSV="${OUTDIR}/hpc_noise_${noise_level}.csv"
    echo "rep,cycles,instructions,cache_misses,cache_references,branch_misses,branch_instructions,cpu_clock_ms" \
        > "${NOISE_CSV}"

    for ((rep=1; rep<=REP_COUNT; rep++)); do

        # ---------------------------------------------------------------
        # STEP 1: Launch background noise
        # noise_level=1 means baseline (no background processes)
        # ---------------------------------------------------------------
        NOISE_PIDS=()
        if [ "${noise_level}" -gt 1 ]; then
            read -ra NOISE_PIDS <<< "$(launch_noise $((noise_level - 1)))"
        fi

        # ---------------------------------------------------------------
        # STEP 2: Run attack under perf stat
        # perf stat captures HPC counters for the duration of the attack
        # ---------------------------------------------------------------
        PERF_OUT=$(perf stat \
            -e "${EVENTS}" \
            --field-separator=, \
            ${TARGET_PROGRAM} 2>&1 || true)

        # Save raw perf output for this repetition
        RAW_FILE="${OUTDIR}/hpc_noise_${noise_level}_rep_${rep}.txt"
        echo "${PERF_OUT}" > "${RAW_FILE}"

        # ---------------------------------------------------------------
        # STEP 3: Parse HPC values from perf output
        # ---------------------------------------------------------------
        VAL_CYCLES=$(parse_perf "${PERF_OUT}" "cycles")
        VAL_INSTR=$(parse_perf "${PERF_OUT}" "instructions")
        VAL_CMISS=$(parse_perf "${PERF_OUT}" "cache-misses")
        VAL_CREF=$(parse_perf "${PERF_OUT}" "cache-references")
        VAL_BMISS=$(parse_perf "${PERF_OUT}" "branch-misses")
        VAL_BINSTR=$(parse_perf "${PERF_OUT}" "branch-instructions")
        VAL_CLOCK=$(parse_perf "${PERF_OUT}" "cpu-clock")

        # ---------------------------------------------------------------
        # STEP 4: Save to CSV
        # ---------------------------------------------------------------
        echo "${rep},${VAL_CYCLES},${VAL_INSTR},${VAL_CMISS},${VAL_CREF},${VAL_BMISS},${VAL_BINSTR},${VAL_CLOCK}" \
            >> "${NOISE_CSV}"

        # Also append to summary
        echo "${noise_level},${rep},${VAL_CYCLES},${VAL_INSTR},${VAL_CMISS},${VAL_CREF},${VAL_BMISS},${VAL_BINSTR},${VAL_CLOCK}" \
            >> "${SUMMARY}"

        # ---------------------------------------------------------------
        # STEP 5: Kill background noise processes
        # ---------------------------------------------------------------
        if [ ${#NOISE_PIDS[@]} -gt 0 ]; then
            kill_noise "${NOISE_PIDS[@]}"
        fi

        # Progress
        DONE=$((DONE + 1))
        if [ $((rep % 100)) -eq 0 ]; then
            echo "    [${DONE}/${TOTAL}] noise=${noise_level} rep=${rep}"
        fi

    done

    echo "[+] Noise level ${noise_level} done -> ${NOISE_CSV}"
    echo ""

done

echo "============================================================"
echo "[+] Collection complete!"
echo "[+] Raw files : ${OUTDIR}/hpc_noise_<level>_rep_<N>.txt"
echo "[+] Per-level : ${OUTDIR}/hpc_noise_<level>.csv"
echo "[+] Summary   : ${SUMMARY}"
echo "============================================================"
