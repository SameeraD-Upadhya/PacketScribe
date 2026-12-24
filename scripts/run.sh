#!/usr/bin/env bash
# Master build, test, analyse, and plot runner for PacketScribe (Linux/macOS).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

INPUT_FILE=""
OUT_DIR="reports/latest"
PRESET="release"
CONFIG="config/default.ini"
FLOW_ID=""
TOP="20"
SKIP_BUILD=0
RUN_TESTS=0
COMPARE_TSHARK=0

usage() {
    cat <<EOF
Usage: ./scripts/run.sh [options]

Options:
  -i, --input <file.pcapng>   Input PCAPng file to analyse
  -o, --out <dir>             Output directory (default: reports/latest)
  -p, --preset <name>         CMake preset: debug|release|asan|asan-ubsan (default: release)
  -c, --config <file>         Config file (default: config/default.ini)
      --flow <id>             Filter output to a single flow ID
      --top <N>               Slowest flows to plot (default: 20)
      --skip-build            Skip CMake configure/build
      --test                  Run CTest and Python plot unit tests
      --compare-tshark        Compare counts against tshark if installed
  -h, --help                  Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -i|--input) INPUT_FILE="$2"; shift 2 ;;
        -o|--out) OUT_DIR="$2"; shift 2 ;;
        -p|--preset) PRESET="$2"; shift 2 ;;
        -c|--config) CONFIG="$2"; shift 2 ;;
        --flow) FLOW_ID="$2"; shift 2 ;;
        --top) TOP="$2"; shift 2 ;;
        --skip-build) SKIP_BUILD=1; shift ;;
        --test) RUN_TESTS=1; shift ;;
        --compare-tshark) COMPARE_TSHARK=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Error: unknown option '$1'" >&2; usage; exit 1 ;;
    esac
done

if [[ "$SKIP_BUILD" -eq 0 ]]; then
    echo "==> Configuring ($PRESET)"
    cmake --preset "$PRESET"
    echo "==> Building ($PRESET)"
    cmake --build --preset "$PRESET"
fi

if [[ "$RUN_TESTS" -eq 1 || -z "$INPUT_FILE" ]]; then
    echo "==> Running C++ tests ($PRESET)"
    ctest --preset "$PRESET" --output-on-failure
    echo "==> Running Python plot tests"
    python3 -m unittest tests/test_plot.py -v
fi

if [[ -z "$INPUT_FILE" ]]; then
    echo "Build and tests complete. Pass --input <capture.pcapng> to analyse a capture."
    exit 0
fi

EXE="$REPO_ROOT/build/$PRESET/packetscribe"
ARGS=(analyze "$INPUT_FILE" --out "$OUT_DIR")
if [[ -n "$CONFIG" && -f "$CONFIG" ]]; then
    ARGS+=(--config "$CONFIG")
fi
if [[ -n "$FLOW_ID" ]]; then
    ARGS+=(--flow "$FLOW_ID")
fi

echo "==> Analysing $INPUT_FILE -> $OUT_DIR"
"$EXE" "${ARGS[@]}"

echo "==> Generating plots and findings (--top $TOP)"
python3 scripts/plot.py "$OUT_DIR" --top "$TOP"

if [[ "$COMPARE_TSHARK" -eq 1 ]]; then
    echo "==> Comparing against tshark"
    python3 scripts/compare_tshark.py "$INPUT_FILE" "$OUT_DIR" || [[ $? -eq 3 ]]
fi

echo "Done. Reports written to: $OUT_DIR"
