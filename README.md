# PacketScribe

Offline PCAPng analyser written in C11 (streaming reader and protocol decoders), C++17 (flow, TCP metrics, DNS, and CSV export engine), and Python/Matplotlib (charts and evidence-based findings).

## Quick Start (Master Run Scripts)

Use the root runner scripts to build, test, analyse a PCAPng capture, and generate plots/findings in one command. Replace `path\to\your_capture.pcapng` with a real `.pcapng` file (do **not** commit personal captures; `*.pcapng` is git-ignored).

**Windows (PowerShell):**
```powershell
# Build (release) and run all C++ & Python tests
.\run.ps1 -RunTests

# Analyse a real capture and generate plots + findings
.\run.ps1 -InputFile "C:\path\to\your_capture.pcapng" -OutDir reports\run1

# Common optional flags
.\run.ps1 -InputFile "C:\path\to\your_capture.pcapng" -OutDir reports\run1 -Preset debug -SkipBuild -Top 20 -CompareTshark
```

**Linux / macOS (Bash):**
```bash
# Build (release) and run all C++ & Python tests
./run.sh --test

# Analyse a real capture and generate plots + findings
./run.sh --input /path/to/your_capture.pcapng --out reports/run1 --compare-tshark
```

## Build

Requires CMake 3.21+, Ninja, a C11/C++17 compiler (MSVC on Windows or GCC/Clang on Linux/MinGW-w64), and Python 3 with Matplotlib (`scripts/requirements.txt`).

```bash
cmake --preset debug
cmake --build --preset debug
ctest --preset debug
```

For release or sanitiser builds:

```bash
cmake --preset release && cmake --build --preset release && ctest --preset release
cmake --preset asan-ubsan && cmake --build --preset asan-ubsan && ctest --preset asan-ubsan
```

## Usage

```bash
python -m pip install -r scripts/requirements.txt
packetscribe analyze <file.pcapng> --out <dir> [--config config/default.ini] [--flow <id>]
python scripts/plot.py <dir> [--top <N>]
python scripts/compare_tshark.py <file.pcapng> <dir>   # optional, requires tshark on PATH
```

Exit codes:
- `0` success
- `1` usage or configuration error
- `2` unreadable or invalid PCAPng file
- `3` output directory or write failure

## Outputs

- `flows.csv` — per-flow summary (endpoints, start, packets, bytes, handshake RTT, linked DNS ID & delay, first-data delay, RTT sample count, p50/p95/p99, retransmissions, out-of-order)
- `dns.csv` — DNS queries and matched responses (ID, time, endpoints, name, type, rcode, delay, retries, status)
- `events.csv` — lifecycle events (`SYN`, `SYN_ACK`, `ESTABLISHED`, `FIN`, `RST`, `MID_CONNECTION`)
- `summary.csv` — packet, flow, DNS, and skip counts by reason
- `rtt_waterfall.png`, `rtt_percentiles.png`, `retransmissions.png`, `findings.txt`

## Metrics & Limitations

- All timestamps are signed 64-bit nanoseconds honouring `if_tsresol` and `if_tsoffset` per interface and section.
- Unavailable metrics are written as empty CSV fields, never zero.
- **Data RTT is meaningful only for captures taken on the client.**
- Retransmissions use a wraparound-safe 32-bit sequence interval set capped per flow (`max_seq_intervals` in `config/default.ini`).
- Percentiles use nearest-rank p50, p95, p99. Per-flow RTT sample storage is capped by `max_rtt_samples_per_flow`.
- In scope: Ethernet, VLAN/QinQ, IPv4 (including offload zero total length), IPv6 (with extension headers), TCP, UDP, DNS over UDP port 53.
- Counted as skipped/out-of-scope: IPv4/IPv6 fragments, non-Ethernet link types, QUIC (UDP/443), encrypted DNS (port 853), DNS over TCP (TCP/53).
- Excluded: live capture, GUI, TLS decryption.
