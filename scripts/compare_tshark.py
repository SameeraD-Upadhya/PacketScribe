#!/usr/bin/env python3
"""Compare PacketScribe CSV output against tshark for a given PCAPng file."""

from __future__ import annotations

import csv
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict


def load_summary(report_dir: Path) -> Dict[str, int]:
    out: Dict[str, int] = {}
    with (report_dir / "summary.csv").open("r", encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            out[row["metric"]] = int(row["value"])
    return out


def sum_flow_retransmits(report_dir: Path) -> int:
    total = 0
    with (report_dir / "flows.csv").open("r", encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            total += int(row["retransmissions"])
    return total


def tshark_count(tshark: str, pcap: Path, display_filter: str) -> int:
    cmd = [tshark, "-r", str(pcap), "-T", "fields", "-e", "frame.number"]
    if display_filter:
        cmd.extend(["-Y", display_filter])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return sum(1 for line in proc.stdout.splitlines() if line.strip())


def main(argv: list) -> int:
    if len(argv) != 3:
        print("Usage: python scripts/compare_tshark.py <file.pcapng> <report_dir>", file=sys.stderr)
        return 1

    tshark = shutil.which("tshark")
    if not tshark:
        print("tshark is not installed on PATH; comparison skipped (not done).", file=sys.stderr)
        return 3

    pcap = Path(argv[1])
    report_dir = Path(argv[2])
    if not pcap.is_file() or not (report_dir / "summary.csv").is_file():
        print("Error: PCAPng file or PacketScribe summary.csv not found.", file=sys.stderr)
        return 2

    ps = load_summary(report_dir)
    ps_rtx = sum_flow_retransmits(report_dir)

    ts_total = tshark_count(tshark, pcap, "")
    ts_dns_q = tshark_count(tshark, pcap, "dns && dns.flags.response == 0")
    ts_rtx = tshark_count(tshark, pcap, "tcp.analysis.retransmission")

    print(f"Packets:         PacketScribe={ps.get('total_packets', 0)}  tshark={ts_total}")
    print(f"DNS queries:     PacketScribe={ps.get('total_dns_records', 0)}  tshark={ts_dns_q}")
    print(f"Retransmissions: PacketScribe={ps_rtx}  tshark={ts_rtx}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
