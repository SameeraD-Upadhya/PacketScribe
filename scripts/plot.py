#!/usr/bin/env python3
"""PacketScribe report visualiser and evidence-based findings generator."""

from __future__ import annotations

import csv
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

FLOWS_REQUIRED = {
    "flow_id",
    "client",
    "server",
    "start_ns",
    "packets",
    "bytes",
    "handshake_rtt_ns",
    "linked_dns_id",
    "dns_delay_ns",
    "first_data_delay_ns",
    "rtt_sample_count",
    "rtt_p50_ns",
    "rtt_p95_ns",
    "rtt_p99_ns",
    "retransmissions",
    "out_of_order",
}
DNS_REQUIRED = {
    "dns_id",
    "time_ns",
    "client",
    "server",
    "name",
    "type",
    "rcode",
    "delay_ns",
    "retries",
    "status",
}
EVENTS_REQUIRED = {"time_ns", "flow_id", "type"}
SUMMARY_REQUIRED = {"metric", "value"}


def _parse_int(val: str) -> Optional[int]:
    val = (val or "").strip()
    if val == "":
        return None
    return int(val)


def _read_csv_checked(path: Path, required_cols: set) -> List[Dict[str, str]]:
    if not path.is_file():
        raise FileNotFoundError(f"missing required report file: {path}")
    with path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames is None:
            raise ValueError(f"empty CSV file: {path}")
        missing = required_cols - set(reader.fieldnames)
        if missing:
            raise ValueError(f"{path} missing columns: {sorted(missing)}")
        return list(reader)


def load_reports(report_dir: Path) -> Dict[str, object]:
    flows = _read_csv_checked(report_dir / "flows.csv", FLOWS_REQUIRED)
    dns = _read_csv_checked(report_dir / "dns.csv", DNS_REQUIRED)
    events = _read_csv_checked(report_dir / "events.csv", EVENTS_REQUIRED)
    summary_rows = _read_csv_checked(report_dir / "summary.csv", SUMMARY_REQUIRED)
    summary = {row["metric"]: row["value"] for row in summary_rows}
    return {
        "flows": flows,
        "dns": dns,
        "events": events,
        "summary": summary,
    }


def main(argv: List[str]) -> int:
    if len(argv) < 2:
        print("Usage: python scripts/plot.py <report_dir>", file=sys.stderr)
        return 1
    report_dir = Path(argv[1])
    try:
        load_reports(report_dir)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
