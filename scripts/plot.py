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


def _ns_to_ms(val: Optional[int]) -> float:
    return (val / 1_000_000.0) if val is not None else 0.0


def plot_waterfall(flows: List[Dict[str, str]], out_path: Path, max_flows: int = 20) -> None:
    def total_delay(row: Dict[str, str]) -> int:
        return (
            (_parse_int(row["dns_delay_ns"]) or 0)
            + (_parse_int(row["handshake_rtt_ns"]) or 0)
            + (_parse_int(row["first_data_delay_ns"]) or 0)
        )

    ranked = sorted(flows, key=total_delay, reverse=True)[:max_flows]
    fig, ax = plt.subplots(figsize=(10, max(4, 0.45 * max(1, len(ranked)))))
    if not ranked:
        ax.text(0.5, 0.5, "No flow data available", ha="center", va="center", transform=ax.transAxes)
        ax.set_axis_off()
    else:
        labels = [f"Flow {r['flow_id']} ({r['server']})" for r in ranked]
        dns_ms = [_ns_to_ms(_parse_int(r["dns_delay_ns"])) for r in ranked]
        hs_ms = [_ns_to_ms(_parse_int(r["handshake_rtt_ns"])) for r in ranked]
        fd_ms = [_ns_to_ms(_parse_int(r["first_data_delay_ns"])) for r in ranked]
        y = list(range(len(ranked)))

        ax.barh(y, dns_ms, label="DNS delay (ms)", color="#4C78A8")
        ax.barh(y, hs_ms, left=dns_ms, label="Handshake RTT (ms)", color="#F58518")
        left_fd = [d + h for d, h in zip(dns_ms, hs_ms)]
        ax.barh(y, fd_ms, left=left_fd, label="First-data delay (ms)", color="#54A24B")
        ax.set_yticks(y)
        ax.set_yticklabels(labels, fontsize=8)
        ax.invert_yaxis()
        ax.set_xlabel("Delay (ms)")
        ax.legend(loc="best", fontsize=8)
    ax.set_title("PacketScribe Latency Waterfall (client-side capture required for Data RTT)")
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def plot_rtt_percentiles(flows: List[Dict[str, str]], out_path: Path, max_flows: int = 20) -> None:
    with_rtt = [r for r in flows if _parse_int(r["rtt_p50_ns"]) is not None]
    ranked = sorted(with_rtt, key=lambda r: _parse_int(r["rtt_p95_ns"]) or 0, reverse=True)[:max_flows]
    fig, ax = plt.subplots(figsize=(10, max(4, 0.45 * max(1, len(ranked)))))
    if not ranked:
        ax.text(0.5, 0.5, "No data RTT samples available", ha="center", va="center", transform=ax.transAxes)
        ax.set_axis_off()
    else:
        labels = [f"Flow {r['flow_id']} (n={r['rtt_sample_count']})" for r in ranked]
        y = list(range(len(ranked)))
        h = 0.25
        p50 = [_ns_to_ms(_parse_int(r["rtt_p50_ns"])) for r in ranked]
        p95 = [_ns_to_ms(_parse_int(r["rtt_p95_ns"])) for r in ranked]
        p99 = [_ns_to_ms(_parse_int(r["rtt_p99_ns"])) for r in ranked]

        ax.barh([i - h for i in y], p50, height=h, label="p50 (ms)", color="#4C78A8")
        ax.barh(y, p95, height=h, label="p95 (ms)", color="#F58518")
        ax.barh([i + h for i in y], p99, height=h, label="p99 (ms)", color="#E45756")
        ax.set_yticks(y)
        ax.set_yticklabels(labels, fontsize=8)
        ax.invert_yaxis()
        ax.set_xlabel("Data RTT (ms)")
        ax.legend(loc="best", fontsize=8)
    ax.set_title("PacketScribe Data RTT Percentiles (meaningful only on client-side captures)")
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def plot_retransmissions(flows: List[Dict[str, str]], out_path: Path, max_flows: int = 20) -> None:
    with_issues = [
        r for r in flows
        if (_parse_int(r["retransmissions"]) or 0) > 0 or (_parse_int(r["out_of_order"]) or 0) > 0
    ]
    fig, ax = plt.subplots(figsize=(10, 4.5))
    if not with_issues:
        ax.text(0.5, 0.5, "No retransmissions or out-of-order segments detected",
                ha="center", va="center", transform=ax.transAxes)
        ax.set_axis_off()
    else:
        t0 = min(_parse_int(r["start_ns"]) or 0 for r in with_issues)
        ranked = sorted(with_issues, key=lambda r: _parse_int(r["start_ns"]) or 0)[:max_flows]
        times_s = [((_parse_int(r["start_ns"]) or 0) - t0) / 1_000_000_000.0 for r in ranked]
        rtx = [_parse_int(r["retransmissions"]) or 0 for r in ranked]
        ooo = [_parse_int(r["out_of_order"]) or 0 for r in ranked]

        ax.bar(times_s, rtx, width=0.05, label="Retransmissions", color="#E45756", alpha=0.85)
        ax.scatter(times_s, ooo, label="Out-of-order", color="#4C78A8", zorder=3)
        ax.set_xlabel("Relative flow start time (s)")
        ax.set_ylabel("Segment count")
        ax.legend(loc="best", fontsize=8)
    ax.set_title("PacketScribe Retransmission & Out-of-Order Timeline")
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def generate_findings(
    flows: List[Dict[str, str]],
    dns_rows: List[Dict[str, str]],
    dns_slow_ms: float = 200.0,
    rtx_pct_threshold: float = 2.0,
    p95_p50_ratio: float = 3.0,
    min_rtt_samples: int = 20,
) -> List[str]:
    lines: List[str] = [
        "PacketScribe Findings",
        "Note: Data RTT metrics are meaningful only for captures taken on the client.",
        "",
    ]
    found_any = False

    for d in dns_rows:
        delay_ns = _parse_int(d["delay_ns"])
        if d["status"] == "unanswered":
            found_any = True
            lines.append(
                f"- Possible DNS outage or packet loss for '{d['name']}' (dns_id={d['dns_id']}): "
                f"unanswered after {d['retries']} retries."
            )
        elif delay_ns is not None and (delay_ns / 1_000_000.0) > dns_slow_ms:
            found_any = True
            lines.append(
                f"- Possible slow DNS resolver for '{d['name']}' (dns_id={d['dns_id']}): "
                f"delay {delay_ns / 1_000_000.0:.2f} ms exceeds {dns_slow_ms:.1f} ms threshold."
            )

    for f in flows:
        pkts = _parse_int(f["packets"]) or 0
        rtx = _parse_int(f["retransmissions"]) or 0
        if pkts > 0 and (100.0 * rtx / pkts) > rtx_pct_threshold:
            found_any = True
            lines.append(
                f"- Possible packet loss or congestion on flow {f['flow_id']} ({f['client']} -> {f['server']}): "
                f"{rtx}/{pkts} packets ({100.0 * rtx / pkts:.2f}%) retransmitted (threshold {rtx_pct_threshold:.1f}%)."
            )

        samples = _parse_int(f["rtt_sample_count"]) or 0
        p50 = _parse_int(f["rtt_p50_ns"])
        p95 = _parse_int(f["rtt_p95_ns"])
        if samples >= min_rtt_samples and p50 is not None and p95 is not None and p50 > 0:
            ratio = p95 / p50
            if ratio > p95_p50_ratio:
                found_any = True
                lines.append(
                    f"- Possible jitter or queueing delay on flow {f['flow_id']} ({f['client']} -> {f['server']}): "
                    f"p95 {p95 / 1_000_000.0:.2f} ms is {ratio:.2f}x p50 {p50 / 1_000_000.0:.2f} ms "
                    f"across {samples} samples."
                )

    if not found_any:
        lines.append("- No latency or loss findings exceeded configured thresholds.")
    return lines


def write_findings(lines: List[str], out_path: Path) -> None:
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: List[str]) -> int:
    if len(argv) < 2:
        print("Usage: python scripts/plot.py <report_dir> [--top <N>]", file=sys.stderr)
        return 1
    report_dir = Path(argv[1])
    top_n = 20
    if len(argv) >= 4 and argv[2] == "--top":
        try:
            top_n = int(argv[3])
            if top_n < 1:
                raise ValueError("top must be >= 1")
        except ValueError as exc:
            print(f"Error: invalid --top value: {exc}", file=sys.stderr)
            return 1
    try:
        data = load_reports(report_dir)
        plot_waterfall(data["flows"], report_dir / "rtt_waterfall.png", max_flows=top_n)
        plot_rtt_percentiles(data["flows"], report_dir / "rtt_percentiles.png", max_flows=top_n)
        plot_retransmissions(data["flows"], report_dir / "retransmissions.png", max_flows=top_n)
        findings = generate_findings(data["flows"], data["dns"])
        write_findings(findings, report_dir / "findings.txt")
        for line in findings:
            print(line)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
