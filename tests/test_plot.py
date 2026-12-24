#!/usr/bin/env python3
"""Unit tests for scripts/plot.py including empty report handling."""

from __future__ import annotations

import csv
import importlib.util
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "plot.py"
SPEC = importlib.util.spec_from_file_location("packetscribe_plot", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
plot_mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(plot_mod)


def _write_csv(path: Path, headers: list, rows: list) -> None:
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(headers)
        writer.writerows(rows)


class PlotTests(unittest.TestCase):
    def test_empty_reports_generate_all_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            _write_csv(d / "flows.csv", sorted(plot_mod.FLOWS_REQUIRED), [])
            _write_csv(d / "dns.csv", sorted(plot_mod.DNS_REQUIRED), [])
            _write_csv(d / "events.csv", sorted(plot_mod.EVENTS_REQUIRED), [])
            _write_csv(d / "summary.csv", ["metric", "value"], [["total_packets", "0"]])

            rc = plot_mod.main(["plot.py", str(d)])
            self.assertEqual(rc, 0)
            for name in ("rtt_waterfall.png", "rtt_percentiles.png", "retransmissions.png", "findings.txt"):
                out = d / name
                self.assertTrue(out.is_file(), f"missing {name}")
                self.assertGreater(out.stat().st_size, 0)

    def test_populated_reports_emit_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            flow_headers = [
                "flow_id", "client", "server", "start_ns", "packets", "bytes",
                "handshake_rtt_ns", "linked_dns_id", "dns_delay_ns", "first_data_delay_ns",
                "rtt_sample_count", "rtt_p50_ns", "rtt_p95_ns", "rtt_p99_ns",
                "retransmissions", "out_of_order",
            ]
            _write_csv(d / "flows.csv", flow_headers, [[
                "1", "10.0.0.1:50000", "198.51.100.10:443", "1000000000", "100", "5000",
                "20000000", "1", "250000000", "30000000",
                "25", "10000000", "40000000", "50000000",
                "5", "2",
            ]])
            dns_headers = [
                "dns_id", "time_ns", "client", "server", "name", "type",
                "rcode", "delay_ns", "retries", "status",
            ]
            _write_csv(d / "dns.csv", dns_headers, [[
                "1", "900000000", "10.0.0.1:51000", "192.0.2.53:53", "svc.example.test", "1",
                "0", "250000000", "0", "answered",
            ]])
            _write_csv(d / "events.csv", ["time_ns", "flow_id", "type"], [["1000000000", "1", "SYN"]])
            _write_csv(d / "summary.csv", ["metric", "value"], [["total_packets", "102"]])

            rc = plot_mod.main(["plot.py", str(d)])
            self.assertEqual(rc, 0)
            text = (d / "findings.txt").read_text(encoding="utf-8")
            self.assertIn("Possible slow DNS resolver", text)
            self.assertIn("Possible packet loss or congestion", text)
            self.assertIn("Possible jitter or queueing delay", text)
            self.assertIn("captures taken on the client", text)


if __name__ == "__main__":
    unittest.main()
