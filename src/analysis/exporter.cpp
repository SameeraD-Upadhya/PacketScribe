#include "packetscribe/exporter.hpp"
#include "packetscribe/csv_writer.hpp"

namespace packetscribe {

bool export_flows_csv(const std::string& path, const std::vector<FlowSummary>& flows) {
    CsvWriter csv(path);
    if (!csv.is_open()) {
        return false;
    }
    csv.write_row({
        "flow_id", "client", "server", "start_ns", "packets", "bytes",
        "handshake_rtt_ns", "linked_dns_id", "dns_delay_ns", "first_data_delay_ns",
        "rtt_sample_count", "rtt_p50_ns", "rtt_p95_ns", "rtt_p99_ns",
        "retransmissions", "out_of_order"
    });
    for (const auto& f : flows) {
        const std::string client = f.client_dir == ClientDir::Unknown ? f.key.ep_a.format() : f.client_endpoint().format();
        const std::string server = f.client_dir == ClientDir::Unknown ? f.key.ep_b.format() : f.server_endpoint().format();
        const bool has_first_data_delay = f.has_first_data && f.first_data_ns >= f.start_ns;
        const int64_t first_data_delay = has_first_data_delay ? (f.first_data_ns - f.start_ns) : 0;

        csv.write_row({
            std::to_string(f.flow_id),
            client,
            server,
            std::to_string(f.start_ns),
            std::to_string(f.packets),
            std::to_string(f.bytes),
            CsvWriter::opt_i64(f.has_handshake_rtt, f.handshake_rtt_ns),
            CsvWriter::opt_u64(f.has_linked_dns, f.linked_dns_id),
            CsvWriter::opt_i64(f.has_linked_dns_delay, f.linked_dns_delay_ns),
            CsvWriter::opt_i64(has_first_data_delay, first_data_delay),
            std::to_string(f.rtt_sample_count),
            CsvWriter::opt_i64(f.has_percentiles, f.rtt_p50_ns),
            CsvWriter::opt_i64(f.has_percentiles, f.rtt_p95_ns),
            CsvWriter::opt_i64(f.has_percentiles, f.rtt_p99_ns),
            std::to_string(f.retransmissions),
            std::to_string(f.out_of_order)
        });
    }
    return csv.good();
}

bool export_dns_csv(const std::string& path, const std::vector<DnsRecord>& records) {
    CsvWriter csv(path);
    if (!csv.is_open()) {
        return false;
    }
    csv.write_row({
        "dns_id", "time_ns", "client", "server", "name", "type",
        "rcode", "delay_ns", "retries", "status"
    });
    for (const auto& r : records) {
        csv.write_row({
            std::to_string(r.record_id),
            std::to_string(r.query_time_ns),
            r.client.format(),
            r.server.format(),
            r.qname,
            std::to_string(r.qtype),
            r.answered ? std::to_string(r.rcode) : "",
            CsvWriter::opt_i64(r.has_delay, r.delay_ns),
            std::to_string(r.retries),
            r.status
        });
    }
    return csv.good();
}

bool export_events_csv(const std::string& path, const std::vector<FlowEvent>& events) {
    CsvWriter csv(path);
    if (!csv.is_open()) {
        return false;
    }
    csv.write_row({"time_ns", "flow_id", "type"});
    for (const auto& ev : events) {
        csv.write_row({
            std::to_string(ev.timestamp_ns),
            std::to_string(ev.flow_id),
            ev.type
        });
    }
    return csv.good();
}

bool export_summary_csv(const std::string& path, const ps_stream_stats& stats,
                        uint64_t total_flows, uint64_t total_dns_records) {
    CsvWriter csv(path);
    if (!csv.is_open()) {
        return false;
    }
    csv.write_row({"metric", "value"});
    csv.write_row({"total_packets", std::to_string(stats.total_packets)});
    csv.write_row({"decoded_tcp", std::to_string(stats.decoded_tcp)});
    csv.write_row({"decoded_udp_dns", std::to_string(stats.decoded_udp_dns)});
    csv.write_row({"total_flows", std::to_string(total_flows)});
    csv.write_row({"total_dns_records", std::to_string(total_dns_records)});
    csv.write_row({"skipped_total", std::to_string(stats.skipped_total)});
    for (int i = 1; i < PS_SKIP_COUNT; ++i) {
        if (stats.skip_counts[i] > 0u) {
            csv.write_row({
                std::string("skip_") + ps_skip_reason_str(static_cast<ps_skip_reason>(i)),
                std::to_string(stats.skip_counts[i])
            });
        }
    }
    return csv.good();
}

}  // namespace packetscribe
