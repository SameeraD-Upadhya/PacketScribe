#include "packetscribe/pipeline.hpp"
#include "packetscribe/api.h"
#include "packetscribe/dns.hpp"
#include "packetscribe/exporter.hpp"
#include "packetscribe/flow_table.hpp"
#include "packetscribe/tcp_metrics.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <unordered_map>
#include <vector>

namespace packetscribe {

namespace {

struct EngineContext {
    FlowTable flows;
    DnsTracker dns;
    std::unordered_map<uint64_t, TcpFlowMetrics> tcp_metrics;
    std::vector<FlowSummary> finalized_flows;
    std::vector<FlowEvent> events;
    const Config* cfg = nullptr;

    explicit EngineContext(const Config& c)
        : flows(c.flow_idle_timeout_ns()),
          dns(c.dns_timeout_ns(), c.dns_link_window_ns()),
          cfg(&c) {
        flows.set_finalize_callback([this](const FlowSummary& fs) {
            FlowSummary copy = fs;
            auto it = tcp_metrics.find(copy.flow_id);
            if (it != tcp_metrics.end()) {
                it->second.finalize(copy);
                tcp_metrics.erase(it);
            }
            finalized_flows.push_back(std::move(copy));
        });
        flows.set_event_callback([this](const FlowEvent& ev) {
            events.push_back(ev);
        });
    }

    void handle_packet(const ps_decoded_packet& pkt) {
        if (pkt.l4_proto == PS_IP_PROTO_TCP) {
            bool is_a_to_b = false;
            ActiveFlow& flow = flows.process_tcp(pkt, is_a_to_b);
            auto it = tcp_metrics.find(flow.summary.flow_id);
            if (it == tcp_metrics.end()) {
                it = tcp_metrics.emplace(
                    flow.summary.flow_id,
                    TcpFlowMetrics(cfg->max_seq_intervals, cfg->max_rtt_samples_per_flow)).first;
            }
            it->second.on_packet(flow, pkt, is_a_to_b);
        } else if (pkt.is_dns_udp) {
            dns.on_packet(pkt);
        }
    }
};

void packet_cb(const ps_decoded_packet* pkt, void* user_ctx) {
    if (!pkt || !user_ctx) {
        return;
    }
    static_cast<EngineContext*>(user_ctx)->handle_packet(*pkt);
}

}  // namespace

AnalyzeResult run_analyze(const std::string& input_path,
                          const std::string& output_dir,
                          const Config& cfg,
                          uint64_t flow_filter_id) {
    AnalyzeResult res;

    EngineContext ctx(cfg);
    ps_stream_stats stats{};
    const auto t0 = std::chrono::steady_clock::now();
    const ps_status st = ps_stream_pcapng_file(
        input_path.c_str(), cfg.max_block_size_bytes, packet_cb, nullptr, &ctx, &stats);
    const auto t1 = std::chrono::steady_clock::now();
    const double elapsed_s = std::chrono::duration<double>(t1 - t0).count();
    res.duration_ms = elapsed_s * 1000.0;
    res.packets_per_sec = elapsed_s > 0.0 ? (static_cast<double>(stats.total_packets) / elapsed_s) : 0.0;

    if (st != PS_OK) {
        res.exit_code = 2;
        res.error = std::string("failed to read PCAPng: ") + ps_status_str(st);
        return res;
    }

    ctx.flows.finalize_all();
    ctx.dns.finalize_all();

    // Link DNS records to flows
    for (auto& fs : ctx.finalized_flows) {
        ctx.dns.try_link_flow(fs);
    }

    std::sort(ctx.finalized_flows.begin(), ctx.finalized_flows.end(),
              [](const FlowSummary& a, const FlowSummary& b) {
                  return a.flow_id < b.flow_id;
              });

    namespace fs = std::filesystem;
    std::error_code ec;
    fs::create_directories(fs::path(output_dir), ec);
    if (ec) {
        res.exit_code = 3;
        res.error = "failed to create output directory: " + output_dir;
        return res;
    }

    std::vector<FlowSummary> exported_flows;
    std::vector<FlowEvent> exported_events;
    if (flow_filter_id > 0u) {
        for (const auto& fs : ctx.finalized_flows) {
            if (fs.flow_id == flow_filter_id) {
                exported_flows.push_back(fs);
            }
        }
        for (const auto& ev : ctx.events) {
            if (ev.flow_id == flow_filter_id) {
                exported_events.push_back(ev);
            }
        }
    } else {
        exported_flows = ctx.finalized_flows;
        exported_events = ctx.events;
    }

    const fs::path out(output_dir);
    if (!export_flows_csv((out / "flows.csv").string(), exported_flows) ||
        !export_dns_csv((out / "dns.csv").string(), ctx.dns.records()) ||
        !export_events_csv((out / "events.csv").string(), exported_events) ||
        !export_summary_csv((out / "summary.csv").string(), stats,
                            static_cast<uint64_t>(exported_flows.size()),
                            static_cast<uint64_t>(ctx.dns.records().size()))) {
        res.exit_code = 3;
        res.error = "failed to write CSV reports to: " + output_dir;
        return res;
    }

    res.exit_code = 0;
    res.total_packets = stats.total_packets;
    res.total_flows = static_cast<uint64_t>(exported_flows.size());
    res.total_dns = static_cast<uint64_t>(ctx.dns.records().size());
    res.skipped_total = stats.skipped_total;
    return res;
}

}  // namespace packetscribe
