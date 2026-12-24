#ifndef PACKETSCRIBE_EXPORTER_HPP
#define PACKETSCRIBE_EXPORTER_HPP

#include "packetscribe/api.h"
#include "packetscribe/dns.hpp"
#include "packetscribe/flow_table.hpp"

#include <string>
#include <vector>

namespace packetscribe {

bool export_flows_csv(const std::string& path, const std::vector<FlowSummary>& flows);
bool export_dns_csv(const std::string& path, const std::vector<DnsRecord>& records);
bool export_events_csv(const std::string& path, const std::vector<FlowEvent>& events);
bool export_summary_csv(const std::string& path, const ps_stream_stats& stats,
                        uint64_t total_flows, uint64_t total_dns_records);

}  // namespace packetscribe

#endif /* PACKETSCRIBE_EXPORTER_HPP */
