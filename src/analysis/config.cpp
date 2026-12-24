#include "packetscribe/config.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>

namespace packetscribe {

namespace {

std::string trim(const std::string& s) {
    std::size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    std::size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

}  // namespace

bool validate_config(const Config& cfg, std::string& out_error) {
    if (cfg.max_block_size_bytes < 1024u) {
        out_error = "max_block_size_bytes must be >= 1024";
        return false;
    }
    if (cfg.flow_idle_timeout_ms <= 0) {
        out_error = "flow_idle_timeout_ms must be > 0";
        return false;
    }
    if (cfg.dns_timeout_ms <= 0) {
        out_error = "dns_timeout_ms must be > 0";
        return false;
    }
    if (cfg.dns_link_window_ms <= 0) {
        out_error = "dns_link_window_ms must be > 0";
        return false;
    }
    if (cfg.max_seq_intervals == 0u) {
        out_error = "max_seq_intervals must be > 0";
        return false;
    }
    if (cfg.finding_dns_slow_ms <= 0.0 || cfg.finding_retransmit_pct < 0.0 ||
        cfg.finding_p95_p50_ratio <= 0.0) {
        out_error = "finding thresholds must be positive";
        return false;
    }
    return true;
}

bool load_config_file(const std::string& path, Config& cfg, std::string& out_error) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        out_error = "cannot open config file: " + path;
        return false;
    }

    std::string line;
    int lineno = 0;
    while (std::getline(in, line)) {
        ++lineno;
        const std::string trimmed = trim(line);
        if (trimmed.empty() || trimmed[0] == '#' || trimmed[0] == ';') {
            continue;
        }
        const std::size_t eq = trimmed.find('=');
        if (eq == std::string::npos) {
            out_error = "invalid config line " + std::to_string(lineno) + ": missing '='";
            return false;
        }
        const std::string key = trim(trimmed.substr(0, eq));
        const std::string val = trim(trimmed.substr(eq + 1));

        try {
            if (key == "max_block_size_bytes") {
                cfg.max_block_size_bytes = static_cast<std::size_t>(std::stoull(val));
            } else if (key == "flow_idle_timeout_ms") {
                cfg.flow_idle_timeout_ms = std::stoll(val);
            } else if (key == "dns_timeout_ms") {
                cfg.dns_timeout_ms = std::stoll(val);
            } else if (key == "dns_link_window_ms") {
                cfg.dns_link_window_ms = std::stoll(val);
            } else if (key == "max_seq_intervals") {
                cfg.max_seq_intervals = static_cast<std::size_t>(std::stoull(val));
            } else if (key == "max_rtt_samples_per_flow") {
                cfg.max_rtt_samples_per_flow = static_cast<std::size_t>(std::stoull(val));
            } else if (key == "finding_dns_slow_ms") {
                cfg.finding_dns_slow_ms = std::stod(val);
            } else if (key == "finding_retransmit_pct") {
                cfg.finding_retransmit_pct = std::stod(val);
            } else if (key == "finding_p95_p50_ratio") {
                cfg.finding_p95_p50_ratio = std::stod(val);
            } else if (key == "finding_min_rtt_samples") {
                cfg.finding_min_rtt_samples = std::stoull(val);
            } else {
                out_error = "unknown config key at line " + std::to_string(lineno) + ": " + key;
                return false;
            }
        } catch (const std::exception&) {
            out_error = "invalid numeric value for '" + key + "' at line " + std::to_string(lineno);
            return false;
        }
    }

    return validate_config(cfg, out_error);
}

}  // namespace packetscribe
