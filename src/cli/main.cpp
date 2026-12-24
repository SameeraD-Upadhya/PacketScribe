#include "packetscribe/config.hpp"
#include "packetscribe/pipeline.hpp"
#include "packetscribe/version.h"

#include <iostream>
#include <string>

namespace {

void print_usage(std::ostream& out) {
    out << "PacketScribe " << PACKETSCRIBE_VERSION_STRING << "\n"
        << "Offline PCAPng analyser\n\n"
        << "Usage:\n"
        << "  packetscribe analyze <file.pcapng> --out <dir> [--config <file>] [--flow <id>]\n"
        << "  packetscribe --version\n"
        << "  packetscribe --help\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        print_usage(std::cerr);
        return 1;
    }

    const std::string cmd = argv[1];
    if (cmd == "--version" || cmd == "-v") {
        std::cout << "packetscribe " << PACKETSCRIBE_VERSION_STRING << "\n";
        return 0;
    }
    if (cmd == "--help" || cmd == "-h") {
        print_usage(std::cout);
        return 0;
    }
    if (cmd != "analyze") {
        std::cerr << "Error: unknown command '" << cmd << "'\n";
        print_usage(std::cerr);
        return 1;
    }

    std::string input_path;
    std::string output_dir;
    std::string config_path;
    uint64_t flow_filter_id = 0u;

    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--out" && i + 1 < argc) {
            output_dir = argv[++i];
        } else if (arg == "--config" && i + 1 < argc) {
            config_path = argv[++i];
        } else if (arg == "--flow" && i + 1 < argc) {
            try {
                flow_filter_id = std::stoull(argv[++i]);
                if (flow_filter_id == 0u) {
                    std::cerr << "Error: --flow requires a positive integer ID\n";
                    return 1;
                }
            } catch (const std::exception&) {
                std::cerr << "Error: invalid --flow ID\n";
                return 1;
            }
        } else if (arg.rfind("--", 0) == 0) {
            std::cerr << "Error: unknown or incomplete option '" << arg << "'\n";
            print_usage(std::cerr);
            return 1;
        } else if (input_path.empty()) {
            input_path = arg;
        } else {
            std::cerr << "Error: unexpected argument '" << arg << "'\n";
            print_usage(std::cerr);
            return 1;
        }
    }

    if (input_path.empty() || output_dir.empty()) {
        std::cerr << "Error: 'analyze' requires <file.pcapng> and --out <dir>\n";
        print_usage(std::cerr);
        return 1;
    }

    packetscribe::Config cfg;
    if (!config_path.empty()) {
        std::string err;
        if (!packetscribe::load_config_file(config_path, cfg, err)) {
            std::cerr << "Error: " << err << "\n";
            return 1;
        }
    }

    const packetscribe::AnalyzeResult res =
        packetscribe::run_analyze(input_path, output_dir, cfg, flow_filter_id);
    if (res.exit_code != 0) {
        std::cerr << "Error: " << res.error << "\n";
        return res.exit_code;
    }

    std::cout << "PacketScribe complete: "
              << res.total_packets << " packets, "
              << res.total_flows << " flows, "
              << res.total_dns << " DNS records, "
              << res.skipped_total << " skipped ("
              << res.duration_ms << " ms, "
              << static_cast<uint64_t>(res.packets_per_sec) << " pkt/s)\n";
    return 0;
}
