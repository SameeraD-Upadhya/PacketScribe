#ifndef PACKETSCRIBE_CSV_WRITER_HPP
#define PACKETSCRIBE_CSV_WRITER_HPP

#include <cstdint>
#include <fstream>
#include <initializer_list>
#include <string>

namespace packetscribe {

class CsvWriter {
public:
    explicit CsvWriter(const std::string& path)
        : out_(path, std::ios::binary | std::ios::trunc) {}

    bool is_open() const { return out_.is_open(); }
    bool good() const { return out_.good(); }

    void write_row(std::initializer_list<std::string> fields) {
        bool first = true;
        for (const auto& f : fields) {
            if (!first) {
                out_.put(',');
            }
            first = false;
            write_escaped(f);
        }
        out_.put('\n');
    }

    static std::string opt_i64(bool present, int64_t val) {
        return present ? std::to_string(val) : "";
    }

    static std::string opt_u64(bool present, uint64_t val) {
        return present ? std::to_string(val) : "";
    }

private:
    void write_escaped(const std::string& s) {
        bool needs_quote = false;
        for (char c : s) {
            if (c == ',' || c == '"' || c == '\n' || c == '\r') {
                needs_quote = true;
                break;
            }
        }
        if (!needs_quote) {
            out_ << s;
            return;
        }
        out_.put('"');
        for (char c : s) {
            if (c == '"') {
                out_.put('"');
            }
            out_.put(c);
        }
        out_.put('"');
    }

    std::ofstream out_;
};

}  // namespace packetscribe

#endif /* PACKETSCRIBE_CSV_WRITER_HPP */
