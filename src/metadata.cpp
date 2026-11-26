#include "metadata.hpp"
#include "crypto_utils.hpp"

#include <fstream>
#include <sstream>
#include <iomanip>
#include <chrono>
#include <algorithm>
#include <cctype>

namespace SecureStorage {

namespace {

std::string escape_json(const std::string& str) {
    std::ostringstream ss;
    for (char c : str) {
        switch (c) {
            case '"':  ss << "\\\""; break;
            case '\\': ss << "\\\\"; break;
            case '\b': ss << "\\b";  break;
            case '\f': ss << "\\f";  break;
            case '\n': ss << "\\n";  break;
            case '\r': ss << "\\r";  break;
            case '\t': ss << "\\t";  break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    ss << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c);
                } else {
                    ss << c;
                }
        }
    }
    return ss.str();
}

} // anonymous namespace

std::string MetadataCatalog::generate_id() {
    auto now = std::chrono::system_clock::now();
    auto epoch_sec = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    
    std::vector<uint8_t> rnd_bytes(4);
    Crypto::generate_random_bytes(rnd_bytes.data(), rnd_bytes.size());

    std::ostringstream ss;
    ss << "file_" << std::hex << epoch_sec << "_" << Crypto::to_hex(rnd_bytes);
    return ss.str();
}

std::string MetadataCatalog::format_size(uint64_t bytes) {
    const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    int unit_idx = 0;
    double size = static_cast<double>(bytes);

    while (size >= 1024.0 && unit_idx < 4) {
        size /= 1024.0;
        unit_idx++;
    }

    std::ostringstream ss;
    if (unit_idx == 0) {
        ss << bytes << " B";
    } else {
        ss << std::fixed << std::setprecision(2) << size << " " << units[unit_idx];
    }
    return ss.str();
}

bool MetadataCatalog::save(const std::string& catalog_path) const {
    std::ofstream out(catalog_path, std::ios::trunc);
    if (!out.is_open()) return false;

    out << "{\n";
    out << "  \"version\": 1,\n";
    out << "  \"count\": " << records_.size() << ",\n";
    out << "  \"files\": [\n";

    for (size_t i = 0; i < records_.size(); ++i) {
        const auto& r = records_[i];
        out << "    {\n";
        out << "      \"id\": \"" << escape_json(r.id) << "\",\n";
        out << "      \"original_filename\": \"" << escape_json(r.original_filename) << "\",\n";
        out << "      \"alias\": \"" << escape_json(r.alias) << "\",\n";
        out << "      \"original_size\": " << r.original_size << ",\n";
        out << "      \"original_sha256\": \"" << escape_json(r.original_sha256) << "\",\n";
        out << "      \"upload_timestamp\": \"" << escape_json(r.upload_timestamp) << "\",\n";
        out << "      \"encrypted_relpath\": \"" << escape_json(r.encrypted_relpath) << "\",\n";
        out << "      \"encrypted_size\": " << r.encrypted_size << ",\n";
        out << "      \"encrypted_sha256\": \"" << escape_json(r.encrypted_sha256) << "\"\n";
        out << "    }" << (i + 1 < records_.size() ? "," : "") << "\n";
    }

    out << "  ]\n";
    out << "}\n";

    return out.good();
}

bool MetadataCatalog::load(const std::string& catalog_path) {
    std::ifstream in(catalog_path);
    if (!in.is_open()) {
        records_.clear();
        return true; // Not an error if file does not exist yet
    }

    std::stringstream buffer;
    buffer << in.rdbuf();
    std::string content = buffer.str();

    records_.clear();

    // Lightweight parser for the JSON catalog format
    size_t pos = 0;
    while ((pos = content.find('{', pos)) != std::string::npos) {
        size_t end_pos = content.find('}', pos);
        if (end_pos == std::string::npos) break;

        std::string obj_block = content.substr(pos, end_pos - pos + 1);
        pos = end_pos + 1;

        if (obj_block.find("\"id\"") == std::string::npos) {
            continue; // Skip root wrapper object
        }

        FileRecord r;
        auto extract_string = [&](const std::string& key) -> std::string {
            std::string search = "\"" + key + "\":";
            size_t kpos = obj_block.find(search);
            if (kpos == std::string::npos) return "";
            size_t qstart = obj_block.find('"', kpos + search.length());
            if (qstart == std::string::npos) return "";
            size_t qend = qstart + 1;
            while (qend < obj_block.length()) {
                if (obj_block[qend] == '"' && obj_block[qend - 1] != '\\') break;
                qend++;
            }
            if (qend >= obj_block.length()) return "";
            std::string val = obj_block.substr(qstart + 1, qend - qstart - 1);
            // unescape basic chars
            std::string unescaped;
            for (size_t idx = 0; idx < val.length(); ++idx) {
                if (val[idx] == '\\' && idx + 1 < val.length()) {
                    idx++;
                    switch (val[idx]) {
                        case 'n': unescaped += '\n'; break;
                        case 'r': unescaped += '\r'; break;
                        case 't': unescaped += '\t'; break;
                        case '"': unescaped += '"'; break;
                        case '\\': unescaped += '\\'; break;
                        default: unescaped += val[idx]; break;
                    }
                } else {
                    unescaped += val[idx];
                }
            }
            return unescaped;
        };

        auto extract_uint64 = [&](const std::string& key) -> uint64_t {
            std::string search = "\"" + key + "\":";
            size_t kpos = obj_block.find(search);
            if (kpos == std::string::npos) return 0;
            size_t val_start = obj_block.find_first_of("0123456789", kpos + search.length());
            if (val_start == std::string::npos) return 0;
            size_t val_end = obj_block.find_first_not_of("0123456789", val_start);
            std::string num_str = obj_block.substr(val_start, (val_end == std::string::npos ? obj_block.length() : val_end) - val_start);
            try {
                return std::stoull(num_str);
            } catch (...) {
                return 0;
            }
        };

        r.id = extract_string("id");
        r.original_filename = extract_string("original_filename");
        r.alias = extract_string("alias");
        r.original_size = extract_uint64("original_size");
        r.original_sha256 = extract_string("original_sha256");
        r.upload_timestamp = extract_string("upload_timestamp");
        r.encrypted_relpath = extract_string("encrypted_relpath");
        r.encrypted_size = extract_uint64("encrypted_size");
        r.encrypted_sha256 = extract_string("encrypted_sha256");

        if (!r.id.empty()) {
            records_.push_back(r);
        }
    }

    return true;
}

void MetadataCatalog::add_record(const FileRecord& record) {
    for (auto& r : records_) {
        if (r.id == record.id) {
            r = record;
            return;
        }
    }
    records_.push_back(record);
}

bool MetadataCatalog::remove_record(const std::string& id_or_alias) {
    auto it = std::remove_if(records_.begin(), records_.end(), [&](const FileRecord& r) {
        return r.id == id_or_alias || (!r.alias.empty() && r.alias == id_or_alias);
    });

    if (it != records_.end()) {
        records_.erase(it, records_.end());
        return true;
    }
    return false;
}

std::optional<FileRecord> MetadataCatalog::find(const std::string& query) const {
    // 1. Check exact ID match
    for (const auto& r : records_) {
        if (r.id == query) return r;
    }
    // 2. Check alias match
    for (const auto& r : records_) {
        if (!r.alias.empty() && r.alias == query) return r;
    }
    // 3. Check original filename match
    for (const auto& r : records_) {
        if (r.original_filename == query) return r;
    }
    return std::nullopt;
}

} // namespace SecureStorage
