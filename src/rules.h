#pragma once

#include "file_info.h"

#include <optional>
#include <string>
#include <vector>

// Ordered, so severities can be compared with <.
enum class Severity { low, medium, high };

std::string to_string(Severity severity);
std::optional<Severity> parse_severity(const std::string& text);

struct Rule {
    std::string id; // stable: scripts may depend on it
    Severity severity;
    std::string reason;
    std::string fix;
    bool (*matches)(const FileInfo& file);
};

const std::vector<Rule>& all_rules();

// File name patterns treated as sensitive, in fnmatch(3) syntax.
const std::vector<std::string>& sensitive_names();

struct Finding {
    const Rule* rule; // points into all_rules()
    std::string path;
    mode_t mode;
};

// Returns one finding for every rule the file breaks.
std::vector<Finding> check_file(const FileInfo& file);
