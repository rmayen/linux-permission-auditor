#include "output.h"

#include "escape.h"

#include <cstddef>
#include <cstdio>

namespace {

// Permission bits as four octal digits, the way chmod writes them.
std::string mode_text(mode_t mode) {
    char buffer[8];
    std::snprintf(buffer, sizeof buffer, "%04o", static_cast<unsigned>(mode & 07777));
    return buffer;
}

std::string quoted(const std::string& text) {
    return "\"" + escape_json(text) + "\"";
}

// When the name is not valid UTF-8, a second field, such as path_hex, holds the
// exact bytes.
void write_json_name(std::ostream& out, const std::string& key, const std::string& name) {
    out << quoted(key) << ": " << quoted(name);
    if (!is_valid_utf8(name)) {
        out << ", " << quoted(key + "_hex") << ": " << quoted(to_hex(name));
    }
}

} // namespace

void write_text(std::ostream& out, const Report& report) {
    for (const Finding& finding : report.findings) {
        const Rule& rule = *finding.rule;
        out << "[" << to_string(rule.severity) << "] " << rule.id << " " << mode_text(finding.mode)
            << " " << escape_text(finding.path) << "\n"
            << "    why: " << rule.reason << "\n"
            << "    fix: " << rule.fix << "\n";
    }
    for (const Unreadable& item : report.summary.unreadable) {
        out << "[unreadable] " << escape_text(item.path) << ": " << item.error << "\n";
    }
    out << "Paths checked: " << report.summary.paths_checked << "\n"
        << "Findings: " << report.findings.size() << "\n"
        << "Could not read: " << report.summary.unreadable.size() << "\n";
}

void write_json(std::ostream& out, const Report& report) {
    out << "{\n  ";
    write_json_name(out, "root", report.root);
    out << ",\n"
        << "  \"paths_checked\": " << report.summary.paths_checked << ",\n"
        << "  \"findings\": [";
    for (std::size_t i = 0; i < report.findings.size(); i++) {
        const Finding& finding = report.findings[i];
        const Rule& rule = *finding.rule;
        out << (i == 0 ? "\n    {" : ",\n    {");
        write_json_name(out, "path", finding.path);
        out << ", \"rule\": " << quoted(rule.id)
            << ", \"severity\": " << quoted(to_string(rule.severity))
            << ", \"mode\": " << quoted(mode_text(finding.mode))
            << ", \"reason\": " << quoted(rule.reason) << ", \"fix\": " << quoted(rule.fix) << "}";
    }
    out << (report.findings.empty() ? "],\n" : "\n  ],\n") << "  \"unreadable\": [";
    const std::vector<Unreadable>& unreadable = report.summary.unreadable;
    for (std::size_t i = 0; i < unreadable.size(); i++) {
        out << (i == 0 ? "\n    {" : ",\n    {");
        write_json_name(out, "path", unreadable[i].path);
        out << ", \"error\": " << quoted(unreadable[i].error) << "}";
    }
    out << (unreadable.empty() ? "]\n" : "\n  ]\n") << "}\n";
}
