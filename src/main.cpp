#include "options.h"
#include "output.h"
#include "rules.h"
#include "scanner.h"

#include <exception>
#include <iostream>
#include <optional>

namespace {

enum ExitCode { exit_clean = 0, exit_error = 1, exit_findings = 2, exit_incomplete = 3 };

int run(const Options& options) {
    Report report;
    report.root = options.scan.root;
    report.summary = scan(options.scan, [&](const FileInfo& file) {
        for (const Finding& finding : check_file(file)) {
            if (finding.rule->severity >= options.min_severity) {
                report.findings.push_back(finding);
            }
        }
    });

    if (options.json) {
        write_json(std::cout, report);
    } else {
        write_text(std::cout, report);
    }
    // A full disk or closed stdout must not look like a finished report.
    if (!std::cout.flush()) {
        std::cerr << "permission-auditor: could not write the report\n";
        return exit_error;
    }

    if (!report.findings.empty()) {
        return exit_findings;
    }
    return report.summary.unreadable.empty() ? exit_clean : exit_incomplete;
}

} // namespace

int main(int argc, char* argv[]) {
    try {
        const std::optional<Options> options = parse_options(argc, argv);
        if (!options) {
            std::cerr << "Try --help for the options\n";
            return exit_error;
        }
        if (options->help) {
            std::cout << usage();
            return exit_clean;
        }
        return run(*options);
    } catch (const std::exception& error) {
        std::cerr << "permission-auditor: " << error.what() << "\n";
        return exit_error;
    }
}
