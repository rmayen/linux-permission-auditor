#include "options.h"

#include <getopt.h>
#include <iostream>

std::string usage() {
    return R"(Usage: permission-auditor [options] PATH

Reports risky permissions under PATH. Never changes anything.

  --json                 write JSON instead of text
  --min-severity LEVEL   show only low, medium or high and above (default low)
  --exclude PATTERN      skip matching paths and everything below them; repeatable
  --one-file-system      do not enter other mounted filesystems
  --help                 show this text

An --exclude pattern without a slash matches a name at any depth. With a slash at
the start or in the middle it is relative to PATH, so /proc means PATH/proc. A
slash at the end is ignored. PATH itself is never excluded.

Exit codes:
  0  no findings, and everything could be read
  1  error: bad arguments, PATH cannot be examined, or output failed
  2  findings
  3  no findings, but some paths could not be read
)";
}

std::optional<Options> parse_options(int argc, char* argv[]) {
    const option long_options[] = {
        {"json", no_argument, nullptr, 'j'},
        {"min-severity", required_argument, nullptr, 'm'},
        {"exclude", required_argument, nullptr, 'e'},
        {"one-file-system", no_argument, nullptr, 'x'},
        {"help", no_argument, nullptr, 'h'},
        {nullptr, 0, nullptr, 0},
    };

    Options options;
    int choice = 0;
    while ((choice = getopt_long(argc, argv, "", long_options, nullptr)) != -1) {
        switch (choice) {
        case 'j':
            options.json = true;
            break;
        case 'm': {
            const std::optional<Severity> severity = parse_severity(optarg);
            if (!severity) {
                std::cerr << "--min-severity must be low, medium or high\n";
                return std::nullopt;
            }
            options.min_severity = *severity;
            break;
        }
        case 'e': {
            const std::optional<std::string> pattern = clean_exclude(optarg);
            if (!pattern) {
                std::cerr << "--exclude must name something below PATH, without \"..\"\n";
                return std::nullopt;
            }
            options.scan.excludes.push_back(*pattern);
            break;
        }
        case 'x':
            options.scan.one_file_system = true;
            break;
        case 'h':
            options.help = true;
            return options;
        default: // getopt_long has already printed the problem
            return std::nullopt;
        }
    }

    if (argc - optind != 1 || std::string(argv[optind]).empty()) {
        std::cerr << "Expected exactly one PATH\n";
        return std::nullopt;
    }
    options.scan.root = argv[optind];
    return options;
}
