#pragma once

#include "rules.h"
#include "scanner.h"

#include <optional>
#include <string>

struct Options {
    ScanOptions scan;
    Severity min_severity = Severity::low;
    bool json = false;
    bool help = false;
};

std::string usage();

// Prints a message to stderr and returns nothing if the arguments are wrong.
std::optional<Options> parse_options(int argc, char* argv[]);
