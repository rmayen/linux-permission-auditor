#pragma once

#include "rules.h"
#include "scanner.h"

#include <ostream>
#include <string>
#include <vector>

struct Report {
    std::string root;
    ScanSummary summary;
    std::vector<Finding> findings;
};

void write_text(std::ostream& out, const Report& report);
void write_json(std::ostream& out, const Report& report);
