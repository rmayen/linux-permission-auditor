#pragma once

#include "accounts.h"
#include "file_info.h"

#include <cstddef>
#include <functional>
#include <string>
#include <vector>

struct ScanOptions {
    std::string root;
    std::vector<std::string> excludes;
    bool one_file_system = false;
};

// A path whose metadata, directory listing or owner could not be read.
struct Unreadable {
    std::string path;
    std::string error;
};

struct ScanSummary {
    std::size_t paths_checked = 0;
    std::vector<Unreadable> unreadable;
};

// A pattern without a slash matches a name at any depth. A pattern with a slash
// matches the path relative to the scan root, and * does not cross a slash.
bool is_excluded(const std::string& relative_path, const std::vector<std::string>& patterns);

// Calls on_file for the root and everything below it. Symlinks are reported but
// never followed, except when the root itself is one. Throws std::system_error
// if the root cannot be examined; later problems go into the summary.
ScanSummary scan(const ScanOptions& options, const std::function<void(const FileInfo&)>& on_file,
                 const AccountLookups& accounts = {});
