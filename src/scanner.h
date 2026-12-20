#pragma once

#include "accounts.h"
#include "file_info.h"

#include <cstddef>
#include <functional>
#include <optional>
#include <string>
#include <sys/types.h>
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

// Puts an --exclude pattern into the form is_excluded expects. A slash at the
// start or in the middle ties the pattern to the scan root, and the result then
// starts with a slash. Extra slashes and "." parts are dropped. Returns nothing
// for patterns that could never match: empty ones, the root itself, and "..".
std::optional<std::string> clean_exclude(const std::string& pattern);

// A pattern that starts with a slash is compared with the whole path relative to
// the scan root, and * does not cross a slash. Others are compared with the name.
// The scan root itself is never excluded.
bool is_excluded(const std::string& relative_path, const std::vector<std::string>& patterns);

// True if --one-file-system is on and the path is on a different device.
bool is_other_file_system(const ScanOptions& options, dev_t root_device, dev_t device);

// Calls on_file for the root and everything below it. Symlinks are reported but
// never followed, except when the root itself is one. Throws std::system_error
// if the root cannot be examined; later problems go into the summary.
ScanSummary scan(const ScanOptions& options, const std::function<void(const FileInfo&)>& on_file,
                 const AccountLookups& accounts = {});
