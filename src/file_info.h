#pragma once

#include <string>
#include <sys/types.h>

// What the rules need to know about one path. Tests fill this in by hand for
// cases that would need root to create on disk.
struct FileInfo {
    std::string path;
    mode_t mode = 0; // st_mode from lstat: file type and permission bits
    bool owner_known = true;
    bool group_known = true;
};

// The part after the last slash.
inline std::string base_name(const std::string& path) {
    return path.substr(path.rfind('/') + 1);
}
