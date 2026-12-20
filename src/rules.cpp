#include "rules.h"

#include <fnmatch.h>
#include <sys/stat.h>

namespace {

bool is_executable_file(const FileInfo& file) {
    return S_ISREG(file.mode) && (file.mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0;
}

bool is_sensitive_file(const FileInfo& file) {
    if (!S_ISREG(file.mode)) {
        return false;
    }
    const std::string name = base_name(file.path);
    for (const std::string& pattern : sensitive_names()) {
        if (fnmatch(pattern.c_str(), name.c_str(), 0) == 0) {
            return true;
        }
    }
    return false;
}

bool world_writable_file(const FileInfo& file) {
    return S_ISREG(file.mode) && (file.mode & S_IWOTH) != 0;
}

// Changing entries takes both write and search (execute) permission. With the
// sticky bit, users can only delete or rename their own entries, which is why
// /tmp (mode 1777) is fine and a plain 0777 directory is not.
bool world_writable_dir(const FileInfo& file) {
    const bool others_can_change_entries =
        (file.mode & S_IWOTH) != 0 && (file.mode & S_IXOTH) != 0;
    return S_ISDIR(file.mode) && others_can_change_entries && (file.mode & S_ISVTX) == 0;
}

bool sensitive_world_readable(const FileInfo& file) {
    return is_sensitive_file(file) && (file.mode & S_IROTH) != 0;
}

bool sensitive_group_readable(const FileInfo& file) {
    return is_sensitive_file(file) && (file.mode & S_IRGRP) != 0 && (file.mode & S_IROTH) == 0;
}

bool setuid_executable(const FileInfo& file) {
    return is_executable_file(file) && (file.mode & S_ISUID) != 0;
}

// Linux ignores setgid on a file without the group execute bit. On a directory
// the bit only makes new files inherit the group, so directories are skipped.
bool setgid_executable(const FileInfo& file) {
    return S_ISREG(file.mode) && (file.mode & S_ISGID) != 0 && (file.mode & S_IXGRP) != 0;
}

bool group_writable_executable(const FileInfo& file) {
    return is_executable_file(file) && (file.mode & S_IWGRP) != 0;
}

bool unknown_owner(const FileInfo& file) {
    return !file.owner_known;
}

bool unknown_group(const FileInfo& file) {
    return !file.group_known;
}

} // namespace

std::string to_string(Severity severity) {
    switch (severity) {
    case Severity::low:
        return "low";
    case Severity::medium:
        return "medium";
    case Severity::high:
        return "high";
    }
    return "unknown";
}

std::optional<Severity> parse_severity(const std::string& text) {
    for (Severity severity : {Severity::low, Severity::medium, Severity::high}) {
        if (text == to_string(severity)) {
            return severity;
        }
    }
    return std::nullopt;
}

const std::vector<Rule>& all_rules() {
    static const std::vector<Rule> rules = {
        {"world-writable-file", Severity::high, "any user can change this file", "chmod o-w",
         world_writable_file},
        {"world-writable-dir", Severity::high,
         "any user can delete or replace entries here, and there is no sticky bit",
         "chmod o-w, or chmod +t if it must stay shared", world_writable_dir},
        {"sensitive-world-readable", Severity::high,
         "the name suggests a key or password file, and any user can read it",
         "chmod go-rwx, and replace the secret if it may have been read",
         sensitive_world_readable},
        {"sensitive-group-readable", Severity::medium,
         "the name suggests a key or password file, and its group can read it",
         "chmod g-rwx unless the group needs it", sensitive_group_readable},
        {"setuid-executable", Severity::medium, "runs with the rights of the file's owner",
         "chmod u-s unless the program needs it", setuid_executable},
        {"group-writable-executable", Severity::medium,
         "group members can change a program that others may run", "chmod g-w",
         group_writable_executable},
        {"unknown-owner", Severity::medium,
         "the owner ID has no account, so a future account could inherit the file",
         "chown -h to an existing user (-h changes a link itself, not its target)", unknown_owner},
        {"unknown-group", Severity::medium,
         "the group ID has no entry, so a future group could inherit the file",
         "chgrp -h to an existing group (-h changes a link itself, not its target)", unknown_group},
        {"setgid-executable", Severity::low, "runs with the rights of the file's group",
         "chmod g-s unless the program needs it", setgid_executable},
    };
    return rules;
}

const std::vector<std::string>& sensitive_names() {
    static const std::vector<std::string> names = {
        "id_rsa",        "id_dsa",           "id_ecdsa", "id_ecdsa_sk", "id_ed25519",
        "id_ed25519_sk", "ssh_host_*_key",   "*.key",    "*.p12",       "*.pfx",
        ".netrc",        ".git-credentials", ".pgpass",  ".env",        "shadow",
        "gshadow",
    };
    return names;
}

std::vector<Finding> check_file(const FileInfo& file) {
    std::vector<Finding> findings;
    for (const Rule& rule : all_rules()) {
        if (rule.matches(file)) {
            findings.push_back({&rule, file.path, file.mode});
        }
    }
    return findings;
}
