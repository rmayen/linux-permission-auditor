#include "scanner.h"

#include <algorithm>
#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <map>
#include <memory>
#include <sstream>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>

namespace {

std::string error_text(int error) {
    return std::generic_category().message(error);
}

struct CloseDir {
    void operator()(DIR* dir) const { closedir(dir); }
};

// Returns 0 or an errno value. If reading stops partway, names keeps what was read.
int list_directory(const std::string& path, bool follow_symlink, std::vector<std::string>& names) {
    // O_NOFOLLOW: if this directory was swapped for a symlink after lstat, fail
    // instead of following it. It covers only the last part of the path, so a
    // swapped parent directory can still lead the scan somewhere else.
    const int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | (follow_symlink ? 0 : O_NOFOLLOW);
    const int fd = open(path.c_str(), flags);
    if (fd < 0) {
        return errno;
    }
    const std::unique_ptr<DIR, CloseDir> dir(fdopendir(fd));
    if (!dir) {
        const int error = errno;
        close(fd);
        return error;
    }
    while (true) {
        errno = 0; // readdir returns null both at the end and on error
        const dirent* entry = readdir(dir.get());
        if (entry == nullptr) {
            return errno;
        }
        const std::string name = entry->d_name;
        if (name != "." && name != "..") {
            names.push_back(name);
        }
    }
}

// Many files share few owners, so each ID is looked up once.
template <typename Id>
Lookup cached_lookup(Id id, Lookup (*look_up)(Id), std::map<Id, Lookup>& cache) {
    auto entry = cache.find(id);
    if (entry == cache.end()) {
        entry = cache.emplace(id, look_up(id)).first;
    }
    return entry->second;
}

// Several problems with one path are joined, so it is counted once.
void add_problem(std::string& problems, const std::string& problem) {
    if (!problems.empty()) {
        problems += "; ";
    }
    problems += problem;
}

} // namespace

std::optional<std::string> clean_exclude(const std::string& pattern) {
    std::string cleaned;
    std::istringstream parts(pattern);
    std::string part;
    while (std::getline(parts, part, '/')) {
        if (part == "..") {
            return std::nullopt;
        }
        if (!part.empty() && part != ".") {
            cleaned += '/';
            cleaned += part;
        }
    }
    if (cleaned.empty()) {
        return std::nullopt;
    }
    // Slashes at the very end do not count, so "cache/" means the same as "cache".
    const bool tied_to_root = pattern.find('/') < pattern.find_last_not_of('/');
    return tied_to_root ? cleaned : cleaned.substr(1);
}

bool is_excluded(const std::string& relative_path, const std::vector<std::string>& patterns) {
    const std::string name = base_name(relative_path);
    for (const std::string& pattern : patterns) {
        const bool tied_to_root = pattern.front() == '/';
        const int result =
            tied_to_root ? fnmatch(pattern.c_str() + 1, relative_path.c_str(), FNM_PATHNAME)
                         : fnmatch(pattern.c_str(), name.c_str(), 0);
        if (result == 0) {
            return true;
        }
    }
    return false;
}

bool is_other_file_system(const ScanOptions& options, dev_t root_device, dev_t device) {
    return options.one_file_system && device != root_device;
}

ScanSummary scan(const ScanOptions& options, const std::function<void(const FileInfo&)>& on_file,
                 const AccountLookups& accounts) {
    // The user named the root, so a symlink there is followed (stat, not lstat).
    struct stat root_status {};
    if (stat(options.root.c_str(), &root_status) != 0) {
        throw std::system_error(errno, std::generic_category(), "cannot examine PATH");
    }
    const std::string prefix = options.root.back() == '/' ? options.root : options.root + "/";

    ScanSummary summary;
    std::map<uid_t, Lookup> users;
    std::map<gid_t, Lookup> groups;

    // An explicit stack instead of recursion: a very deep tree cannot overflow
    // the call stack, and only one directory is open at a time.
    std::vector<std::string> pending = {options.root};
    while (!pending.empty()) {
        const std::string path = pending.back();
        pending.pop_back();
        const bool is_root = path == options.root;

        struct stat status = root_status;
        if (!is_root && lstat(path.c_str(), &status) != 0) {
            summary.unreadable.push_back({path, error_text(errno)});
            continue;
        }
        if (is_other_file_system(options, root_status.st_dev, status.st_dev)) {
            continue;
        }

        // A failed lookup is a problem to report, not proof of an unknown account.
        std::string problems;
        const Lookup user = cached_lookup(status.st_uid, accounts.user, users);
        const Lookup group = cached_lookup(status.st_gid, accounts.group, groups);
        if (user == Lookup::failed) {
            add_problem(problems, "user lookup failed for ID " + std::to_string(status.st_uid));
        }
        if (group == Lookup::failed) {
            add_problem(problems, "group lookup failed for ID " + std::to_string(status.st_gid));
        }

        FileInfo file;
        file.path = path;
        file.mode = status.st_mode;
        file.owner_known = user != Lookup::not_found;
        file.group_known = group != Lookup::not_found;
        summary.paths_checked++;
        on_file(file);

        std::vector<std::string> names;
        if (S_ISDIR(status.st_mode)) {
            const int error = list_directory(path, is_root, names);
            if (error != 0) {
                add_problem(problems, error_text(error));
            }
        }
        if (!problems.empty()) {
            summary.unreadable.push_back({path, problems});
        }
        // Sorted for repeatable output; reversed because the stack pops the last one first.
        std::sort(names.rbegin(), names.rend());
        for (const std::string& name : names) {
            const std::string child = (is_root ? prefix : path + "/") + name;
            if (!is_excluded(child.substr(prefix.size()), options.excludes)) {
                pending.push_back(child);
            }
        }
    }
    return summary;
}
