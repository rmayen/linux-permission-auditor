#include "scanner.h"

#include "accounts.h"

#include <algorithm>
#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <map>
#include <memory>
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
    // O_NOFOLLOW: if the directory was swapped for a symlink after lstat, fail
    // instead of walking somewhere else.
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

// Many files share few owners, so each ID is looked up once. A failed lookup is
// recorded as unreadable and does not count as an unknown account.
template <typename Id>
bool account_known(Id id, Lookup (*look_up)(Id), std::map<Id, Lookup>& cache,
                   const std::string& path, ScanSummary& summary) {
    auto found = cache.find(id);
    if (found == cache.end()) {
        found = cache.emplace(id, look_up(id)).first;
        if (found->second == Lookup::failed) {
            summary.unreadable.push_back(
                {path, "account lookup failed for ID " + std::to_string(id)});
        }
    }
    return found->second != Lookup::not_found;
}

} // namespace

bool is_excluded(const std::string& relative_path, const std::vector<std::string>& patterns) {
    for (std::string pattern : patterns) {
        if (pattern.size() > 1 && pattern.back() == '/') {
            pattern.pop_back();
        }
        const bool has_slash = pattern.find('/') != std::string::npos;
        if (has_slash && pattern.front() == '/') {
            pattern.erase(0, 1);
        }
        const std::string subject = has_slash ? relative_path : base_name(relative_path);
        if (fnmatch(pattern.c_str(), subject.c_str(), FNM_PATHNAME) == 0) {
            return true;
        }
    }
    return false;
}

ScanSummary scan(const ScanOptions& options, const std::function<void(const FileInfo&)>& on_file) {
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
        if (options.one_file_system && status.st_dev != root_status.st_dev) {
            continue;
        }

        FileInfo file;
        file.path = path;
        file.mode = status.st_mode;
        file.owner_known = account_known(status.st_uid, look_up_user, users, path, summary);
        file.group_known = account_known(status.st_gid, look_up_group, groups, path, summary);
        summary.paths_checked++;
        on_file(file);

        if (!S_ISDIR(status.st_mode)) {
            continue;
        }
        std::vector<std::string> names;
        const int error = list_directory(path, is_root, names);
        if (error != 0) {
            summary.unreadable.push_back({path, error_text(error)});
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
