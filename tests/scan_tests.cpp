// Scanner tests that need to step in during a scan: replacing the account
// lookup, or changing something at a chosen moment.

#include "check.h"
#include "scanner.h"

#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;

// A temporary directory that is removed at the end of the test.
struct TempDir {
    fs::path path;

    TempDir() {
        std::string name = (fs::temp_directory_path() / "scan-tests-XXXXXX").string();
        if (mkdtemp(name.data()) == nullptr) {
            std::cerr << "cannot create a temporary directory\n";
            std::exit(1);
        }
        path = name;
    }
    ~TempDir() { fs::remove_all(path); }
};

static void make_file(const fs::path& path) {
    std::ofstream(path) << "x";
}

static ScanOptions options_for(const fs::path& root) {
    ScanOptions options;
    options.root = root.string();
    return options;
}

static void test_failed_lookup_is_reported_for_every_path() {
    const TempDir temp;
    make_file(temp.path / "a");
    make_file(temp.path / "b");

    AccountLookups broken;
    broken.user = [](uid_t) { return Lookup::failed; };
    broken.group = [](gid_t) { return Lookup::failed; };
    bool all_known = true;
    const ScanSummary summary = scan(
        options_for(temp.path),
        [&](const FileInfo& file) { all_known = all_known && file.owner_known && file.group_known; },
        broken);

    CHECK(all_known);
    CHECK(summary.paths_checked == 3);
    CHECK(summary.unreadable.size() == 3); // the root, a and b, once each
    for (const Unreadable& item : summary.unreadable) {
        CHECK(item.error.find("user lookup failed for ID ") == 0);
        CHECK(item.error.find("; group lookup failed for ID ") != std::string::npos);
    }
}

static void test_missing_accounts_reach_the_rules() {
    const TempDir temp;
    AccountLookups empty;
    empty.user = [](uid_t) { return Lookup::not_found; };
    empty.group = [](gid_t) { return Lookup::not_found; };
    std::vector<FileInfo> files;
    const ScanSummary summary = scan(
        options_for(temp.path), [&](const FileInfo& file) { files.push_back(file); }, empty);

    CHECK(files.size() == 1 && !files[0].owner_known && !files[0].group_known);
    CHECK(summary.unreadable.empty());
}

// The callback runs after lstat and before the directory is opened, which is
// exactly where a swap is dangerous.
static void test_directory_swapped_for_a_symlink_is_not_followed() {
    const TempDir temp;
    const fs::path root = temp.path / "root";
    const fs::path dir = root / "dir";
    const fs::path outside = temp.path / "outside";
    fs::create_directories(dir);
    fs::create_directory(outside);
    make_file(outside / "secret");

    std::vector<std::string> seen;
    const ScanSummary summary = scan(options_for(root), [&](const FileInfo& file) {
        seen.push_back(file.path);
        if (file.path == dir.string()) {
            fs::remove(dir);
            fs::create_directory_symlink(outside, dir);
        }
    });

    CHECK(seen == std::vector<std::string>{root.string(), dir.string()});
    CHECK(summary.unreadable.size() == 1 && summary.unreadable[0].path == dir.string());
}

// readdir leaves errno alone at the end of a directory, so a value left over from
// earlier must not be taken for a read error.
static void test_old_errno_is_not_a_read_error() {
    const TempDir temp;
    make_file(temp.path / "a");
    const ScanSummary summary =
        scan(options_for(temp.path), [](const FileInfo&) { errno = EIO; });
    CHECK(summary.paths_checked == 2);
    CHECK(summary.unreadable.empty());
}

int main() {
    test_failed_lookup_is_reported_for_every_path();
    test_missing_accounts_reach_the_rules();
    test_directory_swapped_for_a_symlink_is_not_followed();
    test_old_errno_is_not_a_read_error();
    return finish_tests();
}
