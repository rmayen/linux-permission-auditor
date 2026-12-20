// Unit tests that need no files on disk. FileInfo values are built by hand, so
// cases that need root to create, such as files with no owner, run anywhere.

#include "accounts.h"
#include "check.h"
#include "escape.h"
#include "output.h"
#include "rules.h"
#include "scanner.h"

#include <cerrno>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

// The IDs of the rules a file breaks, joined with spaces.
static std::string rules_for(const FileInfo& file) {
    std::string ids;
    for (const Finding& finding : check_file(file)) {
        ids += (ids.empty() ? "" : " ") + finding.rule->id;
    }
    return ids;
}

static std::string rules_for(mode_t mode, const std::string& path = "dir/name") {
    return rules_for(FileInfo{path, mode, true, true});
}

static void test_world_writable() {
    CHECK_EQUAL(rules_for(S_IFREG | 0644), "");
    CHECK_EQUAL(rules_for(S_IFREG | 0666), "world-writable-file");
    CHECK_EQUAL(rules_for(S_IFREG | 0777), "world-writable-file group-writable-executable");
    CHECK_EQUAL(rules_for(S_IFREG | 01666), "world-writable-file");
    CHECK_EQUAL(rules_for(S_IFDIR | 0777), "world-writable-dir");
    CHECK_EQUAL(rules_for(S_IFDIR | 0773), "world-writable-dir");
    CHECK_EQUAL(rules_for(S_IFDIR | 0776), "");
    CHECK_EQUAL(rules_for(S_IFDIR | 01777), "");
    CHECK_EQUAL(rules_for(S_IFLNK | 0777), "");
    CHECK_EQUAL(rules_for(S_IFSOCK | 0777), "");
    CHECK_EQUAL(rules_for(S_IFCHR | 0666), "");
}

static void test_special_bits() {
    CHECK_EQUAL(rules_for(S_IFREG | 04755), "setuid-executable");
    CHECK_EQUAL(rules_for(S_IFREG | 02755), "setgid-executable");
    CHECK_EQUAL(rules_for(S_IFREG | 06755), "setuid-executable setgid-executable");
    CHECK_EQUAL(rules_for(S_IFREG | 04644), "");
    CHECK_EQUAL(rules_for(S_IFREG | 02744), "");
    // Execute for only the owner, only the group and only others.
    CHECK_EQUAL(rules_for(S_IFREG | 04700), "setuid-executable");
    CHECK_EQUAL(rules_for(S_IFREG | 04610), "setuid-executable");
    CHECK_EQUAL(rules_for(S_IFREG | 04601), "setuid-executable");
    CHECK_EQUAL(rules_for(S_IFREG | 02700), "");
    CHECK_EQUAL(rules_for(S_IFREG | 02610), "setgid-executable");
    CHECK_EQUAL(rules_for(S_IFREG | 02601), "");
    CHECK_EQUAL(rules_for(S_IFDIR | 02755), "");
}

static void test_group_writable_executable() {
    CHECK_EQUAL(rules_for(S_IFREG | 0775), "group-writable-executable");
    CHECK_EQUAL(rules_for(S_IFREG | 0664), "");
    CHECK_EQUAL(rules_for(S_IFREG | 0720), "group-writable-executable");
    CHECK_EQUAL(rules_for(S_IFREG | 0630), "group-writable-executable");
    CHECK_EQUAL(rules_for(S_IFREG | 0621), "group-writable-executable");
    CHECK_EQUAL(rules_for(S_IFDIR | 0775), "");
}

static void test_unknown_accounts() {
    CHECK_EQUAL(rules_for(FileInfo{"f", S_IFREG | 0644, false, true}), "unknown-owner");
    CHECK_EQUAL(rules_for(FileInfo{"f", S_IFREG | 0644, true, false}), "unknown-group");
    CHECK_EQUAL(rules_for(FileInfo{"f", S_IFLNK | 0777, false, false}),
                "unknown-owner unknown-group");

    CHECK(lookup_result(true, 0) == Lookup::found);
    CHECK(lookup_result(false, 0) == Lookup::not_found);
    CHECK(lookup_result(false, ENOENT) == Lookup::not_found);
    CHECK(lookup_result(false, ESRCH) == Lookup::not_found);
    CHECK(lookup_result(false, EIO) == Lookup::failed);

    CHECK(look_up_user(getuid()) == Lookup::found);
    CHECK(look_up_group(getgid()) == Lookup::found);
    // Assumes no account uses this ID.
    CHECK(look_up_user(3999999001U) == Lookup::not_found);
    CHECK(look_up_group(3999999001U) == Lookup::not_found);
}

static void test_sensitive_files() {
    CHECK_EQUAL(rules_for(S_IFREG | 0600, "home/.ssh/id_rsa"), "");
    CHECK_EQUAL(rules_for(S_IFREG | 0644, "home/.ssh/id_rsa"), "sensitive-world-readable");
    CHECK_EQUAL(rules_for(S_IFREG | 0640, "home/.ssh/id_rsa"), "sensitive-group-readable");
    CHECK_EQUAL(rules_for(S_IFREG | 0604, "id_ed25519"), "sensitive-world-readable");
    CHECK_EQUAL(rules_for(S_IFREG | 0644, "ssh_host_rsa_key"), "sensitive-world-readable");
    CHECK_EQUAL(rules_for(S_IFREG | 0644, "tls/server.key"), "sensitive-world-readable");
    CHECK_EQUAL(rules_for(S_IFREG | 0644, "home/.ssh/id_rsa.pub"), "");
    CHECK_EQUAL(rules_for(S_IFREG | 0644, "ssh_host_rsa_key.pub"), "");
    CHECK_EQUAL(rules_for(S_IFREG | 0644, "id_rsa/readme"), "");
    CHECK_EQUAL(rules_for(S_IFDIR | 0755, "shadow"), "");

    // One example for each entry in sensitive_names().
    const std::vector<std::string> examples = {
        "id_rsa",        "id_dsa",           "id_ecdsa",   "id_ecdsa_sk", "id_ed25519",
        "id_ed25519_sk", "ssh_host_dsa_key", "server.key", "cert.p12",    "cert.pfx",
        ".netrc",        ".git-credentials", ".pgpass",    ".env",        "shadow",
        "gshadow",
    };
    CHECK(examples.size() == sensitive_names().size());
    for (const std::string& name : examples) {
        CHECK_EQUAL(name + ": " + rules_for(S_IFREG | 0644, "dir/" + name),
                    name + ": sensitive-world-readable");
    }
}

// IDs, severities and advice are part of the interface, so a change here should
// be deliberate.
static void test_rule_table() {
    std::string table;
    for (const Rule& rule : all_rules()) {
        table += rule.id + " | " + to_string(rule.severity) + " | " + rule.fix + "\n";
    }
    CHECK_EQUAL(
        table,
        "world-writable-file | high | chmod o-w\n"
        "world-writable-dir | high | chmod o-w, or chmod +t if it must stay shared\n"
        "sensitive-world-readable | high | chmod go-rwx, and replace the secret if it may have "
        "been read\n"
        "sensitive-group-readable | medium | chmod g-rwx unless the group needs it\n"
        "setuid-executable | medium | chmod u-s unless the program needs it\n"
        "group-writable-executable | medium | chmod g-w\n"
        "unknown-owner | medium | chown -h to an existing user (-h changes a link itself, not "
        "its target)\n"
        "unknown-group | medium | chgrp -h to an existing group (-h changes a link itself, not "
        "its target)\n"
        "setgid-executable | low | chmod g-s unless the program needs it\n");
}

static void test_severity() {
    CHECK(Severity::low < Severity::medium && Severity::medium < Severity::high);
    CHECK(parse_severity("medium") == Severity::medium);
    CHECK(!parse_severity("High"));
    CHECK(!parse_severity(""));
}

// Cleans the patterns first, as the command line does.
static bool excluded(const std::string& relative_path, const std::vector<std::string>& patterns) {
    std::vector<std::string> cleaned;
    for (const std::string& pattern : patterns) {
        cleaned.push_back(clean_exclude(pattern).value());
    }
    return is_excluded(relative_path, cleaned);
}

static void test_exclude() {
    CHECK(excluded("a/b/.git", {".git"}));
    CHECK(excluded("a/x.o", {"*.o"}));
    CHECK(!excluded("a/git", {".git"}));
    CHECK(excluded("build", {"build/"}));
    CHECK(excluded("proc", {"/proc"}));
    CHECK(!excluded("a/proc", {"/proc"}));
    CHECK(excluded("a/cache", {"a/cache"}));
    CHECK(excluded("a/cache", {"nothing", "*/cache"}));
    CHECK(!excluded("a/b/cache", {"*/cache"}));
    CHECK(!excluded("a", {}));

    // A slash at the end does not tie the pattern to the root.
    CHECK(excluded("a/build", {"build/"}));
    CHECK(excluded("a/build", {"build//"}));
    // "./" and repeated slashes.
    CHECK(excluded("name", {"./name"}));
    CHECK(!excluded("a/name", {"./name"}));
    CHECK(excluded("a/cache", {"a//cache"}));
    CHECK(excluded("a/cache", {"a/./cache/"}));
    CHECK(excluded("proc", {"//proc"}));
    // An absolute path is still relative to the root.
    CHECK(!excluded("user", {"/home/user"}));
    CHECK(excluded("home/user", {"/home/user"}));
    for (const std::string pattern : {"", "/", "//", ".", "./", "..", "../a", "a/../b"}) {
        CHECK(!clean_exclude(pattern));
    }
}

static void test_one_file_system() {
    ScanOptions options;
    CHECK(!is_other_file_system(options, 1, 2));
    options.one_file_system = true;
    CHECK(is_other_file_system(options, 1, 2));
    CHECK(!is_other_file_system(options, 1, 1));
}

static void test_escaping() {
    const std::string e_acute = "\xc3\xa9";
    CHECK_EQUAL(escape_text("plain " + e_acute), "plain " + e_acute);
    CHECK_EQUAL(escape_text("a\nb\tc\\n"), "a\\nb\\tc\\\\n");
    CHECK_EQUAL(escape_text("\x1b[31m\x7f"), "\\x1b[31m\\x7f");
    CHECK_EQUAL(escape_text("\xff\xc3"), "\\xff\\xc3");
    CHECK_EQUAL(escape_text("\xc2\x9b"), "\\xc2\\x9b");

    CHECK_EQUAL(escape_json("a\"b\\c\n\x01"), "a\\\"b\\\\c\\u000a\\u0001");
    CHECK_EQUAL(escape_json("\xc2\x9b"), "\\u009b");
    CHECK_EQUAL(escape_json(e_acute + "\xff"), e_acute + "\\ufffd");

    CHECK(is_valid_utf8("\xe2\x82\xac \xf0\x9f\x98\x80"));
    CHECK(!is_valid_utf8("\xc0\xaf"));         // overlong slash
    CHECK(!is_valid_utf8("\xe0\x80\xaf"));     // overlong slash
    CHECK(!is_valid_utf8("\xf0\x80\x80\xaf")); // overlong slash
    CHECK(!is_valid_utf8("\xf0\x8f\xbf\xbf")); // overlong U+FFFF
    CHECK(is_valid_utf8("\xf0\x90\x80\x80"));  // U+10000, the first that needs 4 bytes
    CHECK(!is_valid_utf8("\xed\xa0\x80"));     // surrogate
    CHECK(!is_valid_utf8("\xf4\x90\x80\x80")); // above U+10FFFF
    CHECK(!is_valid_utf8("\xe2\x82"));         // cut short
}

static void test_output() {
    Report report;
    report.root = "r";
    report.summary.paths_checked = 2;
    report.findings = check_file(FileInfo{"r/a\n\xff", S_IFREG | 0666, true, true});
    report.summary.unreadable = {{"r/b", "Permission denied"}};

    std::ostringstream text;
    write_text(text, report);
    CHECK_EQUAL(text.str(), "[high] world-writable-file 0666 r/a\\n\\xff\n"
                            "    why: any user can change this file\n"
                            "    fix: chmod o-w\n"
                            "[unreadable] r/b: Permission denied\n"
                            "Paths checked: 2\n"
                            "Findings: 1\n"
                            "Could not read: 1\n");

    std::ostringstream json;
    write_json(json, report);
    const std::string path_fields =
        "\"path\": \"r/a\\u000a\\ufffd\", \"path_hex\": \"722f610aff\"";
    CHECK(json.str().find(path_fields) != std::string::npos);
    CHECK(json.str().find("{\"path\": \"r/b\", \"error\"") != std::string::npos);
    CHECK(json.str().find("{\n  \"root\": \"r\",\n") == 0);

    report.root = "r\xff";
    std::ostringstream odd_root;
    write_json(odd_root, report);
    CHECK(odd_root.str().find("{\n  \"root\": \"r\\ufffd\", \"root_hex\": \"72ff\",\n") == 0);
}

int main() {
    test_world_writable();
    test_special_bits();
    test_group_writable_executable();
    test_unknown_accounts();
    test_sensitive_files();
    test_rule_table();
    test_severity();
    test_exclude();
    test_one_file_system();
    test_escaping();
    test_output();
    return finish_tests();
}
