// Unit tests that need no files on disk. FileInfo values are built by hand, so
// cases that need root to create, such as files with no owner, run anywhere.

#include "accounts.h"
#include "escape.h"
#include "output.h"
#include "rules.h"
#include "scanner.h"

#include <iostream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

static int failures = 0;

static void check_equal(const std::string& actual, const std::string& expected, int line) {
    if (actual != expected) {
        std::cerr << "line " << line << ": expected <" << expected << "> but got <" << actual
                  << ">\n";
        failures++;
    }
}

static void check_true(bool ok, const char* text, int line) {
    if (!ok) {
        std::cerr << "line " << line << ": failed: " << text << "\n";
        failures++;
    }
}

#define CHECK_EQUAL(actual, expected) check_equal(actual, expected, __LINE__)
#define CHECK(...) check_true((__VA_ARGS__), #__VA_ARGS__, __LINE__)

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
    CHECK_EQUAL(rules_for(S_IFDIR | 02755), "");
}

static void test_group_writable_executable() {
    CHECK_EQUAL(rules_for(S_IFREG | 0775), "group-writable-executable");
    CHECK_EQUAL(rules_for(S_IFREG | 0664), "");
    CHECK_EQUAL(rules_for(S_IFDIR | 0775), "");
}

static void test_unknown_accounts() {
    CHECK_EQUAL(rules_for(FileInfo{"f", S_IFREG | 0644, false, true}), "unknown-owner");
    CHECK_EQUAL(rules_for(FileInfo{"f", S_IFREG | 0644, true, false}), "unknown-group");
    CHECK_EQUAL(rules_for(FileInfo{"f", S_IFLNK | 0777, false, false}),
                "unknown-owner unknown-group");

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

static void test_exclude() {
    CHECK(is_excluded("a/b/.git", {".git"}));
    CHECK(is_excluded("a/x.o", {"*.o"}));
    CHECK(!is_excluded("a/git", {".git"}));
    CHECK(is_excluded("build", {"build/"}));
    CHECK(is_excluded("proc", {"/proc"}));
    CHECK(!is_excluded("a/proc", {"/proc"}));
    CHECK(is_excluded("a/cache", {"a/cache"}));
    CHECK(is_excluded("a/cache", {"nothing", "*/cache"}));
    CHECK(!is_excluded("a/b/cache", {"*/cache"}));
    CHECK(!is_excluded("a", {}));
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
    test_escaping();
    test_output();
    if (failures == 0) {
        std::cout << "all unit tests passed\n";
    }
    return failures == 0 ? 0 : 1;
}
