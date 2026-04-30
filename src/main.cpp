#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

struct Finding {
    std::string path;
    std::string severity;
    std::string reason;
};

bool has_permission(fs::perms value, fs::perms bit) {
    return (value & bit) != fs::perms::none;
}

int main(int argc, char* argv[]) {
    if (argc != 2) {
        std::cerr << "Usage: permission-auditor <directory>\n";
        return 1;
    }

    const fs::path root = argv[1];
    if (!fs::exists(root)) {
        std::cerr << "Directory does not exist\n";
        return 1;
    }

    std::vector<Finding> findings;
    std::size_t checked = 0;

    for (const auto& entry : fs::recursive_directory_iterator(root, fs::directory_options::skip_permission_denied)) {
        std::error_code error;
        const auto status = entry.symlink_status(error);
        if (error) {
            continue;
        }

        checked++;
        const auto permissions = status.permissions();
        const auto path = entry.path().string();
        const bool worldWrite = has_permission(permissions, fs::perms::others_write);
        const bool groupWrite = has_permission(permissions, fs::perms::group_write);
        const bool executable = has_permission(permissions, fs::perms::owner_exec) ||
                                has_permission(permissions, fs::perms::group_exec) ||
                                has_permission(permissions, fs::perms::others_exec);

        if (worldWrite) {
            findings.push_back({path, "high", "world-writable path"});
        } else if (groupWrite && executable) {
            findings.push_back({path, "medium", "group-writable executable path"});
        }
    }

    std::cout << "Paths checked: " << checked << "\n";
    std::cout << "Findings: " << findings.size() << "\n";

    for (const auto& finding : findings) {
        std::cout << "[" << finding.severity << "] " << finding.path << " - " << finding.reason << "\n";
    }

    return findings.empty() ? 0 : 2;
}
