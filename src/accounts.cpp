#include "accounts.h"

#include <cerrno>
#include <grp.h>
#include <pwd.h>

namespace {

// The manual says errno may be 0, ENOENT or ESRCH when the ID simply does not exist.
Lookup result_from_errno() {
    if (errno == 0 || errno == ENOENT || errno == ESRCH) {
        return Lookup::not_found;
    }
    return Lookup::failed;
}

} // namespace

Lookup look_up_user(uid_t uid) {
    errno = 0;
    return getpwuid(uid) != nullptr ? Lookup::found : result_from_errno();
}

Lookup look_up_group(gid_t gid) {
    errno = 0;
    return getgrgid(gid) != nullptr ? Lookup::found : result_from_errno();
}
