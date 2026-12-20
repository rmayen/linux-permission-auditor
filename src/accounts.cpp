#include "accounts.h"

#include <cerrno>
#include <grp.h>
#include <pwd.h>

Lookup lookup_result(bool found, int error) {
    if (found) {
        return Lookup::found;
    }
    // The manual says errno may be 0, ENOENT or ESRCH when the ID simply does not exist.
    if (error == 0 || error == ENOENT || error == ESRCH) {
        return Lookup::not_found;
    }
    return Lookup::failed;
}

Lookup look_up_user(uid_t uid) {
    errno = 0;
    const bool found = getpwuid(uid) != nullptr;
    return lookup_result(found, errno);
}

Lookup look_up_group(gid_t gid) {
    errno = 0;
    const bool found = getgrgid(gid) != nullptr;
    return lookup_result(found, errno);
}
