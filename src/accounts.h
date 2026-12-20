#pragma once

#include <sys/types.h>

// "failed" means the account database could not answer (for example, LDAP is
// down). That must not be mistaken for "no such account".
enum class Lookup { found, not_found, failed };

Lookup look_up_user(uid_t uid);
Lookup look_up_group(gid_t gid);

// Turns the outcome of getpwuid or getgrgid into a Lookup. Separate so that the
// error cases can be tested.
Lookup lookup_result(bool found, int error);

// The lookups a scan uses. Tests replace them to simulate a broken database.
struct AccountLookups {
    Lookup (*user)(uid_t) = look_up_user;
    Lookup (*group)(gid_t) = look_up_group;
};
