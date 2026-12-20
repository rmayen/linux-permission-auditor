#pragma once

#include <sys/types.h>

// "failed" means the account database could not answer (for example, LDAP is
// down). That must not be mistaken for "no such account".
enum class Lookup { found, not_found, failed };

Lookup look_up_user(uid_t uid);
Lookup look_up_group(gid_t gid);
