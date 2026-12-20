# Linux Permission Auditor

A C++17 command-line tool that scans a directory tree for risky Unix permissions: files anyone can change, setuid programs, readable private keys, files with no owner, and similar. It only reads. It never changes a permission.

It targets Linux and also builds on macOS. Windows is not supported.

## Build

Needs CMake 3.20 or newer and a C++17 compiler.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
```

## Run

```bash
./build/permission-auditor --help
./build/permission-auditor --min-severity medium --exclude .git --exclude 'build*' .
```

| Option | Meaning |
| --- | --- |
| `--json` | Write JSON instead of text |
| `--min-severity LEVEL` | Show only `low`, `medium` or `high` and above |
| `--exclude PATTERN` | Skip matching paths and everything below them. Repeatable |
| `--one-file-system` | Do not enter other mounted filesystems |

Exclude patterns use shell wildcards:

- Without a slash, a pattern matches a name at any depth: `.git`, `*.o`.
- With a slash at the start or in the middle, it is relative to the scanned path: `a/cache`, `./cache`, `/cache`.
- Absolute paths are no exception. `--exclude /proc` works when scanning `/`, but when scanning `/home`, write `/user` rather than `/home/user`.
- A slash at the end is ignored, so `cache/` still matches at any depth.
- The scanned path itself is never excluded.
- Patterns that could never match, such as `/` or `../x`, are an error.

| Exit code | Meaning |
| --- | --- |
| 0 | No findings, and everything could be read |
| 1 | Error: bad arguments, the path cannot be examined, or output failed |
| 2 | Findings. Check the "Could not read" count too, since there may be more |
| 3 | No findings, but some paths could not be read |

Findings hidden by `--min-severity` do not affect the exit code.

## Demo

```bash
mkdir -p demo/shared demo/tmp demo/locked demo/bin
touch demo/id_rsa demo/notes.txt demo/bin/tool "demo/$(printf 'odd\nname')"
chmod 777 demo/shared
chmod 1777 demo/tmp
chmod 644 demo/id_rsa demo/notes.txt
chmod 4755 demo/bin/tool
chmod 666 demo/odd*
chmod 000 demo/locked
ln -s notes.txt demo/link
./build/permission-auditor demo
```

```text
[medium] setuid-executable 4755 demo/bin/tool
    why: runs with the rights of the file's owner
    fix: chmod u-s unless the program needs it
[high] sensitive-world-readable 0644 demo/id_rsa
    why: the name suggests a key or password file, and any user can read it
    fix: chmod go-rwx, and replace the secret if it may have been read
[high] world-writable-file 0666 demo/odd\nname
    why: any user can change this file
    fix: chmod o-w
[high] world-writable-dir 0777 demo/shared
    why: any user can delete or replace entries here, and there is no sticky bit
    fix: chmod o-w, or chmod +t if it must stay shared
[unreadable] demo/locked: Permission denied
Paths checked: 10
Findings: 4
Could not read: 1
```

The sticky directory `demo/tmp` and the symlink are not reported, and the newline in the odd file name is escaped. The same finding in JSON:

```bash
./build/permission-auditor --json --exclude locked --exclude shared --exclude bin --exclude id_rsa demo
```

```json
{
  "root": "demo",
  "paths_checked": 5,
  "findings": [
    {"path": "demo/odd\u000aname", "rule": "world-writable-file", "severity": "high", "mode": "0666", "reason": "any user can change this file", "fix": "chmod o-w"}
  ],
  "unreadable": []
}
```

Clean up:

```bash
chmod 700 demo/locked
rm -r demo
```

## Rules

| ID | Severity | Matches |
| --- | --- | --- |
| `world-writable-file` | high | Regular file any user can write |
| `world-writable-dir` | high | Directory where any user can add and delete entries: write and execute for others, no sticky bit |
| `sensitive-world-readable` | high | Sensitive file name, readable by everyone |
| `sensitive-group-readable` | medium | Sensitive file name, readable by its group but not everyone |
| `setuid-executable` | medium | Executable file with the setuid bit |
| `group-writable-executable` | medium | Executable file its group can write |
| `unknown-owner` | medium | Owner ID with no user account |
| `unknown-group` | medium | Group ID with no group entry |
| `setgid-executable` | low | Group-executable file with the setgid bit |

Sensitive names: `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ecdsa_sk`, `id_ed25519`, `id_ed25519_sk`, `ssh_host_*_key`, `*.key`, `*.p12`, `*.pfx`, `.netrc`, `.git-credentials`, `.pgpass`, `.env`, `shadow`, `gshadow`.

One path can match several rules.

## Test

The end-to-end tests need Python 3 and no extra packages. Without Python, CMake prints a warning and leaves them out; everything else still builds. CI sets `-DREQUIRE_END_TO_END_TESTS=ON`, which makes a missing Python an error.

```bash
ctest --test-dir build --output-on-failure
```

With AddressSanitizer and UBSan:

```bash
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=Debug -DSANITIZE=ON
cmake --build build-asan --parallel 2
ctest --test-dir build-asan --output-on-failure
```

`tests/unit_tests.cpp` checks the rules with hand-made metadata. `tests/scan_tests.cpp` checks what happens when an account lookup fails or a directory is swapped for a symlink during a scan. `tests/end_to_end.py` runs the program on temporary trees with real modes. Only root can give a file an unused owner, so those end-to-end tests are skipped for normal users, and the rule is covered by a unit test. The `--one-file-system` end-to-end test uses `/dev` on Linux and is skipped on macOS, where a unit test covers the device check. The test for names that are not UTF-8 is skipped on filesystems that refuse them, such as APFS.

## Design decisions

- `lstat` instead of `std::filesystem`, because the standard library does not expose the owner, group or device.
- Symlinks are not followed, and their mode is ignored because Linux always shows it as 0777. The one exception is the path given on the command line.
- Rules are plain functions in a table and never touch the disk, so they can be tested with made-up files.
- A path that cannot be read is listed and counted, and has its own exit code. An incomplete scan should not look clean.
- A failed account lookup (for example, a directory server that is down) is reported as unreadable, not as an unknown owner.
- File names are escaped in both formats, so a newline in a name cannot fake a line of output. If a name is not valid UTF-8, JSON replaces the bad bytes and adds `path_hex` (or `root_hex`) with the exact bytes.

## Limitations

- It looks at mode bits only. ACLs, capabilities, SELinux, AppArmor and mount options are not checked.
- Each path is judged alone. A 0666 file inside a 0700 directory is still reported.
- Group-writable directories are not reported.
- Do not trust a scan of a tree that someone else can change while it runs. If a directory is swapped for a symlink just before it is opened, the scan refuses to follow it, but a swapped parent directory can lead the scan outside the tree and make the results misleading.
- Setuid programs such as `sudo` are normal. The finding means "check this", not "this is wrong".
- Sensitive files are matched by name, not content, so `*.key` can match harmless files and a renamed key is missed.
- World-writable sockets, pipes and devices are not reported, because many are meant to be that way.
- Paths longer than the system limit (4096 bytes on Linux, 1024 on macOS) are counted as unreadable.
- Escaping does not cover Unicode direction marks, which can make a name look different in a terminal.
- On macOS, `/` and its Data volume can report the same device number, so `--one-file-system` does not separate them.

## License

MIT. See [LICENSE](LICENSE).
