# Linux Permission Auditor

A C++ command-line tool that recursively checks a directory for risky file permissions such as world-writable paths and group-writable executables.

## Why It Matters

Overly permissive files can create security risks, especially on shared Linux systems. This tool helps identify paths that should be reviewed.

## Build

```bash
g++ -std=c++17 -Wall -Wextra -pedantic -static src/main.cpp -o permission-auditor
```

Windows PowerShell:

```powershell
g++ -std=c++17 -Wall -Wextra -pedantic -static src/main.cpp -o permission-auditor.exe
```

## Run

```bash
./permission-auditor /path/to/audit
```

Windows PowerShell:

```powershell
.\permission-auditor.exe .
```

## Findings

- `high`: world-writable path
- `medium`: group-writable executable path

## Notes

This project is most useful on Linux or WSL because Unix permission bits are the main target. It still builds on Windows for portability.
