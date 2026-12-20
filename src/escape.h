#pragma once

#include <string>

// A Linux file name can hold any byte except slash and NUL, so names are escaped
// before printing. Otherwise a newline could fake an extra line of output.

// For the terminal: control characters, invalid UTF-8 and backslashes become
// visible escapes such as \n or \xff.
std::string escape_text(const std::string& text);

// For the inside of a JSON string. JSON cannot hold raw bytes, so each byte of
// invalid UTF-8 becomes U+FFFD.
std::string escape_json(const std::string& text);

bool is_valid_utf8(const std::string& text);

std::string to_hex(const std::string& bytes);
