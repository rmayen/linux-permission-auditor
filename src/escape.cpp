#include "escape.h"

#include <cstddef>

namespace {

const char hex_digits[] = "0123456789abcdef";

std::string hex_byte(unsigned char byte) {
    return {hex_digits[byte >> 4], hex_digits[byte & 0x0f]};
}

// Length of the valid UTF-8 character starting at position i, or 0 if there is
// none. Rejects overlong forms, surrogates and values above U+10FFFF.
std::size_t utf8_length(const std::string& text, std::size_t i) {
    const auto byte = [&](std::size_t offset) -> unsigned {
        return i + offset < text.size() ? static_cast<unsigned char>(text[i + offset]) : 0;
    };
    const auto continues = [&](std::size_t offset) { return (byte(offset) & 0xc0) == 0x80; };

    const unsigned first = byte(0);
    const unsigned second = byte(1);
    if (first < 0x80) {
        return 1;
    }
    if (first >= 0xc2 && first <= 0xdf && continues(1)) {
        return 2;
    }
    if (first >= 0xe0 && first <= 0xef && continues(1) && continues(2)) {
        const bool overlong = first == 0xe0 && second < 0xa0;
        const bool surrogate = first == 0xed && second >= 0xa0;
        return overlong || surrogate ? 0 : 3;
    }
    if (first >= 0xf0 && first <= 0xf4 && continues(1) && continues(2) && continues(3)) {
        const bool overlong = first == 0xf0 && second < 0x90;
        const bool too_large = first == 0xf4 && second >= 0x90;
        return overlong || too_large ? 0 : 4;
    }
    return 0;
}

// U+0000-U+001F, U+007F, and U+0080-U+009F (which some terminals also obey).
bool is_control(const std::string& character) {
    const unsigned char first = static_cast<unsigned char>(character[0]);
    if (character.size() == 1) {
        return first < 0x20 || first == 0x7f;
    }
    return first == 0xc2 && static_cast<unsigned char>(character[1]) < 0xa0;
}

} // namespace

std::string escape_text(const std::string& text) {
    std::string result;
    std::size_t i = 0;
    while (i < text.size()) {
        const std::size_t length = utf8_length(text, i);
        const std::string character = text.substr(i, length == 0 ? 1 : length);
        i += character.size();

        if (character == "\\") {
            result += "\\\\";
        } else if (character == "\n") {
            result += "\\n";
        } else if (character == "\t") {
            result += "\\t";
        } else if (length == 0 || is_control(character)) {
            for (char byte : character) {
                result += "\\x" + hex_byte(static_cast<unsigned char>(byte));
            }
        } else {
            result += character;
        }
    }
    return result;
}

std::string escape_json(const std::string& text) {
    std::string result;
    std::size_t i = 0;
    while (i < text.size()) {
        const std::size_t length = utf8_length(text, i);
        const std::string character = text.substr(i, length == 0 ? 1 : length);
        i += character.size();

        if (length == 0) {
            result += "\\ufffd";
        } else if (character == "\"" || character == "\\") {
            result += "\\" + character;
        } else if (is_control(character)) {
            // The last byte equals the code point for every control character.
            result += "\\u00" + hex_byte(static_cast<unsigned char>(character.back()));
        } else {
            result += character;
        }
    }
    return result;
}

bool is_valid_utf8(const std::string& text) {
    std::size_t i = 0;
    while (i < text.size()) {
        const std::size_t length = utf8_length(text, i);
        if (length == 0) {
            return false;
        }
        i += length;
    }
    return true;
}

std::string to_hex(const std::string& bytes) {
    std::string result;
    for (char byte : bytes) {
        result += hex_byte(static_cast<unsigned char>(byte));
    }
    return result;
}
