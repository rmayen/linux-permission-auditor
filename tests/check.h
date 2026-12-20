#pragma once

#include <iostream>
#include <string>

inline int failures = 0;

inline void check_equal(const std::string& actual, const std::string& expected, int line) {
    if (actual != expected) {
        std::cerr << "line " << line << ": expected <" << expected << "> but got <" << actual
                  << ">\n";
        failures++;
    }
}

inline void check_true(bool ok, const char* text, int line) {
    if (!ok) {
        std::cerr << "line " << line << ": failed: " << text << "\n";
        failures++;
    }
}

#define CHECK_EQUAL(actual, expected) check_equal(actual, expected, __LINE__)
#define CHECK(...) check_true((__VA_ARGS__), #__VA_ARGS__, __LINE__)

// Returns the exit code for main.
inline int finish_tests() {
    if (failures == 0) {
        std::cout << "all tests passed\n";
    }
    return failures == 0 ? 0 : 1;
}
