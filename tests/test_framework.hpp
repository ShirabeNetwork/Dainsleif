// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Lightweight self-contained C++20 unit test harness

#pragma once

#include <cstdio>
#include <exception>
#include <functional>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace dainsleif::test {

struct TestCase {
    std::string name;
    std::function<void()> fn;
};

inline std::vector<TestCase>& Registry() {
    static std::vector<TestCase> cases;
    return cases;
}

struct Registrar {
    Registrar(const char* name, std::function<void()> fn) {
        Registry().push_back(TestCase{name, std::move(fn)});
    }
};

struct AssertionFailure : std::runtime_error {
    using std::runtime_error::runtime_error;
};

inline int RunAllTests() {
    int passed = 0;
    int failed = 0;
    for (const auto& tc : Registry()) {
        try {
            tc.fn();
            ++passed;
            std::printf("[PASS] %s\n", tc.name.c_str());
        } catch (const std::exception& ex) {
            ++failed;
            std::fprintf(stderr, "[FAIL] %s: %s\n", tc.name.c_str(), ex.what());
        } catch (...) {
            ++failed;
            std::fprintf(stderr, "[FAIL] %s: unknown exception\n", tc.name.c_str());
        }
    }
    std::printf("\nSummary: %d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}

}  // namespace dainsleif::test

#define DAINSLEIF_TEST(TestName)                                                      \
    static void TestFn_##TestName();                                                  \
    static ::dainsleif::test::Registrar Registrar_##TestName(#TestName,               \
                                                             TestFn_##TestName);      \
    static void TestFn_##TestName()

#define EXPECT_TRUE(cond)                                                             \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::ostringstream _oss;                                                  \
            _oss << __FILE__ << ":" << __LINE__ << " EXPECT_TRUE(" #cond ") failed";  \
            throw ::dainsleif::test::AssertionFailure(_oss.str());                    \
        }                                                                             \
    } while (false)

#define EXPECT_FALSE(cond) EXPECT_TRUE(!(cond))

#define EXPECT_EQ(a, b)                                                               \
    do {                                                                              \
        const auto& _a = (a);                                                         \
        const auto& _b = (b);                                                         \
        if (!(_a == _b)) {                                                            \
            std::ostringstream _oss;                                                  \
            _oss << __FILE__ << ":" << __LINE__ << " EXPECT_EQ(" #a ", " #b           \
                 << ") failed";                                                       \
            throw ::dainsleif::test::AssertionFailure(_oss.str());                    \
        }                                                                             \
    } while (false)

#define EXPECT_NE(a, b)                                                               \
    do {                                                                              \
        const auto& _a = (a);                                                         \
        const auto& _b = (b);                                                         \
        if (_a == _b) {                                                               \
            std::ostringstream _oss;                                                  \
            _oss << __FILE__ << ":" << __LINE__ << " EXPECT_NE(" #a ", " #b           \
                 << ") failed";                                                       \
            throw ::dainsleif::test::AssertionFailure(_oss.str());                    \
        }                                                                             \
    } while (false)
