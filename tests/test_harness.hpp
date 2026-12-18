#pragma once

#include <cmath>
#include <cstdlib>
#include <iostream>
#include <string>

namespace bssan::test {

inline int& fail_count() {
    static int c = 0;
    return c;
}

inline int& check_count() {
    static int c = 0;
    return c;
}

#define BSSAN_CHECK(expr)                                                                   \
    do {                                                                                    \
        ++bssan::test::check_count();                                                       \
        if (!(expr)) {                                                                      \
            ++bssan::test::fail_count();                                                    \
            std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__ << ": " << #expr << "\n"; \
        }                                                                                   \
    } while (0)

#define BSSAN_CHECK_EQ(a, b)                                                                            \
    do {                                                                                                \
        ++bssan::test::check_count();                                                                   \
        const auto& _va = (a);                                                                          \
        const auto& _vb = (b);                                                                          \
        if (!(_va == _vb)) {                                                                            \
            ++bssan::test::fail_count();                                                                \
            std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__ << ": " << #a << " == " << #b         \
                      << " (got '" << _va << "' vs '" << _vb << "')\n";                                 \
        }                                                                                               \
    } while (0)

#define BSSAN_CHECK_NEAR(a, b, eps)                                                                     \
    do {                                                                                                \
        ++bssan::test::check_count();                                                                   \
        const double _va = static_cast<double>(a);                                                      \
        const double _vb = static_cast<double>(b);                                                      \
        if (!(std::abs(_va - _vb) <= (eps))) {                                                          \
            ++bssan::test::fail_count();                                                                \
            std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__ << ": |" << _va << " - " << _vb       \
                      << "| > " << (eps) << "\n";                                                       \
        }                                                                                               \
    } while (0)

inline int finish(const char* suite_name) {
    if (fail_count() == 0) {
        std::cout << "[PASS] " << suite_name << " (" << check_count() << " checks)\n";
        return 0;
    }
    std::cerr << "[FAILED] " << suite_name << ": " << fail_count()
              << " failed out of " << check_count() << " checks\n";
    return 1;
}

}  // namespace bssan::test
