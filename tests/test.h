#pragma once

#include <cstdio>
#include <cstdlib>
#include <string>
#include <string_view>

namespace lzrc::test {

inline int failures = 0;
inline int checks = 0;

inline void fail(const char* file, int line, std::string_view message) {
    ++failures;
    std::fprintf(stderr, "%s:%d: check failed: %.*s\n",
                 file, line, static_cast<int>(message.size()), message.data());
}

inline void pass() {
    ++checks;
}

inline int summary(const char* name) {
    if (failures == 0) {
        std::printf("%s: %d checks passed\n", name, checks);
        return 0;
    }
    std::printf("%s: %d of %d checks failed\n", name, failures, checks);
    return 1;
}

} // namespace lzrc::test

#define CHECK(condition)                                                     \
    do {                                                                     \
        if (!(condition)) {                                                  \
            ::lzrc::test::fail(__FILE__, __LINE__, #condition);              \
        } else {                                                             \
            ::lzrc::test::pass();                                            \
        }                                                                    \
    } while (false)

#define CHECK_MESSAGE(condition, message)                                    \
    do {                                                                     \
        if (!(condition)) {                                                  \
            ::lzrc::test::fail(__FILE__, __LINE__, message);                 \
        } else {                                                             \
            ::lzrc::test::pass();                                            \
        }                                                                    \
    } while (false)
