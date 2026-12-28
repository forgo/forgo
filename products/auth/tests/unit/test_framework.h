/*
    test_framework.h
    ----------------
    Minimal, zero-dependency unit test framework in pure C11.

    Usage:
        #include "test_framework.h"

        TEST(my_test) {
            ASSERT_EQ(1 + 1, 2);
            ASSERT_STR_EQ("hello", "hello");
        }

        int main(void) {
            RUN(my_test);
            return test_summary();
        }
*/

#ifndef TEST_FRAMEWORK_H
#define TEST_FRAMEWORK_H

/* Enable POSIX extensions (setenv, unsetenv, etc.) on all platforms. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>
#include <unistd.h>

/* ---- Counters ---- */

static int tf_passed = 0;
static int tf_failed = 0;
static int tf_assertions = 0;
static const char *tf_current_test = NULL;

/* ---- Colors (auto-detect terminal) ---- */

static const char *tf_green(void)  { return isatty(1) ? "\033[32m" : ""; }
static const char *tf_red(void)    { return isatty(1) ? "\033[31m" : ""; }
static const char *tf_reset(void)  { return isatty(1) ? "\033[0m"  : ""; }

/* ---- Core macros ---- */

#define TEST(name) static void test_##name(void)

#define RUN(name) do { \
    tf_current_test = #name; \
    int _before = tf_failed; \
    test_##name(); \
    if (tf_failed == _before) { \
        tf_passed++; \
        fprintf(stderr, "  %sPASS%s  %s\n", tf_green(), tf_reset(), #name); \
    } \
} while (0)

#define ASSERT(expr) do { \
    tf_assertions++; \
    if (!(expr)) { \
        tf_failed++; \
        fprintf(stderr, "  %sFAIL%s  %s  (%s:%d: %s)\n", \
                tf_red(), tf_reset(), tf_current_test, __FILE__, __LINE__, #expr); \
        return; \
    } \
} while (0)

#define ASSERT_EQ(a, b) do { \
    tf_assertions++; \
    long long _a = (long long)(a), _b = (long long)(b); \
    if (_a != _b) { \
        tf_failed++; \
        fprintf(stderr, "  %sFAIL%s  %s  (%s:%d: %s == %s => %lld != %lld)\n", \
                tf_red(), tf_reset(), tf_current_test, __FILE__, __LINE__, \
                #a, #b, _a, _b); \
        return; \
    } \
} while (0)

#define ASSERT_NEQ(a, b) do { \
    tf_assertions++; \
    long long _a = (long long)(a), _b = (long long)(b); \
    if (_a == _b) { \
        tf_failed++; \
        fprintf(stderr, "  %sFAIL%s  %s  (%s:%d: %s != %s => both %lld)\n", \
                tf_red(), tf_reset(), tf_current_test, __FILE__, __LINE__, \
                #a, #b, _a); \
        return; \
    } \
} while (0)

#define ASSERT_STR_EQ(a, b) do { \
    tf_assertions++; \
    const char *_a = (a), *_b = (b); \
    if (!_a || !_b || strcmp(_a, _b) != 0) { \
        tf_failed++; \
        fprintf(stderr, "  %sFAIL%s  %s  (%s:%d: \"%s\" != \"%s\")\n", \
                tf_red(), tf_reset(), tf_current_test, __FILE__, __LINE__, \
                _a ? _a : "(null)", _b ? _b : "(null)"); \
        return; \
    } \
} while (0)

#define ASSERT_MEM_EQ(a, b, len) do { \
    tf_assertions++; \
    if (memcmp((a), (b), (len)) != 0) { \
        tf_failed++; \
        fprintf(stderr, "  %sFAIL%s  %s  (%s:%d: memcmp failed for %zu bytes)\n", \
                tf_red(), tf_reset(), tf_current_test, __FILE__, __LINE__, \
                (size_t)(len)); \
        return; \
    } \
} while (0)

#define ASSERT_NOT_NULL(ptr) do { \
    tf_assertions++; \
    if ((ptr) == NULL) { \
        tf_failed++; \
        fprintf(stderr, "  %sFAIL%s  %s  (%s:%d: %s is NULL)\n", \
                tf_red(), tf_reset(), tf_current_test, __FILE__, __LINE__, #ptr); \
        return; \
    } \
} while (0)

#define ASSERT_NULL(ptr) do { \
    tf_assertions++; \
    if ((ptr) != NULL) { \
        tf_failed++; \
        fprintf(stderr, "  %sFAIL%s  %s  (%s:%d: %s is not NULL)\n", \
                tf_red(), tf_reset(), tf_current_test, __FILE__, __LINE__, #ptr); \
        return; \
    } \
} while (0)

/* ---- Summary ---- */

static int test_summary(void) {
    fprintf(stderr, "\n  %d passed, %d failed (%d assertions)\n\n",
            tf_passed, tf_failed, tf_assertions);
    return tf_failed > 0 ? 1 : 0;
}

/* ---- Hex helper for test vectors ---- */

static int hex_to_bytes(const char *hex, uint8_t *out, size_t out_cap) {
    size_t len = strlen(hex);
    if (len % 2 != 0 || len / 2 > out_cap) return -1;
    for (size_t i = 0; i < len; i += 2) {
        unsigned int byte;
        if (sscanf(hex + i, "%2x", &byte) != 1) return -1;
        out[i / 2] = (uint8_t)byte;
    }
    return (int)(len / 2);
}

/* Suppress unused-function warnings when not all macros are used */
static inline void tf_suppress_unused(void) {
    (void)tf_green; (void)tf_red; (void)tf_reset;
    (void)test_summary; (void)hex_to_bytes;
    (void)tf_suppress_unused;
}

#endif /* TEST_FRAMEWORK_H */
