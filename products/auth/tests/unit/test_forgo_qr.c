/*
    test_forgo_qr.c
    ----------------
    Unit tests for forgo_qr: QR code encoding and output.
*/

#include "test_framework.h"
#include "forgo_qr.h"

#include <string.h>

/* ========================================================================= */
/*  Basic encoding                                                           */
/* ========================================================================= */

TEST(qr_encode_short) {
    ForgoQR qr;
    ASSERT_EQ(forgo_qr_encode(&qr, "HELLO"), 0);
    ASSERT(qr.version >= 1);
    ASSERT(qr.size >= 21); /* version 1 = 21x21 */
    ASSERT(qr.size <= FORGO_QR_MAX_MODULES);
}

TEST(qr_encode_url) {
    ForgoQR qr;
    ASSERT_EQ(forgo_qr_encode(&qr, "http://localhost:8080/oauth/device"), 0);
    ASSERT(qr.version >= 1);
    ASSERT(qr.version <= 10);
}

TEST(qr_encode_long_url) {
    ForgoQR qr;
    ASSERT_EQ(forgo_qr_encode(&qr, "https://auth.example.com/oauth/device?client_id=my-app&scope=openid+profile"), 0);
    ASSERT(qr.version >= 1);
    ASSERT(qr.version <= 10);
}

TEST(qr_encode_too_long) {
    /* Build a string longer than version 10 can hold (>271 bytes) */
    char data[300];
    memset(data, 'A', 299);
    data[299] = '\0';
    ForgoQR qr;
    ASSERT_EQ(forgo_qr_encode(&qr, data), -1);
}

/* ========================================================================= */
/*  Grid validity                                                            */
/* ========================================================================= */

TEST(qr_finder_patterns) {
    ForgoQR qr;
    ASSERT_EQ(forgo_qr_encode(&qr, "TEST"), 0);

    /* Top-left finder pattern: 7x7, first row should be all dark */
    for (int c = 0; c < 7; c++)
        ASSERT_EQ(qr.grid[0][c], 1);

    /* Top-right finder pattern */
    for (int c = qr.size - 7; c < qr.size; c++)
        ASSERT_EQ(qr.grid[0][c], 1);

    /* Bottom-left finder pattern */
    for (int c = 0; c < 7; c++)
        ASSERT_EQ(qr.grid[qr.size - 1][c], 1);
}

TEST(qr_grid_only_binary) {
    ForgoQR qr;
    ASSERT_EQ(forgo_qr_encode(&qr, "binary check"), 0);
    for (int r = 0; r < qr.size; r++)
        for (int c = 0; c < qr.size; c++)
            ASSERT(qr.grid[r][c] == 0 || qr.grid[r][c] == 1);
}

/* ========================================================================= */
/*  UTF-8 output                                                             */
/* ========================================================================= */

TEST(qr_print_utf8) {
    ForgoQR qr;
    ASSERT_EQ(forgo_qr_encode(&qr, "PRINT"), 0);
    /* Just verify it doesn't crash — output goes to /dev/null */
    FILE *null = fopen("/dev/null", "w");
    if (null) {
        forgo_qr_print_utf8(&qr, null);
        fclose(null);
    }
}

/* ========================================================================= */
/*  Deterministic output                                                     */
/* ========================================================================= */

TEST(qr_deterministic) {
    ForgoQR a, b;
    ASSERT_EQ(forgo_qr_encode(&a, "deterministic"), 0);
    ASSERT_EQ(forgo_qr_encode(&b, "deterministic"), 0);
    ASSERT_EQ(a.version, b.version);
    ASSERT_EQ(a.size, b.size);
    ASSERT_EQ(memcmp(a.grid, b.grid, sizeof(a.grid)), 0);
}

/* ========================================================================= */
/*  Main                                                                     */
/* ========================================================================= */

int main(void) {
    fprintf(stderr, "\n=== forgo_qr tests ===\n\n");

    RUN(qr_encode_short);
    RUN(qr_encode_url);
    RUN(qr_encode_long_url);
    RUN(qr_encode_too_long);
    RUN(qr_finder_patterns);
    RUN(qr_grid_only_binary);
    RUN(qr_print_utf8);
    RUN(qr_deterministic);

    return test_summary();
}
