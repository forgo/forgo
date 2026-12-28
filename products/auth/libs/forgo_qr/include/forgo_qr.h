/*
    forgo_qr.h
    ----------
    Minimal QR Code encoder for terminal output.

    Supports byte-mode encoding, error correction level L,
    versions 1–10 (up to 271 bytes of data).

    Zero external dependencies. No dynamic allocation.

    Usage:
      ForgoQR qr;
      if (forgo_qr_encode(&qr, "https://example.com/device") == 0) {
          forgo_qr_print_utf8(&qr, stdout);
      }
*/

#ifndef FORGO_QR_H
#define FORGO_QR_H

#include <stdio.h>

/* Maximum QR module size (Version 10 = 57x57) */
#define FORGO_QR_MAX_MODULES 57

typedef struct {
  int version; /* QR version (1–10) */
  int size;    /* modules per side  */
  unsigned char grid[FORGO_QR_MAX_MODULES][FORGO_QR_MAX_MODULES]; /* 1=dark */
} ForgoQR;

/*
 * Encode data into a QR code. Automatically selects the smallest
 * version that fits. Returns 0 on success, -1 if data too long.
 */
int forgo_qr_encode(ForgoQR *qr, const char *data);

/*
 * Print the QR code to a FILE using UTF-8 half-block characters.
 * Two module rows map to one terminal line for compact output.
 * Includes a quiet zone (4 modules).
 */
void forgo_qr_print_utf8(const ForgoQR *qr, FILE *f);

#endif /* FORGO_QR_H */
