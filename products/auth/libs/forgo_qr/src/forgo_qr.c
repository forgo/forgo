/*
    forgo_qr.c
    ----------
    Minimal QR Code encoder: byte mode, ECC level L, versions 1–10.

    References:
      ISO/IEC 18004:2015 — QR Code specification
      Thonky QR Code Tutorial — thonky.com/qr-code-tutorial

    No dynamic allocation. No external dependencies.
*/

#include "forgo_qr.h"
#include <string.h>

/* ========================================================================= */
/*  Version tables (Level L only, versions 1–10)                             */
/* ========================================================================= */

/* Total codewords per version */
static const int total_cw[] = {0,   26,  44,  70,  100, 134,
                               172, 196, 242, 292, 346};

/* EC codewords per block for Level L */
static const int ec_per_block[] = {0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18};

/* Number of EC blocks for Level L */
static const int num_blocks[] = {0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4};

/* Data codewords capacity = total - (ec_per_block * num_blocks) */
static int data_capacity(int ver) {
  return total_cw[ver] - ec_per_block[ver] * num_blocks[ver];
}

/* Alignment pattern center coordinates (only needed for v >= 2) */
static const int align_pos[][2] = {
    {0, 0},  {0, 0},   {18, 0},  {22, 0},  {26, 0},  {30, 0},
    {34, 0}, {22, 38}, {24, 42}, {26, 46}, {28, 50},
};
/* Number of alignment positions per version */
static const int align_count[] = {0, 0, 1, 1, 1, 1, 1, 2, 2, 2, 2};

/* ========================================================================= */
/*  GF(256) arithmetic for Reed-Solomon                                      */
/* ========================================================================= */

static unsigned char gf_exp[512]; /* antilog */
static unsigned char gf_log[256]; /* log     */
static int gf_init_done;

static void gf_init(void) {
  if (gf_init_done)
    return;
  int x = 1;
  for (int i = 0; i < 255; i++) {
    gf_exp[i] = (unsigned char)x;
    gf_log[x] = (unsigned char)i;
    x <<= 1;
    if (x & 0x100)
      x ^= 0x11d; /* x^8 + x^4 + x^3 + x^2 + 1 */
  }
  for (int i = 255; i < 512; i++)
    gf_exp[i] = gf_exp[i - 255];
  gf_init_done = 1;
}

static unsigned char gf_mul(unsigned char a, unsigned char b) {
  if (a == 0 || b == 0)
    return 0;
  return gf_exp[gf_log[a] + gf_log[b]];
}

/* ========================================================================= */
/*  Reed-Solomon EC generation                                               */
/* ========================================================================= */

static void rs_gen_poly(int nsym, unsigned char *poly) {
  memset(poly, 0, (size_t)(nsym + 1));
  poly[0] = 1;
  for (int i = 0; i < nsym; i++) {
    for (int j = nsym; j > 0; j--) {
      poly[j] = poly[j - 1] ^ gf_mul(poly[j], gf_exp[i]);
    }
    poly[0] = gf_mul(poly[0], gf_exp[i]);
  }
}

static void rs_encode(const unsigned char *data, int data_len, int nsym,
                      unsigned char *ecc) {
  unsigned char gen[31]; /* max 30 EC codewords + 1 */
  rs_gen_poly(nsym, gen);

  unsigned char msg[512];
  memset(msg, 0, sizeof(msg));
  memcpy(msg, data, (size_t)data_len);

  for (int i = 0; i < data_len; i++) {
    unsigned char coef = msg[i];
    if (coef != 0) {
      for (int j = 0; j <= nsym; j++) {
        msg[i + j] ^= gf_mul(gen[j], coef);
      }
    }
  }
  memcpy(ecc, msg + data_len, (size_t)nsym);
}

/* ========================================================================= */
/*  Bit stream                                                               */
/* ========================================================================= */

typedef struct {
  unsigned char buf[512];
  int bit_pos;
} BitStream;

static void bs_init(BitStream *bs) {
  memset(bs, 0, sizeof(*bs));
}

static void bs_put(BitStream *bs, int val, int nbits) {
  for (int i = nbits - 1; i >= 0; i--) {
    int byte_idx = bs->bit_pos >> 3;
    int bit_idx = 7 - (bs->bit_pos & 7);
    if ((val >> i) & 1)
      bs->buf[byte_idx] |= (unsigned char)(1 << bit_idx);
    bs->bit_pos++;
  }
}

/* ========================================================================= */
/*  Module placement                                                         */
/* ========================================================================= */

#define MOD_DATA 0
#define MOD_FUNC 2 /* function pattern — don't overwrite */

typedef struct {
  unsigned char mod[FORGO_QR_MAX_MODULES][FORGO_QR_MAX_MODULES]; /* 0/1 */
  unsigned char func[FORGO_QR_MAX_MODULES]
                    [FORGO_QR_MAX_MODULES]; /* MOD_FUNC if reserved */
  int size;
} QRMatrix;

static void set_module(QRMatrix *m, int r, int c, int dark) {
  m->mod[r][c] = (unsigned char)dark;
  m->func[r][c] = MOD_FUNC;
}

static void place_finder(QRMatrix *m, int row, int col) {
  for (int r = -1; r <= 7; r++) {
    for (int c = -1; c <= 7; c++) {
      int rr = row + r, cc = col + c;
      if (rr < 0 || rr >= m->size || cc < 0 || cc >= m->size)
        continue;
      int dark = 0;
      if (r >= 0 && r <= 6 && c >= 0 && c <= 6) {
        if (r == 0 || r == 6 || c == 0 || c == 6)
          dark = 1;
        else if (r >= 2 && r <= 4 && c >= 2 && c <= 4)
          dark = 1;
      }
      set_module(m, rr, cc, dark);
    }
  }
}

static void place_alignment(QRMatrix *m, int row, int col) {
  for (int r = -2; r <= 2; r++) {
    for (int c = -2; c <= 2; c++) {
      int dark = (r == -2 || r == 2 || c == -2 || c == 2 || (r == 0 && c == 0));
      set_module(m, row + r, col + c, dark);
    }
  }
}

static void place_timing(QRMatrix *m) {
  for (int i = 8; i < m->size - 8; i++) {
    if (m->func[6][i] != MOD_FUNC)
      set_module(m, 6, i, (i & 1) == 0);
    if (m->func[i][6] != MOD_FUNC)
      set_module(m, i, 6, (i & 1) == 0);
  }
}

/* Reserve format info areas (filled after masking) */
static void reserve_format(QRMatrix *m) {
  for (int i = 0; i < 8; i++) {
    if (m->func[8][i] != MOD_FUNC)
      set_module(m, 8, i, 0);
    if (m->func[i][8] != MOD_FUNC)
      set_module(m, i, 8, 0);
  }
  set_module(m, 8, 8, 0);
  /* Right side */
  for (int i = 0; i < 8; i++) {
    if (m->func[8][m->size - 1 - i] != MOD_FUNC)
      set_module(m, 8, m->size - 1 - i, 0);
  }
  /* Bottom */
  for (int i = 0; i < 7; i++) {
    if (m->func[m->size - 1 - i][8] != MOD_FUNC)
      set_module(m, m->size - 1 - i, 8, 0);
  }
  /* Dark module */
  set_module(m, m->size - 8, 8, 1);
}

static void init_matrix(QRMatrix *m, int version) {
  m->size = 17 + version * 4;
  memset(m->mod, 0, sizeof(m->mod));
  memset(m->func, 0, sizeof(m->func));

  /* Finder patterns */
  place_finder(m, 0, 0);
  place_finder(m, 0, m->size - 7);
  place_finder(m, m->size - 7, 0);

  /* Alignment patterns */
  if (version >= 2 && version <= 10) {
    int n = align_count[version];
    int positions[2];
    positions[0] = 6;
    if (n == 1) {
      positions[1] = align_pos[version][0];
      /* Single alignment at (pos, pos), avoiding finders */
      int cr = positions[1], cc = positions[1];
      if (m->func[cr][cc] != MOD_FUNC)
        place_alignment(m, cr, cc);
    } else if (n == 2) {
      positions[1] = align_pos[version][1];
      /* Place at all intersections avoiding finders */
      int coords[] = {6, align_pos[version][0], align_pos[version][1]};
      for (int i = 0; i < 3; i++) {
        for (int j = 0; j < 3; j++) {
          if (m->func[coords[i]][coords[j]] == MOD_FUNC)
            continue;
          place_alignment(m, coords[i], coords[j]);
        }
      }
    }
  }

  /* Timing patterns */
  place_timing(m);

  /* Reserve format areas */
  reserve_format(m);
}

/* ========================================================================= */
/*  Data placement (two-column zigzag)                                       */
/* ========================================================================= */

static void place_data(QRMatrix *m, const unsigned char *codewords,
                       int num_cw) {
  int bit_idx = 0;
  int total_bits = num_cw * 8;
  int right = 1; /* start on right column of pair */

  for (int col = m->size - 1; col >= 0; col -= 2) {
    if (col == 6)
      col = 5; /* skip timing column */

    for (int cnt = 0; cnt < m->size; cnt++) {
      int row = (right) ? (m->size - 1 - cnt) : cnt;
      right = !right;

      for (int dc = 0; dc <= 1; dc++) {
        int c = col - dc;
        if (c < 0)
          continue;
        if (m->func[row][c] == MOD_FUNC)
          continue;
        if (bit_idx < total_bits) {
          int byte_i = bit_idx >> 3;
          int bit_i = 7 - (bit_idx & 7);
          m->mod[row][c] = (unsigned char)((codewords[byte_i] >> bit_i) & 1);
          bit_idx++;
        }
      }
    }
    /* After processing a column pair, flip direction */
    right = !right;
  }
}

/* ========================================================================= */
/*  Masking                                                                  */
/* ========================================================================= */

typedef int (*MaskFn)(int, int);

static int mask0(int r, int c) {
  return ((r + c) & 1) == 0;
}
static int mask1(int r, int c) {
  (void)c;
  return (r & 1) == 0;
}
static int mask2(int r, int c) {
  (void)r;
  return c % 3 == 0;
}
static int mask3(int r, int c) {
  return (r + c) % 3 == 0;
}
static int mask4(int r, int c) {
  return ((r / 2 + c / 3) & 1) == 0;
}
static int mask5(int r, int c) {
  return (r * c) % 2 + (r * c) % 3 == 0;
}
static int mask6(int r, int c) {
  return (((r * c) % 2 + (r * c) % 3) & 1) == 0;
}
static int mask7(int r, int c) {
  return (((r + c) % 2 + (r * c) % 3) & 1) == 0;
}

static MaskFn masks[8] = {mask0, mask1, mask2, mask3,
                          mask4, mask5, mask6, mask7};

static void apply_mask(QRMatrix *m, int mask_id) {
  MaskFn fn = masks[mask_id];
  for (int r = 0; r < m->size; r++) {
    for (int c = 0; c < m->size; c++) {
      if (m->func[r][c] == MOD_FUNC)
        continue;
      if (fn(r, c))
        m->mod[r][c] ^= 1;
    }
  }
}

/* Penalty scoring (simplified — enough to pick a reasonable mask) */
static int score_mask(const QRMatrix *m) {
  int penalty = 0;
  int s = m->size;

  /* Rule 1: runs of same color (horizontal + vertical) */
  for (int r = 0; r < s; r++) {
    int run = 1;
    for (int c = 1; c < s; c++) {
      if (m->mod[r][c] == m->mod[r][c - 1]) {
        run++;
      } else {
        if (run >= 5)
          penalty += run - 2;
        run = 1;
      }
    }
    if (run >= 5)
      penalty += run - 2;
  }
  for (int c = 0; c < s; c++) {
    int run = 1;
    for (int r = 1; r < s; r++) {
      if (m->mod[r][c] == m->mod[r - 1][c]) {
        run++;
      } else {
        if (run >= 5)
          penalty += run - 2;
        run = 1;
      }
    }
    if (run >= 5)
      penalty += run - 2;
  }

  /* Rule 2: 2x2 blocks of same color */
  for (int r = 0; r < s - 1; r++) {
    for (int c = 0; c < s - 1; c++) {
      int v = m->mod[r][c];
      if (v == m->mod[r][c + 1] && v == m->mod[r + 1][c] &&
          v == m->mod[r + 1][c + 1])
        penalty += 3;
    }
  }

  return penalty;
}

/* ========================================================================= */
/*  Format info                                                              */
/* ========================================================================= */

/* Format string for Level L (error correction indicator = 01) */
static void write_format(QRMatrix *m, int mask_id) {
  /* 5-bit format data: ECC level (01 for L) + mask pattern (3 bits) */
  int data = (0x01 << 3) | mask_id;

  /* BCH(15,5) encoding with generator 10100110111 */
  int format = data << 10;
  int gen = 0x537; /* 10100110111 */
  for (int i = 14; i >= 10; i--) {
    if (format & (1 << i))
      format ^= gen << (i - 10);
  }
  format = (data << 10) | format;

  /* XOR with mask pattern 101010000010010 */
  format ^= 0x5412;

  /* Place around finders */
  /* Horizontal (row 8) */
  static const int h_cols[] = {0, 1, 2, 3, 4, 5, 7, 8};
  for (int i = 0; i < 8; i++)
    m->mod[8][h_cols[i]] = (unsigned char)((format >> (14 - i)) & 1);
  for (int i = 0; i < 7; i++)
    m->mod[8][m->size - 7 + i] = (unsigned char)((format >> (6 - i)) & 1);

  /* Vertical (column 8) */
  static const int v_rows[] = {0, 1, 2, 3, 4, 5, 7, 8};
  for (int i = 0; i < 8; i++)
    m->mod[v_rows[7 - i]][8] = (unsigned char)((format >> (14 - i)) & 1);
  for (int i = 0; i < 7; i++)
    m->mod[m->size - 1 - i][8] = (unsigned char)((format >> (7 + i)) & 1);
}

/* ========================================================================= */
/*  Public API                                                               */
/* ========================================================================= */

int forgo_qr_encode(ForgoQR *qr, const char *data) {
  gf_init();
  memset(qr, 0, sizeof(*qr));

  int data_len = (int)strlen(data);

  /* Select version (byte mode: 4-bit mode + length + data) */
  int version = 0;
  for (int v = 1; v <= 10; v++) {
    int cap = data_capacity(v);
    /* Byte mode overhead: 4 bits mode + 8 bits length (v1-9) or 16 bits (v10+) + 4 bits terminator */
    int len_bits = (v <= 9) ? 8 : 16;
    int overhead_bytes = (4 + len_bits + 4 + 7) / 8; /* round up */
    if (data_len + overhead_bytes <= cap) {
      version = v;
      break;
    }
  }
  if (version == 0)
    return -1; /* data too long */

  qr->version = version;
  qr->size = 17 + version * 4;

  /* Encode data bits */
  BitStream bs;
  bs_init(&bs);

  /* Mode indicator: 0100 = byte mode */
  bs_put(&bs, 0x4, 4);

  /* Character count */
  int len_bits = (version <= 9) ? 8 : 16;
  bs_put(&bs, data_len, len_bits);

  /* Data bytes */
  for (int i = 0; i < data_len; i++)
    bs_put(&bs, (unsigned char)data[i], 8);

  /* Terminator (up to 4 zero bits) */
  int dcap = data_capacity(version);
  int total_data_bits = dcap * 8;
  int remaining = total_data_bits - bs.bit_pos;
  if (remaining > 4)
    remaining = 4;
  if (remaining > 0)
    bs_put(&bs, 0, remaining);

  /* Pad to byte boundary */
  while (bs.bit_pos & 7)
    bs_put(&bs, 0, 1);

  /* Pad bytes (alternating 0xEC, 0x11) */
  int pad_toggle = 0;
  while (bs.bit_pos < total_data_bits) {
    bs_put(&bs, pad_toggle ? 0x11 : 0xEC, 8);
    pad_toggle = !pad_toggle;
  }

  /* Split into blocks and generate EC */
  int nblocks = num_blocks[version];
  int ec_len = ec_per_block[version];
  int data_per_block = dcap / nblocks;
  int extra = dcap % nblocks; /* extra byte goes to last blocks */

  unsigned char blocks_data[4][128]; /* max 4 blocks */
  unsigned char blocks_ec[4][32];
  int block_sizes[4];

  int offset = 0;
  for (int b = 0; b < nblocks; b++) {
    int bsize = data_per_block + (b >= nblocks - extra ? 1 : 0);
    block_sizes[b] = bsize;
    memcpy(blocks_data[b], bs.buf + offset, (size_t)bsize);
    rs_encode(blocks_data[b], bsize, ec_len, blocks_ec[b]);
    offset += bsize;
  }

  /* Interleave data codewords */
  unsigned char final_cw[512];
  int fi = 0;
  int max_data_per_block = data_per_block + (extra > 0 ? 1 : 0);
  for (int i = 0; i < max_data_per_block; i++) {
    for (int b = 0; b < nblocks; b++) {
      if (i < block_sizes[b])
        final_cw[fi++] = blocks_data[b][i];
    }
  }
  /* Interleave EC codewords */
  for (int i = 0; i < ec_len; i++) {
    for (int b = 0; b < nblocks; b++)
      final_cw[fi++] = blocks_ec[b][i];
  }

  /* Build matrix */
  QRMatrix mat;
  init_matrix(&mat, version);

  /* Place data */
  place_data(&mat, final_cw, fi);

  /* Try all masks, pick lowest penalty */
  int best_mask = 0, best_score = 0x7FFFFFFF;
  QRMatrix best;

  for (int m = 0; m < 8; m++) {
    QRMatrix trial;
    memcpy(&trial, &mat, sizeof(trial));
    apply_mask(&trial, m);
    write_format(&trial, m);
    int sc = score_mask(&trial);
    if (sc < best_score) {
      best_score = sc;
      best_mask = m;
      memcpy(&best, &trial, sizeof(best));
    }
  }

  (void)best_mask;

  /* Copy to output */
  for (int r = 0; r < qr->size; r++)
    for (int c = 0; c < qr->size; c++)
      qr->grid[r][c] = best.mod[r][c];

  return 0;
}

void forgo_qr_print_utf8(const ForgoQR *qr, FILE *f) {
  int quiet = 2; /* quiet zone modules (compact) */
  int s = qr->size + quiet * 2;

  /*
   * Use Unicode half-block characters to render two rows per line:
   *   U+2580 ▀ — top half dark
   *   U+2584 ▄ — bottom half dark
   *   U+2588 █ — both dark
   *   space    — both light
   *
   * Dark-on-light: dark modules are the "ink" of the QR code.
   * We invert so the terminal background (dark) represents dark modules
   * and white represents light modules — matching how QR scanners see it.
   */
  for (int row = 0; row < s; row += 2) {
    fprintf(f, "  "); /* left margin */
    for (int col = 0; col < s; col++) {
      int r0 = row - quiet, r1 = row + 1 - quiet;
      int c = col - quiet;

      /* Quiet zone is light (=1 in inverted space) */
      int top = 1, bot = 1;
      if (r0 >= 0 && r0 < qr->size && c >= 0 && c < qr->size)
        top = !qr->grid[r0][c]; /* invert: dark QR module → light pixel */
      if (r1 >= 0 && r1 < qr->size && c >= 0 && c < qr->size)
        bot = !qr->grid[r1][c];

      if (top && bot)
        fprintf(f, "\xe2\x96\x88"); /* █ both white (full block) */
      else if (top && !bot)
        fprintf(f, "\xe2\x96\x80"); /* ▀ top white, bottom black */
      else if (!top && bot)
        fprintf(f, "\xe2\x96\x84"); /* ▄ top black, bottom white */
      else
        fprintf(f, " "); /* both black (space) */
    }
    fprintf(f, "\n");
  }
}
