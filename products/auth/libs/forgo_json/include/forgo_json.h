/*
    forgo_json.h
    ------------
    Lightweight JSON parsing and serialization.

    Provides a minimal JSON parser for known schemas (not general-purpose)
    and a stack-allocated JSON writer for serialization.
*/

#ifndef FORGO_JSON_H
#define FORGO_JSON_H

#include <stddef.h>

/* ---- Minimal JSON Helpers (parsing) ---- */

/* Skip whitespace. Returns pointer to first non-whitespace character. */
const char *forgo_json_skip_ws(const char *p);

/* Extract a JSON string value. p should point to the opening '"'.
   Returns pointer past the closing '"', or NULL on error. What doesn't fit in
   cap bytes is left out. */
const char *forgo_json_str(const char *p, char *out, size_t cap);

/* Extract a JSON integer. p should point to the digit (or '-').
   Returns pointer past the number, or NULL and leaves out alone if it isn't a
   whole number, or doesn't fit. */
const char *forgo_json_int(const char *p, int *out);

/* Extract a JSON boolean. p should point to 't' or 'f'.
   Returns pointer past the value, or NULL on error. */
const char *forgo_json_bool(const char *p, int *out);

/* Skip a JSON value (string, number, object, array, bool, null).
   Returns pointer past the value. */
const char *forgo_json_skip(const char *p);

/* The first element of a list, and the one after p, or NULL if there is none.
   In what isn't a valid list, they lead to "". */
const char *forgo_json_first(const char *list);
const char *forgo_json_next(const char *p);

/* The members of an object. Begin with *p at its '{' and key "". Returns 1, with
   the next name in key and *p at its value, or 0 after the last one, or -1 if
   that isn't valid. */
int forgo_json_next_member(const char **p, char *key, size_t cap);

/* Whether text is one whole, valid JSON object. What comes from outside must
   be, before anything is made of what is missing in it. */
int forgo_json_is_object(const char *text);

/* Find a key in a JSON object. p should point to '{'.
   Returns pointer to the value, or NULL if key not found. */
const char *forgo_json_find(const char *p, const char *key);

/* ---- Convenience: find key and extract value in one call ---- */

/* Find a string value by key in a JSON object.
   obj should point to '{'. Returns 0 on success, -1 if not found. */
int forgo_json_find_string(const char *obj, const char *key, char *out,
                           size_t cap);

/* What there is under a key is something else than was asked for */
#define FORGO_JSON_WRONG_TYPE -2
/* A text doesn't fit: out has only the beginning */
#define FORGO_JSON_TOO_LONG -3

/* The text at p, if it is one and all of it fits in cap bytes: 0,
   FORGO_JSON_WRONG_TYPE or FORGO_JSON_TOO_LONG. */
int forgo_json_text(const char *p, char *out, size_t cap);

/* The same for a key, or -1 and "" if it isn't there. Use this one for what is
   saved: half a name is another name. */
int forgo_json_find_text(const char *obj, const char *key, char *out,
                         size_t cap);

/* Find an integer value by key. Returns 0 on success, -1 if not found, or
   FORGO_JSON_WRONG_TYPE: then out is as it was, and the caller mustn't go on as
   if nothing had been said. */
int forgo_json_find_int(const char *obj, const char *key, int *out);

/* The same for true or false. */
int forgo_json_find_flag(const char *obj, const char *key, int *out);

/* Find a boolean value by key. Returns the value if found, def otherwise. */
int forgo_json_find_bool(const char *obj, const char *key, int def);

/* ---- JSON Writer (serialization) ---- */

/*
 * Stack-allocated JSON writer that eliminates manual buffer tracking
 * and escaped-quote strings. All functions no-op when buffer is full;
 * output is always NUL-terminated.
 */

typedef struct {
  char *buf;
  size_t cap;
  size_t len;
  int need_comma; /* auto-comma state: 1 if next value needs a leading ',' */
  int truncated;  /* 1 once something didn't fit */
} ForgoJsonWriter;

void forgo_json_writer_init(ForgoJsonWriter *w, char *buf, size_t cap);
/* Whether everything written fitted: 1 or 0. Check before signing, storing or
   sending what must be whole. */
int forgo_json_writer_ok(const ForgoJsonWriter *w);
void forgo_json_write_raw(ForgoJsonWriter *w, const char *s);
void forgo_json_write_obj_open(ForgoJsonWriter *w);
void forgo_json_write_obj_close(ForgoJsonWriter *w);
void forgo_json_write_arr_open(ForgoJsonWriter *w);
void forgo_json_write_arr_close(ForgoJsonWriter *w);
void forgo_json_write_key(ForgoJsonWriter *w, const char *key);
void forgo_json_write_str(ForgoJsonWriter *w, const char *val);
void forgo_json_write_int(ForgoJsonWriter *w, int val);
void forgo_json_write_long(ForgoJsonWriter *w, long val);
void forgo_json_write_bool(ForgoJsonWriter *w, int val);

/* A list of words with spaces between, as an array of strings */
void forgo_json_write_words(ForgoJsonWriter *w, const char *key,
                            const char *list);

/* Key-value shortcuts — auto-insert comma between sibling entries */
void forgo_json_write_kv_str(ForgoJsonWriter *w, const char *key,
                             const char *val);
void forgo_json_write_kv_int(ForgoJsonWriter *w, const char *key, int val);
void forgo_json_write_kv_long(ForgoJsonWriter *w, const char *key, long val);
void forgo_json_write_kv_bool(ForgoJsonWriter *w, const char *key, int val);

#endif /* FORGO_JSON_H */
