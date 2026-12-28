/*
    test_forgo_json.c
    -----------------
    Unit tests for forgo_json: JSON parsing and writer.
*/

#include "test_framework.h"
#include "forgo_json.h"

#include <stdlib.h>
#include <string.h>

/* ========================================================================= */
/*  JSON Parsing                                                             */
/* ========================================================================= */

TEST(json_skip_ws) {
    const char *p = forgo_json_skip_ws("   \t\n\r hello");
    ASSERT_EQ(*p, 'h');
}

TEST(json_skip_ws_empty) {
    const char *p = forgo_json_skip_ws("");
    ASSERT_EQ(*p, '\0');
}

TEST(json_str_basic) {
    char out[64];
    const char *p = forgo_json_str("\"hello world\"", out, sizeof(out));
    ASSERT_NOT_NULL(p);
    ASSERT_STR_EQ(out, "hello world");
}

TEST(json_str_escape) {
    char out[64];
    const char *p = forgo_json_str("\"line1\\nline2\"", out, sizeof(out));
    ASSERT_NOT_NULL(p);
    ASSERT_STR_EQ(out, "line1\nline2");
}

TEST(json_str_escape_tab) {
    char out[64];
    forgo_json_str("\"col1\\tcol2\"", out, sizeof(out));
    ASSERT_STR_EQ(out, "col1\tcol2");
}

TEST(json_str_escaped_quote) {
    char out[64];
    forgo_json_str("\"say \\\"hi\\\"\"", out, sizeof(out));
    ASSERT_STR_EQ(out, "say \"hi\"");
}

TEST(json_str_empty) {
    char out[64];
    const char *p = forgo_json_str("\"\"", out, sizeof(out));
    ASSERT_NOT_NULL(p);
    ASSERT_STR_EQ(out, "");
}

TEST(json_str_unicode) {
    char out[64];
    ASSERT_NOT_NULL(forgo_json_str("\"\\u00e9 \\u20AC \\ud83d\\ude00 \\/ \\b\"", out, sizeof(out)));
    ASSERT_STR_EQ(out, "\xc3\xa9 \xe2\x82\xac \xf0\x9f\x98\x80 / \b");
    static const char *const BAD[] = {"\"\\u00g0\"", "\"\\u0000\"", "\"\\ud83d\"", "\"\\ude00\"", "\"\\u12\"", "\"\\x\"", "\"open", "\"\\"};
    for (int i = 0; i < 8; i++) {
        ASSERT_NULL(forgo_json_str(BAD[i], out, sizeof(out)));
        ASSERT_STR_EQ(out, "");
    }
    /* No half characters */
    ASSERT_NOT_NULL(forgo_json_str("\"a\\u20ac\"", out, 4));
    ASSERT_STR_EQ(out, "a");
}

TEST(json_skip_stays_inside) {
    /* In memory of their own, so that the sanitizer sees a step too far */
    static const char *const TEXTS[] = {"{\"a\":\"b", "[\"", "{\"a\\", "[[", "\"\\"};
    for (int i = 0; i < 5; i++) {
        char *copy = strdup(TEXTS[i]);
        ASSERT_EQ(*forgo_json_skip(copy), 0);
        ASSERT_NULL(forgo_json_find(copy, "x"));
        ASSERT_EQ(forgo_json_is_object(copy), 0);
        free(copy);
    }
}

TEST(json_is_object) {
    ASSERT_EQ(forgo_json_is_object(" {\"a\":[1,-2.5e3,true,null,{\"b\":\"]\"}],\"c\":{}} \n"), 1);
    static const char *const BAD[] = {"", "[]", "{} x", "{\"a\"}", "{\"a\":}", "{\"a\":1,}", "{\"a\":[1,]}", "{a:1}", "{\"a\":[1}"};
    for (int i = 0; i < 9; i++)
        ASSERT_EQ(forgo_json_is_object(BAD[i]), 0);
    char deep[200];
    memset(deep, '[', sizeof(deep));
    memcpy(deep, "{\"a\":", 5);
    deep[199] = '\0';
    ASSERT_EQ(forgo_json_is_object(deep), 0);
}

TEST(json_members) {
    const char *p = "{\"a\" : {\"x\":1}, \"b\":[2]}";
    char key[8] = "";
    ASSERT_EQ(forgo_json_next_member(&p, key, sizeof(key)), 1);
    ASSERT_STR_EQ(key, "a");
    ASSERT_EQ(*p, '{');
    ASSERT_EQ(forgo_json_next_member(&p, key, sizeof(key)), 1);
    ASSERT_STR_EQ(key, "b");
    ASSERT_EQ(forgo_json_next_member(&p, key, sizeof(key)), 0);
}

TEST(json_str_not_string) {
    char out[64];
    const char *p = forgo_json_str("123", out, sizeof(out));
    ASSERT_NULL(p);
}

TEST(json_int_positive) {
    int val;
    forgo_json_int("42", &val);
    ASSERT_EQ(val, 42);
}

TEST(json_int_negative) {
    int val;
    forgo_json_int("-7", &val);
    ASSERT_EQ(val, -7);
}

TEST(json_int_zero) {
    int val;
    forgo_json_int("0", &val);
    ASSERT_EQ(val, 0);
}

TEST(json_bool_true) {
    int val;
    const char *p = forgo_json_bool("true", &val);
    ASSERT_NOT_NULL(p);
    ASSERT_EQ(val, 1);
}

TEST(json_bool_false) {
    int val;
    const char *p = forgo_json_bool("false", &val);
    ASSERT_NOT_NULL(p);
    ASSERT_EQ(val, 0);
}

TEST(json_bool_invalid) {
    int val;
    const char *p = forgo_json_bool("yes", &val);
    ASSERT_NULL(p);
}

TEST(json_find_string_key) {
    const char *json = "{\"name\": \"alice\", \"age\": 30}";
    char out[64];
    ASSERT_EQ(forgo_json_find_string(json, "name", out, sizeof(out)), 0);
    ASSERT_STR_EQ(out, "alice");
}

TEST(json_find_int_key) {
    const char *json = "{\"name\": \"alice\", \"age\": 30}";
    int val;
    ASSERT_EQ(forgo_json_find_int(json, "age", &val), 0);
    ASSERT_EQ(val, 30);
}

TEST(json_find_bool_key) {
    const char *json = "{\"active\": true, \"deleted\": false}";
    ASSERT_EQ(forgo_json_find_bool(json, "active", 0), 1);
    ASSERT_EQ(forgo_json_find_bool(json, "deleted", 1), 0);
}

TEST(json_find_missing_key) {
    const char *json = "{\"a\": 1}";
    char out[64];
    ASSERT_EQ(forgo_json_find_string(json, "missing", out, sizeof(out)), -1);
    ASSERT_STR_EQ(out, "");
}

TEST(json_wrong_types_are_said) {
    int n = 7, f = 7;
    static const char *const BAD[] = {"{\"k\":\"5\"}", "{\"k\":true}", "{\"k\":null}", "{\"k\":5x}",
                                      "{\"k\":1.5}", "{\"k\":2147483648}", "{\"k\":99999999999999999999}", "{\"k\":-}"};
    for (int i = 0; i < 8; i++)
        ASSERT_EQ(forgo_json_find_int(BAD[i], "k", &n), FORGO_JSON_WRONG_TYPE);
    ASSERT_EQ(forgo_json_find_int("{}", "k", &n), -1);
    ASSERT_EQ(n, 7);
    ASSERT_EQ(forgo_json_find_int("{\"k\":-2147483647}", "k", &n), 0);
    ASSERT_EQ(n, -2147483647);
    ASSERT_EQ(forgo_json_find_flag("{\"k\":\"true\"}", "k", &f), FORGO_JSON_WRONG_TYPE);
    ASSERT_EQ(forgo_json_find_flag("{\"k\":1}", "k", &f), FORGO_JSON_WRONG_TYPE);
    ASSERT_EQ(forgo_json_find_flag("{}", "k", &f), -1);
    ASSERT_EQ(f, 7);
    ASSERT_EQ(forgo_json_find_flag("{\"k\": false }", "k", &f), 0);
    ASSERT_EQ(f, 0);
}

TEST(json_find_bool_default) {
    const char *json = "{\"a\": 1}";
    ASSERT_EQ(forgo_json_find_bool(json, "missing", 42), 42);
}

TEST(json_find_nested_object) {
    const char *json = "{\"outer\": {\"inner\": \"deep\"}, \"key\": \"value\"}";
    char out[64];
    ASSERT_EQ(forgo_json_find_string(json, "key", out, sizeof(out)), 0);
    ASSERT_STR_EQ(out, "value");
}

TEST(json_skip_object) {
    const char *json = "{\"a\": 1}rest";
    const char *p = forgo_json_skip(json);
    ASSERT_STR_EQ(p, "rest");
}

TEST(json_skip_array) {
    const char *json = "[1, 2, 3]rest";
    const char *p = forgo_json_skip(json);
    ASSERT_STR_EQ(p, "rest");
}

TEST(json_skip_string) {
    const char *json = "\"hello\"rest";
    const char *p = forgo_json_skip(json);
    ASSERT_STR_EQ(p, "rest");
}

TEST(json_skip_number) {
    const char *json = "42,next";
    const char *p = forgo_json_skip(json);
    ASSERT_EQ(*p, ',');
}

TEST(json_nested_braces) {
    const char *json = "{\"a\": {\"b\": \"{not a brace}\"}, \"c\": \"d\"}";
    char out[64];
    ASSERT_EQ(forgo_json_find_string(json, "c", out, sizeof(out)), 0);
    ASSERT_STR_EQ(out, "d");
}

TEST(json_find_in_empty_object) {
    const char *json = "{}";
    char out[64];
    ASSERT_EQ(forgo_json_find_string(json, "key", out, sizeof(out)), -1);
}

TEST(json_find_not_object) {
    const char *json = "[1, 2, 3]";
    ASSERT_NULL(forgo_json_find(json, "key"));
}

/* ========================================================================= */
/*  JSON Writer                                                              */
/* ========================================================================= */

TEST(json_writer_empty_object) {
    char buf[64];
    ForgoJsonWriter w;
    forgo_json_writer_init(&w, buf, sizeof(buf));
    forgo_json_write_obj_open(&w);
    forgo_json_write_obj_close(&w);
    ASSERT_STR_EQ(buf, "{}");
}

TEST(json_writer_kv_str) {
    char buf[64];
    ForgoJsonWriter w;
    forgo_json_writer_init(&w, buf, sizeof(buf));
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "name", "alice");
    forgo_json_write_obj_close(&w);
    ASSERT_STR_EQ(buf, "{\"name\":\"alice\"}");
}

TEST(json_writer_kv_int) {
    char buf[64];
    ForgoJsonWriter w;
    forgo_json_writer_init(&w, buf, sizeof(buf));
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_int(&w, "age", 30);
    forgo_json_write_obj_close(&w);
    ASSERT_STR_EQ(buf, "{\"age\":30}");
}

TEST(json_writer_kv_bool) {
    char buf[64];
    ForgoJsonWriter w;
    forgo_json_writer_init(&w, buf, sizeof(buf));
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_bool(&w, "active", 1);
    forgo_json_write_kv_bool(&w, "deleted", 0);
    forgo_json_write_obj_close(&w);
    ASSERT_STR_EQ(buf, "{\"active\":true,\"deleted\":false}");
}

TEST(json_writer_kv_long) {
    char buf[64];
    ForgoJsonWriter w;
    forgo_json_writer_init(&w, buf, sizeof(buf));
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_long(&w, "ts", 1700000000L);
    forgo_json_write_obj_close(&w);
    ASSERT_STR_EQ(buf, "{\"ts\":1700000000}");
}

TEST(json_writer_array) {
    char buf[64];
    ForgoJsonWriter w;
    forgo_json_writer_init(&w, buf, sizeof(buf));
    forgo_json_write_arr_open(&w);
    forgo_json_write_str(&w, "a");
    forgo_json_write_str(&w, "b");
    forgo_json_write_arr_close(&w);
    ASSERT_STR_EQ(buf, "[\"a\",\"b\"]");
}

TEST(json_writer_nested) {
    char buf[128];
    ForgoJsonWriter w;
    forgo_json_writer_init(&w, buf, sizeof(buf));
    forgo_json_write_obj_open(&w);
    forgo_json_write_key(&w, "users");
    forgo_json_write_arr_open(&w);
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "name", "alice");
    forgo_json_write_obj_close(&w);
    forgo_json_write_arr_close(&w);
    forgo_json_write_obj_close(&w);
    ASSERT_STR_EQ(buf, "{\"users\":[{\"name\":\"alice\"}]}");
}

TEST(json_writer_escape) {
    char buf[128];
    ForgoJsonWriter w;
    forgo_json_writer_init(&w, buf, sizeof(buf));
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "msg", "say \"hi\" and \\done");
    forgo_json_write_obj_close(&w);
    ASSERT_STR_EQ(buf, "{\"msg\":\"say \\\"hi\\\" and \\\\done\"}");
}

TEST(json_writer_overflow) {
    char buf[8]; /* very small */
    ForgoJsonWriter w;
    forgo_json_writer_init(&w, buf, sizeof(buf));
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "name", "alice");
    forgo_json_write_obj_close(&w);
    /* Should be truncated but NUL-terminated */
    ASSERT_EQ(buf[sizeof(buf) - 1], '\0');
    ASSERT(strlen(buf) < sizeof(buf));
}

TEST(json_writer_auto_comma) {
    char buf[128];
    ForgoJsonWriter w;
    forgo_json_writer_init(&w, buf, sizeof(buf));
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "a", "1");
    forgo_json_write_kv_str(&w, "b", "2");
    forgo_json_write_kv_int(&w, "c", 3);
    forgo_json_write_obj_close(&w);
    ASSERT_STR_EQ(buf, "{\"a\":\"1\",\"b\":\"2\",\"c\":3}");
}

TEST(json_writer_null_str) {
    char buf[64];
    ForgoJsonWriter w;
    forgo_json_writer_init(&w, buf, sizeof(buf));
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "x", NULL);
    forgo_json_write_obj_close(&w);
    ASSERT_STR_EQ(buf, "{\"x\":\"\"}");
}

TEST(json_writer_escape_control_chars) {
    char buf[128];
    ForgoJsonWriter w;
    forgo_json_writer_init(&w, buf, sizeof(buf));
    forgo_json_write_obj_open(&w);
    forgo_json_write_kv_str(&w, "msg", "line1\nline2\ttab\r\n");
    forgo_json_write_obj_close(&w);
    ASSERT_STR_EQ(buf, "{\"msg\":\"line1\\nline2\\ttab\\r\\n\"}");
}

TEST(json_writer_escape_null_byte_control) {
    char buf[128];
    ForgoJsonWriter w;
    forgo_json_writer_init(&w, buf, sizeof(buf));
    forgo_json_write_obj_open(&w);
    /* Test \x01 control char gets \u0001 escape */
    forgo_json_write_kv_str(&w, "x", "a\x01z");
    forgo_json_write_obj_close(&w);
    ASSERT_STR_EQ(buf, "{\"x\":\"a\\u0001z\"}");
}

/* ========================================================================= */
/*  Main                                                                     */
/* ========================================================================= */

TEST(json_is_utf8) {
    static const char *const BAD[] = {"\xff\xfe", "\xc0\xaf", "\xe0\x80\x80", "\xed\xa0\x80",
                                      "\xf4\x90\x80\x80", "\xc3", "a\x80"};
    char text[64];
    for (size_t i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++) {
        snprintf(text, sizeof(text), "{\"a\":\"%s\"}", BAD[i]);
        ASSERT_EQ(forgo_json_is_object(text), 0);
    }
    ASSERT_EQ(forgo_json_is_object("{\"\xc3\xa4\":\"\xe2\x82\xac \xf0\x9f\x98\x80\"}"), 1);
}

int main(void) {
    fprintf(stderr, "\n=== forgo_json tests ===\n\n");

    /* JSON parsing */
    RUN(json_is_utf8);
    RUN(json_skip_ws);
    RUN(json_skip_ws_empty);
    RUN(json_str_basic);
    RUN(json_str_escape);
    RUN(json_str_escape_tab);
    RUN(json_str_escaped_quote);
    RUN(json_str_empty);
    RUN(json_str_unicode);
    RUN(json_skip_stays_inside);
    RUN(json_is_object);
    RUN(json_members);
    RUN(json_str_not_string);
    RUN(json_int_positive);
    RUN(json_int_negative);
    RUN(json_int_zero);
    RUN(json_bool_true);
    RUN(json_bool_false);
    RUN(json_bool_invalid);
    RUN(json_find_string_key);
    RUN(json_find_int_key);
    RUN(json_find_bool_key);
    RUN(json_find_missing_key);
    RUN(json_find_bool_default);
    RUN(json_wrong_types_are_said);
    RUN(json_find_nested_object);
    RUN(json_skip_object);
    RUN(json_skip_array);
    RUN(json_skip_string);
    RUN(json_skip_number);
    RUN(json_nested_braces);
    RUN(json_find_in_empty_object);
    RUN(json_find_not_object);

    /* JSON writer */
    RUN(json_writer_empty_object);
    RUN(json_writer_kv_str);
    RUN(json_writer_kv_int);
    RUN(json_writer_kv_bool);
    RUN(json_writer_kv_long);
    RUN(json_writer_array);
    RUN(json_writer_nested);
    RUN(json_writer_escape);
    RUN(json_writer_overflow);
    RUN(json_writer_auto_comma);
    RUN(json_writer_null_str);
    RUN(json_writer_escape_control_chars);
    RUN(json_writer_escape_null_byte_control);

    return test_summary();
}
