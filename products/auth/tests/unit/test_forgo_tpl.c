#include "test_framework.h"
#include "forgo_tpl.h"

TEST(basic_substitution) {
  ForgoTplVar vars[] = {{"name", "Alice"}};
  char out[256];
  int n = forgo_tpl_render("Hello {{name}}", vars, 1, out, sizeof(out));
  ASSERT(n > 0);
  ASSERT_STR_EQ(out, "Hello Alice");
}

TEST(multiple_vars) {
  ForgoTplVar vars[] = {{"first", "Jane"}, {"last", "Doe"}};
  char out[256];
  int n =
      forgo_tpl_render("{{first}} {{last}}", vars, 2, out, sizeof(out));
  ASSERT(n > 0);
  ASSERT_STR_EQ(out, "Jane Doe");
}

TEST(missing_key) {
  ForgoTplVar vars[] = {{"name", "Alice"}};
  char out[256];
  int n = forgo_tpl_render("Hello {{missing}}", vars, 1, out, sizeof(out));
  ASSERT(n > 0);
  ASSERT_STR_EQ(out, "Hello ");
}

TEST(if_truthy) {
  ForgoTplVar vars[] = {{"show", "yes"}};
  char out[256];
  int n =
      forgo_tpl_render("a{{#if show}}VISIBLE{{/if}}b", vars, 1, out, sizeof(out));
  ASSERT(n > 0);
  ASSERT_STR_EQ(out, "aVISIBLEb");
}

TEST(if_falsy_null) {
  ForgoTplVar vars[] = {{"show", NULL}};
  char out[256];
  int n =
      forgo_tpl_render("a{{#if show}}HIDDEN{{/if}}b", vars, 1, out, sizeof(out));
  ASSERT(n > 0);
  ASSERT_STR_EQ(out, "ab");
}

TEST(if_falsy_empty) {
  ForgoTplVar vars[] = {{"show", ""}};
  char out[256];
  int n =
      forgo_tpl_render("a{{#if show}}HIDDEN{{/if}}b", vars, 1, out, sizeof(out));
  ASSERT(n > 0);
  ASSERT_STR_EQ(out, "ab");
}

TEST(if_missing_key) {
  char out[256];
  int n =
      forgo_tpl_render("a{{#if nope}}HIDDEN{{/if}}b", NULL, 0, out, sizeof(out));
  ASSERT(n > 0);
  ASSERT_STR_EQ(out, "ab");
}

TEST(unless_falsy) {
  ForgoTplVar vars[] = {{"logged_in", NULL}};
  char out[256];
  int n = forgo_tpl_render("{{#unless logged_in}}LOGIN{{/unless}}", vars, 1,
                           out, sizeof(out));
  ASSERT(n > 0);
  ASSERT_STR_EQ(out, "LOGIN");
}

TEST(unless_truthy) {
  ForgoTplVar vars[] = {{"logged_in", "yes"}};
  char out[256];
  int n = forgo_tpl_render("{{#unless logged_in}}LOGIN{{/unless}}", vars, 1,
                           out, sizeof(out));
  ASSERT_EQ(n, 0);
  ASSERT_STR_EQ(out, "");
}

TEST(nested_conditionals) {
  ForgoTplVar vars[] = {{"a", "1"}, {"b", "2"}};
  char out[256];
  int n = forgo_tpl_render("{{#if a}}A{{#if b}}B{{/if}}C{{/if}}", vars, 2,
                           out, sizeof(out));
  ASSERT(n > 0);
  ASSERT_STR_EQ(out, "ABC");
}

TEST(nested_if_inner_false) {
  ForgoTplVar vars[] = {{"a", "1"}, {"b", NULL}};
  char out[256];
  int n = forgo_tpl_render("{{#if a}}A{{#if b}}B{{/if}}C{{/if}}", vars, 2,
                           out, sizeof(out));
  ASSERT(n > 0);
  ASSERT_STR_EQ(out, "AC");
}

TEST(nested_outer_false) {
  ForgoTplVar vars[] = {{"a", NULL}, {"b", "1"}};
  char out[256];
  int n = forgo_tpl_render("{{#if a}}A{{#if b}}B{{/if}}C{{/if}}", vars, 2,
                           out, sizeof(out));
  ASSERT_EQ(n, 0);
  ASSERT_STR_EQ(out, "");
}

TEST(buffer_overflow) {
  ForgoTplVar vars[] = {{"x", "LONG"}};
  char out[5]; /* too small for "Hi LONG" */
  int n = forgo_tpl_render("Hi {{x}}", vars, 1, out, sizeof(out));
  ASSERT_EQ(n, -1);
}

TEST(empty_template) {
  char out[64];
  int n = forgo_tpl_render("", NULL, 0, out, sizeof(out));
  ASSERT_EQ(n, 0);
  ASSERT_STR_EQ(out, "");
}

TEST(no_placeholders) {
  char out[256];
  int n = forgo_tpl_render("plain text", NULL, 0, out, sizeof(out));
  ASSERT(n > 0);
  ASSERT_STR_EQ(out, "plain text");
}

TEST(partial_include_ignored) {
  char out[256];
  int n =
      forgo_tpl_render("a{{> partials/meta.html}}b", NULL, 0, out, sizeof(out));
  ASSERT(n > 0);
  ASSERT_STR_EQ(out, "ab");
}

TEST(whitespace_in_tags) {
  ForgoTplVar vars[] = {{"name", "Bob"}};
  char out[256];
  int n = forgo_tpl_render("{{ name }}", vars, 1, out, sizeof(out));
  ASSERT(n > 0);
  ASSERT_STR_EQ(out, "Bob");
}

TEST(var_with_html) {
  /* Template engine does NOT auto-escape — caller must pre-escape */
  ForgoTplVar vars[] = {{"msg", "<b>hi</b>"}};
  char out[256];
  int n = forgo_tpl_render("{{msg}}", vars, 1, out, sizeof(out));
  ASSERT(n > 0);
  ASSERT_STR_EQ(out, "<b>hi</b>");
}

TEST(mixed_content) {
  ForgoTplVar vars[] = {{"title", "Hello"},
                        {"error", "bad input"},
                        {"link", "/home"}};
  char out[512];
  int n = forgo_tpl_render(
      "<h1>{{title}}</h1>"
      "{{#if error}}<div class=\"err\">{{error}}</div>{{/if}}"
      "{{#if link}}<a href=\"{{link}}\">Back</a>{{/if}}",
      vars, 3, out, sizeof(out));
  ASSERT(n > 0);
  ASSERT_STR_EQ(out, "<h1>Hello</h1>"
                     "<div class=\"err\">bad input</div>"
                     "<a href=\"/home\">Back</a>");
}

TEST(if_unless_combined) {
  ForgoTplVar vars[] = {{"auth", "yes"}};
  char out[256];
  int n = forgo_tpl_render(
      "{{#if auth}}Welcome{{/if}}{{#unless auth}}Login{{/unless}}", vars, 1,
      out, sizeof(out));
  ASSERT(n > 0);
  ASSERT_STR_EQ(out, "Welcome");
}

TEST(null_template) {
  char out[64];
  int n = forgo_tpl_render(NULL, NULL, 0, out, sizeof(out));
  ASSERT_EQ(n, -1);
}

TEST(exact_fit) {
  /* "ab" + NUL = 3 bytes, cap=3 should work */
  char out[3];
  int n = forgo_tpl_render("ab", NULL, 0, out, sizeof(out));
  ASSERT_EQ(n, 2);
  ASSERT_STR_EQ(out, "ab");
}

TEST(exact_overflow) {
  /* "abc" + NUL = 4 bytes, cap=3 should fail */
  char out[3];
  int n = forgo_tpl_render("abc", NULL, 0, out, sizeof(out));
  ASSERT_EQ(n, -1);
}

int main(void) {
  RUN(basic_substitution);
  RUN(multiple_vars);
  RUN(missing_key);
  RUN(if_truthy);
  RUN(if_falsy_null);
  RUN(if_falsy_empty);
  RUN(if_missing_key);
  RUN(unless_falsy);
  RUN(unless_truthy);
  RUN(nested_conditionals);
  RUN(nested_if_inner_false);
  RUN(nested_outer_false);
  RUN(buffer_overflow);
  RUN(empty_template);
  RUN(no_placeholders);
  RUN(partial_include_ignored);
  RUN(whitespace_in_tags);
  RUN(var_with_html);
  RUN(mixed_content);
  RUN(if_unless_combined);
  RUN(null_template);
  RUN(exact_fit);
  RUN(exact_overflow);
  return test_summary();
}
