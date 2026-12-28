/*
    test_forgo_auth_config.c
    -------------
    Unit tests for forgo_auth_config: defaults, load/save, validation,
    lookup functions, scope checking.
*/

#include "test_framework.h"
#include "forgo_auth_config.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* ========================================================================= */
/*  Defaults                                                                 */
/* ========================================================================= */

TEST(config_defaults) {
    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    ASSERT_EQ(cfg.port, 8080);
    ASSERT_EQ(cfg.signing_alg, 2); /* EdDSA */
    ASSERT_EQ(cfg.access_token_ttl, 3600);
    ASSERT_EQ(cfg.auth_code_ttl, 600);
    ASSERT_EQ(cfg.device_code_ttl, 1800);
    ASSERT_EQ(cfg.device_poll_interval, 5);
    ASSERT_EQ(cfg.refresh_token_ttl, 2592000);
    ASSERT_NULL(cfg.file);
    ASSERT_STR_EQ(cfg.issuer, "");
}

/* ========================================================================= */
/*  Load / Save round-trip                                                   */
/* ========================================================================= */

static int load_text(ForgoAuthConfig *cfg, const char *text) {
    const char *path = "/tmp/test_config_text.json";
    FILE *f = fopen(path, "w");
    fputs(text, f);
    fclose(f);
    forgo_auth_config_defaults(cfg);
    int rc = forgo_auth_config_load_file(cfg, path);
    remove(path);
    return rc;
}

TEST(config_load) {
    ForgoAuthConfig cfg;
    ASSERT_EQ(load_text(&cfg, "{\"issuer\": \"https://a\", \"port\": 9090, \"keyring_path\": \"/keys\","
                              " \"access_token_ttl\": 7200, \"clients\": [], \"domains\": []}\n"), 0);
    ASSERT_STR_EQ(cfg.issuer, "https://a");
    ASSERT_STR_EQ(cfg.keyring_path, "/keys");
    ASSERT_EQ(cfg.port, 9090);
    ASSERT_EQ(cfg.access_token_ttl, 7200);
    ASSERT(strstr(cfg.file, "\"domains\": []") != NULL);
    forgo_auth_config_drop_file(&cfg);
    ASSERT_NULL(cfg.file);
}

TEST(config_mistakes_are_said) {
    static const char *const BAD[] = {
        "{\"acess_token_ttl\": 60}", "{\"access_token_ttl\": \"60\"}", "{\"access_token_ttl\": 1.5}",
        "{\"registration_enabled\": \"no\"}", "{\"issuer\": 5}"};
    ForgoAuthConfig cfg;
    for (int i = 0; i < 5; i++)
        ASSERT_EQ(load_text(&cfg, BAD[i]), -1);
    ASSERT_EQ(load_text(&cfg, "{\"_acess\": 60, \"registration_enabled\": true}"), 0);
    ASSERT_EQ(cfg.registration_enabled, 1);
    forgo_auth_config_drop_file(&cfg);

    static const struct { const char *value; int rc, on; } FLAGS[] = {
        {"false", 0, 0}, {"no", 0, 0}, {"Off", 0, 0}, {"0", 0, 0},
        {"1", 0, 1}, {"TRUE", 0, 1}, {"yes", 0, 1}, {"maybe", -1, 0}};
    for (int i = 0; i < 8; i++) {
        forgo_auth_config_defaults(&cfg);
        setenv("FORGO_AUTH_REGISTRATION", FLAGS[i].value, 1);
        ASSERT_EQ(forgo_auth_config_apply_env(&cfg), FLAGS[i].rc);
        ASSERT_EQ(cfg.registration_enabled, FLAGS[i].on);
    }
    unsetenv("FORGO_AUTH_REGISTRATION");
    setenv("FORGO_AUTH_ACCESS_TTL", "15m", 1);
    ASSERT_EQ(forgo_auth_config_apply_env(&cfg), -1);
    unsetenv("FORGO_AUTH_ACCESS_TTL");
}

TEST(config_checks_are_the_same_for_a_reload) {
    ForgoAuthConfig cfg;
#define BAD(change) do { forgo_auth_config_defaults(&cfg); snprintf(cfg.issuer, sizeof(cfg.issuer), "https://a.example"); \
        change; ASSERT_EQ(forgo_auth_config_validate(&cfg), -1); } while (0)
    BAD(snprintf(cfg.admin_token, sizeof(cfg.admin_token), "dev-token"));
    BAD(cfg.dev = 1; snprintf(cfg.admin_token, sizeof(cfg.admin_token), "dev-token"));
    BAD(snprintf(cfg.admin_token, sizeof(cfg.admin_token), "change-me-now"));
    BAD(snprintf(cfg.trusted_proxies, sizeof(cfg.trusted_proxies), "garbage"));
    BAD(snprintf(cfg.email_webhook, sizeof(cfg.email_webhook), "https://x"));
    BAD(snprintf(cfg.email_webhook, sizeof(cfg.email_webhook), "http://x"));
    BAD(cfg.access_token_ttl = 0);
#undef BAD
}

TEST(config_half_a_file_is_none) {
    ForgoAuthConfig cfg;
    ASSERT_EQ(load_text(&cfg, "{\"port\": 9090, \"clients\": [{\"client_id\": \"a\"}"), -1);
    ASSERT_EQ(load_text(&cfg, "{\"port\": 9090} {"), -1);
    ASSERT_EQ(load_text(&cfg, "{\"port\" 9090}"), -1);
    ASSERT_EQ(load_text(&cfg, "[]"), -1);
}

TEST(config_load_nonexistent) {
    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    ASSERT_EQ(forgo_auth_config_load_file(&cfg, "/nonexistent/config.json"), -1);
}

/* ========================================================================= */
/*  Validation                                                               */
/* ========================================================================= */

TEST(config_validate_valid) {
    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    ASSERT_EQ(forgo_auth_config_validate(&cfg), 0);
}

TEST(config_validate_bad_port) {
    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    cfg.port = 0;
    ASSERT_EQ(forgo_auth_config_validate(&cfg), -1);

    cfg.port = 70000;
    ASSERT_EQ(forgo_auth_config_validate(&cfg), -1);
}

/* ========================================================================= */
/*  Legacy Config Rejection                                                  */
/* ========================================================================= */

TEST(config_reject_legacy_format) {
    const char *path = "/tmp/test_config_legacy.json";
    FILE *f = fopen(path, "w");
    fprintf(f,
        "{\n"
        "  \"scopes\": { \"api:read\": \"Read\", \"api:write\": \"Write\" },\n"
        "  \"roles\": { \"user\": { \"scopes\": [\"api:read\"] } },\n"
        "  \"clients\": [{ \"client_id\": \"web\" }]\n"
        "}\n");
    fclose(f);

    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    ASSERT_EQ(forgo_auth_config_load_file(&cfg, path), -1);

    remove(path);
}

/* ========================================================================= */
/*  Environment Variable Overrides                                           */
/* ========================================================================= */

TEST(config_env_override_port) {
    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    /* As Kubernetes sets it for a Service called forgo-auth */
    setenv("FORGO_AUTH_PORT", "tcp://10.96.12.7:80", 1);
    ForgoAuthConfig linked;
    forgo_auth_config_defaults(&linked);
    int port = linked.port;
    ASSERT_EQ(forgo_auth_config_apply_env(&linked), 0);
    ASSERT_EQ(linked.port, port);
    setenv("FORGO_AUTH_PORT", "9999", 1);
    forgo_auth_config_apply_env(&cfg);
    ASSERT_EQ(cfg.port, 9999);
    unsetenv("FORGO_AUTH_PORT");
}

TEST(config_env_override_issuer) {
    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    setenv("FORGO_AUTH_ISSUER", "https://env.example.com", 1);
    forgo_auth_config_apply_env(&cfg);
    ASSERT_STR_EQ(cfg.issuer, "https://env.example.com");
    unsetenv("FORGO_AUTH_ISSUER");
}

/* ========================================================================= */
/*  Identity v2 Config Tests                                                 */
/* ========================================================================= */

TEST(config_defaults_email_fields) {
    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    ASSERT_EQ(cfg.smtp_port, 25);
    ASSERT_EQ(cfg.require_email, 1);
    ASSERT_EQ(cfg.email_verification_ttl, 86400);
    ASSERT_STR_EQ(cfg.email_webhook, "");
    ASSERT_STR_EQ(cfg.smtp_host, "");
    ASSERT_STR_EQ(cfg.smtp_from, "");
}

TEST(config_env_email_webhook) {
    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    setenv("FORGO_AUTH_EMAIL_WEBHOOK", "http://hooks.local/email", 1);
    forgo_auth_config_apply_env(&cfg);
    ASSERT_STR_EQ(cfg.email_webhook, "http://hooks.local/email");
    unsetenv("FORGO_AUTH_EMAIL_WEBHOOK");
}

TEST(config_env_smtp_host) {
    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    setenv("FORGO_AUTH_SMTP_HOST", "smtp.local", 1);
    setenv("FORGO_AUTH_SMTP_PORT", "587", 1);
    setenv("FORGO_AUTH_SMTP_FROM", "noreply@example.com", 1);
    forgo_auth_config_apply_env(&cfg);
    ASSERT_STR_EQ(cfg.smtp_host, "smtp.local");
    ASSERT_EQ(cfg.smtp_port, 587);
    ASSERT_STR_EQ(cfg.smtp_from, "noreply@example.com");
    unsetenv("FORGO_AUTH_SMTP_HOST");
    unsetenv("FORGO_AUTH_SMTP_PORT");
    unsetenv("FORGO_AUTH_SMTP_FROM");
}

TEST(config_env_require_email) {
    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    ASSERT_EQ(cfg.require_email, 1);
    setenv("FORGO_AUTH_REQUIRE_EMAIL", "0", 1);
    forgo_auth_config_apply_env(&cfg);
    ASSERT_EQ(cfg.require_email, 0);
    unsetenv("FORGO_AUTH_REQUIRE_EMAIL");
}

TEST(config_load_email_fields) {
    const char *path = "/tmp/test_config_email.json";
    FILE *f = fopen(path, "w");
    fprintf(f,
        "{\n"
        "  \"email_webhook\": \"http://hooks.test/email\",\n"
        "  \"smtp_host\": \"mail.test\",\n"
        "  \"smtp_port\": 2525,\n"
        "  \"smtp_from\": \"auth@test.com\",\n"
        "  \"require_email\": false,\n"
        "  \"email_verification_ttl\": 3600\n"
        "}\n");
    fclose(f);

    ForgoAuthConfig cfg;
    forgo_auth_config_defaults(&cfg);
    ASSERT_EQ(forgo_auth_config_load_file(&cfg, path), 0);

    ASSERT_STR_EQ(cfg.email_webhook, "http://hooks.test/email");
    ASSERT_STR_EQ(cfg.smtp_host, "mail.test");
    ASSERT_EQ(cfg.smtp_port, 2525);
    ASSERT_STR_EQ(cfg.smtp_from, "auth@test.com");
    ASSERT_EQ(cfg.require_email, 0);
    ASSERT_EQ(cfg.email_verification_ttl, 3600);

    remove(path);
    forgo_auth_config_drop_file(&cfg);
}

/* ========================================================================= */
/*  Bootstrap safety checks                                                  */
/* ========================================================================= */

TEST(config_placeholder_token_detected) {
    ASSERT_EQ(forgo_auth_config_admin_token_is_placeholder(
                  "change-me-to-a-secure-random-token"), 1);
    ASSERT_EQ(forgo_auth_config_admin_token_is_placeholder("CHANGE_ME"), 1);
    ASSERT_EQ(forgo_auth_config_admin_token_is_placeholder("ChangeMe123"), 1);
    ASSERT_EQ(forgo_auth_config_admin_token_is_placeholder("your-token-here"), 1);
    ASSERT_EQ(forgo_auth_config_admin_token_is_placeholder("YOUR_TOKEN"), 1);
    ASSERT_EQ(forgo_auth_config_admin_token_is_placeholder("your-admin-token"), 1);
    ASSERT_EQ(forgo_auth_config_admin_token_is_placeholder("REPLACE_ME"), 1);
    ASSERT_EQ(forgo_auth_config_admin_token_is_placeholder("replace-me"), 1);
    ASSERT_EQ(forgo_auth_config_admin_token_is_placeholder("<your-token>"), 1);
    ASSERT_EQ(forgo_auth_config_admin_token_is_placeholder("<TOKEN>"), 1);
    /* Substring anywhere, not just prefix */
    ASSERT_EQ(forgo_auth_config_admin_token_is_placeholder("prefix-changeme"), 1);
}

TEST(config_placeholder_token_not_detected) {
    ASSERT_EQ(forgo_auth_config_admin_token_is_placeholder(NULL), 0);
    ASSERT_EQ(forgo_auth_config_admin_token_is_placeholder(""), 0);
    ASSERT_EQ(forgo_auth_config_admin_token_is_placeholder(
                  "q8Zr3xN2vYk9LmT4pW7sB1cF6hJ0dG5a"), 0);
    ASSERT_EQ(forgo_auth_config_admin_token_is_placeholder(
                  FORGO_AUTH_DEV_ADMIN_TOKEN), 0);
    /* Near-misses must not trip the guard */
    ASSERT_EQ(forgo_auth_config_admin_token_is_placeholder("change"), 0);
    ASSERT_EQ(forgo_auth_config_admin_token_is_placeholder("chang-eme"), 0);
    ASSERT_EQ(forgo_auth_config_admin_token_is_placeholder("your"), 0);
}

TEST(config_placeholder_patterns_null_terminated) {
    int n = 0;
    while (FORGO_AUTH_PLACEHOLDER_TOKEN_PATTERNS[n])
        n++;
    ASSERT(n > 0);
    for (int i = 0; i < n; i++)
        ASSERT_EQ(forgo_auth_config_admin_token_is_placeholder(
                      FORGO_AUTH_PLACEHOLDER_TOKEN_PATTERNS[i]), 1);
}

TEST(config_issuer_loopback_accepted) {
    ASSERT_EQ(forgo_auth_config_issuer_is_loopback("http://localhost"), 1);
    ASSERT_EQ(forgo_auth_config_issuer_is_loopback("http://localhost:8080"), 1);
    ASSERT_EQ(forgo_auth_config_issuer_is_loopback("http://localhost/auth"), 1);
    ASSERT_EQ(forgo_auth_config_issuer_is_loopback("http://127.0.0.1:9000"), 1);
    ASSERT_EQ(forgo_auth_config_issuer_is_loopback("http://[::1]:8080/"), 1);
}

TEST(config_issuer_loopback_rejected) {
    ASSERT_EQ(forgo_auth_config_issuer_is_loopback(NULL), 0);
    ASSERT_EQ(forgo_auth_config_issuer_is_loopback(""), 0);
    ASSERT_EQ(forgo_auth_config_issuer_is_loopback("https://auth.example.com"), 0);
    /* https is treated as a real deployment even on localhost */
    ASSERT_EQ(forgo_auth_config_issuer_is_loopback("https://localhost:8443"), 0);
    /* Hostname-prefix spoofing must not bypass the guard */
    ASSERT_EQ(forgo_auth_config_issuer_is_loopback(
                  "http://localhost.evil.com"), 0);
    ASSERT_EQ(forgo_auth_config_issuer_is_loopback(
                  "http://localhostevil.com"), 0);
    ASSERT_EQ(forgo_auth_config_issuer_is_loopback(
                  "http://127.0.0.1.nip.io"), 0);
    ASSERT_EQ(forgo_auth_config_issuer_is_loopback(
                  "http://localhost@evil.com"), 0);
    /* Case and scheme variants are not loopback */
    ASSERT_EQ(forgo_auth_config_issuer_is_loopback("HTTP://LOCALHOST"), 0);
    ASSERT_EQ(forgo_auth_config_issuer_is_loopback("localhost:8080"), 0);
}

/* ========================================================================= */
/*  Main                                                                     */
/* ========================================================================= */

int main(void) {
    fprintf(stderr, "\n=== forgo_auth_config tests ===\n\n");

    /* Defaults */
    RUN(config_defaults);

    /* Load/save */
    RUN(config_load);
    RUN(config_half_a_file_is_none);
    RUN(config_mistakes_are_said);
    RUN(config_checks_are_the_same_for_a_reload);
    RUN(config_load_nonexistent);

    /* Validation */
    RUN(config_validate_valid);
    RUN(config_validate_bad_port);

    /* Lookups */

    /* Domain lookups */

    /* Role expansion */

    /* Scope checking */

    /* Legacy format rejection */
    RUN(config_reject_legacy_format);

    /* Strict validation */

    /* Env overrides */
    RUN(config_env_override_port);
    RUN(config_env_override_issuer);

    /* Identity v2 config */
    RUN(config_defaults_email_fields);
    RUN(config_env_email_webhook);
    RUN(config_env_smtp_host);
    RUN(config_env_require_email);
    RUN(config_load_email_fields);

    /* Bootstrap safety checks */
    RUN(config_placeholder_token_detected);
    RUN(config_placeholder_token_not_detected);
    RUN(config_placeholder_patterns_null_terminated);
    RUN(config_issuer_loopback_accepted);
    RUN(config_issuer_loopback_rejected);

    return test_summary();
}
