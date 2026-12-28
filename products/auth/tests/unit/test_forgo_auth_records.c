/*
    test_forgo_auth_records.c
    -------------------------
    Unit tests for forgo_auth_records: clients and domains as JSON, and what a
    configuration file does to those in the store.
*/

#include "test_framework.h"
#include "test_store.h"
#include "forgo_auth_records.h"
#include "forgo_auth_store_rules.h"

static char g_why[512];

static int import(ForgoAuthStore *st, const char *file, ForgoAuthRecordsImport *done) {
    g_why[0] = '\0';
    return forgo_auth_records_import(st, file, 1, done, g_why, sizeof(g_why));
}

#define SHOP "{\"domain_id\":\"shop\",\"display_name\":\"Shop\",\"default_role\":\"user\"," \
             "\"scopes\":{\"read\":\"Read\"},\"roles\":{\"user\":{\"scopes\":[\"read\"]}},\"client_ids\":[\"app\"]}"
#define APP(secret) "{\"client_id\":\"app\",\"client_secret\":\"" secret "\",\"allowed_scopes\":[\"openid\",\"read\"]}"
#define CLI "{\"client_id\":\"cli\",\"domain_id\":\"shop\",\"grant_types\":[\"device_code\"]}"
#define FILE_OF(domains, clients) "{\"domains\":[" domains "],\"clients\":[" clients "]}"

/* As if the admin API had done it */
static void describe(ForgoAuthStore *st, const char *id, const char *text) {
    ForgoAuthStoreClient c = *st->ops->find_client(st, id);
    snprintf(c.description, sizeof(c.description), "%s", text);
    st->ops->put_client(st, &c);
}

TEST(file_sets_up_an_empty_store) {
    ForgoAuthStore *st = test_store_create();
    ForgoAuthRecordsImport n;
    ASSERT_EQ(import(st, FILE_OF(SHOP, APP("one") "," CLI), &n), 0);
    ASSERT_EQ(n.saved, 3);
    ASSERT_EQ(n.clients, 2);
    const ForgoAuthStoreClient *app = st->ops->find_client(st, "app");
    ASSERT_NOT_NULL(app);
    ASSERT_STR_EQ(app->domain_id, "shop"); /* the domain says so */
    ASSERT_STR_EQ(app->allowed_scopes, "openid read");
    ASSERT_EQ(app->confidential, 1);
    ASSERT_EQ(app->grant_types, 1);
    ASSERT_EQ(st->ops->find_client(st, "cli")->grant_types, 4);
    const ForgoAuthStoreDomain *d = st->ops->find_domain(st, "shop");
    ASSERT_STR_EQ(d->scopes[0].description, "Read");
    ASSERT_STR_EQ(forgo_auth_store_find_role(d, "user")->scopes, "read");
    ASSERT_EQ(import(st, FILE_OF(SHOP, APP("one") "," CLI), &n), 0);
    ASSERT_EQ(n.saved + n.removed, 0);
    st->ops->destroy(st);
}

TEST(file_and_admin_dont_undo_each_other) {
    ForgoAuthStore *st = test_store_create();
    ForgoAuthRecordsImport n;
    ASSERT_EQ(import(st, FILE_OF(SHOP, APP("one") "," CLI), &n), 0);
    ForgoAuthStoreClient before = *st->ops->find_client(st, "app");

    /* What the admin changes and removes stays so, however the file looks */
    describe(st, "app", "admin's");
    ASSERT_EQ(st->ops->remove_client(st, "cli"), 0);
    ASSERT_EQ(import(st, " { \"clients\" : [ " CLI " , " APP("one") " ] , \"domains\" : [" SHOP "] } ", &n), 0);
    ASSERT_EQ(n.saved + n.removed, 0);
    ASSERT_STR_EQ(st->ops->find_client(st, "app")->description, "admin's");
    ASSERT_NULL(st->ops->find_client(st, "cli"));

    /* An entry that changes counts again: the old secret is gone */
    ASSERT_EQ(import(st, FILE_OF(SHOP, APP("two") "," CLI), &n), 0);
    ASSERT_EQ(n.saved, 1);
    ASSERT(memcmp(st->ops->find_client(st, "app")->secret_hash, before.secret_hash, 32) != 0);
    ASSERT_STR_EQ(st->ops->find_client(st, "app")->description, "");

    /* So does one that goes. What the admin added stays */
    ForgoAuthStoreClient own = before;
    snprintf(own.client_id, sizeof(own.client_id), "own");
    own.version = 0;
    ASSERT_EQ(st->ops->put_client(st, &own), 0);
    ASSERT_EQ(import(st, FILE_OF(SHOP, CLI), &n), 0);
    ASSERT_EQ(n.removed, 1);
    ASSERT_NULL(st->ops->find_client(st, "app"));
    ASSERT_NOT_NULL(st->ops->find_client(st, "own"));
    /* Not its domain with it */
    ASSERT_EQ(import(st, FILE_OF("", ""), &n), 0);
    ASSERT_NOT_NULL(st->ops->find_domain(st, "shop"));
    ASSERT_EQ(st->ops->remove_client(st, "own"), 0);
    ASSERT_EQ(import(st, FILE_OF("", ""), &n), 0);
    ASSERT_NULL(st->ops->find_domain(st, "shop"));
    /* And it can come back */
    ASSERT_EQ(import(st, FILE_OF(SHOP, APP("one")), &n), 0);
    ASSERT_EQ(n.saved, 2);
    st->ops->destroy(st);
}

TEST(file_brings_a_domain_back_with_a_new_client) {
    ForgoAuthStore *st = test_store_create();
    ForgoAuthRecordsImport n;
    ASSERT_EQ(import(st, FILE_OF(SHOP, APP("one")), &n), 0);
    ASSERT_EQ(st->ops->remove_domain(st, "shop", NULL), 0);
    /* What an admin removed stays away, as long as the file says nothing new */
    ASSERT_EQ(import(st, FILE_OF(SHOP, APP("one")), &n), 0);
    ASSERT_NULL(st->ops->find_domain(st, "shop"));
    ASSERT_EQ(import(st, FILE_OF(SHOP, APP("one") "," CLI), &n), 0);
    ASSERT_NOT_NULL(st->ops->find_domain(st, "shop"));
    ASSERT_NOT_NULL(st->ops->find_client(st, "cli"));
    ASSERT_NULL(st->ops->find_client(st, "app"));
    ASSERT_EQ(import(st, FILE_OF(SHOP, APP("one") "," CLI), &n), 0);
    ASSERT_EQ(n.saved, 0);
    st->ops->destroy(st);
}

/* A store that can't be read now and then */
static const ForgoAuthStoreOps *g_real;
static int g_fail_after;

static const ForgoAuthStoreClient *flaky_find_client(ForgoAuthStore *st, const char *id) {
    if (g_fail_after-- == 0) {
        st->failed = 1;
        return NULL;
    }
    return g_real->find_client(st, id);
}

static const ForgoAuthStoreDomain *flaky_find_domain(ForgoAuthStore *st, const char *id) {
    if (g_fail_after-- == 0) {
        st->failed = 1;
        return NULL;
    }
    return g_real->find_domain(st, id);
}

TEST(what_cant_be_read_isnt_gone) {
    for (int at = 0; at < 12; at++) {
        ForgoAuthStore *st = test_store_create();
        ForgoAuthRecordsImport n;
        ASSERT_EQ(import(st, FILE_OF(SHOP, APP("one") "," CLI), &n), 0);
        g_real = st->ops;
        ForgoAuthStoreOps flaky = *st->ops;
        flaky.find_client = flaky_find_client;
        flaky.find_domain = flaky_find_domain;
        st->ops = &flaky;
        g_fail_after = at;
        int rc = import(st, FILE_OF("", ""), &n);
        st->ops = g_real;
        if (g_fail_after >= 0) { /* it never came to that */
            ASSERT_EQ(rc, 0);
            ASSERT(at > 0);
            at = 12;
        } else {
            ASSERT_NEQ(rc, 0);
        }
        /* Next time it still knows what it set up */
        ASSERT_EQ(import(st, FILE_OF("", ""), &n), 0);
        ASSERT_NULL(st->ops->find_client(st, "app"));
        ASSERT_NULL(st->ops->find_client(st, "cli"));
        ASSERT_NULL(st->ops->find_domain(st, "shop"));
        st->ops->destroy(st);
    }
}

static int g_unreadable;

static const ForgoAuthStoreDomain *unreadable_find_domain(ForgoAuthStore *st, const char *id) {
    return g_unreadable ? NULL : g_real->find_domain(st, id);
}

static int unreadable_list_domains(ForgoAuthStore *st, ForgoAuthStoreDomain *out, int max) {
    int n = g_real->list_domains(st, out, max);
    for (int i = 0; i < n; i++)
        out[i].unreadable = g_unreadable;
    return n;
}

static int readable_put_domain(ForgoAuthStore *st, const ForgoAuthStoreDomain *d) {
    int rc = g_real->put_domain(st, d);
    g_unreadable = g_unreadable && rc != 0;
    return rc;
}

/* A domain whose rules can't be read doesn't keep the server from starting */
TEST(file_mends_or_removes_an_unreadable_domain) {
    for (int gone = 0; gone <= 1; gone++) {
        ForgoAuthStore *st = test_store_create();
        ForgoAuthRecordsImport n;
        ASSERT_EQ(import(st, FILE_OF(SHOP, ""), &n), 0);
        g_real = st->ops;
        ForgoAuthStoreOps odd = *st->ops;
        odd.find_domain = unreadable_find_domain;
        odd.list_domains = unreadable_list_domains;
        odd.put_domain = readable_put_domain;
        st->ops = &odd;
        g_unreadable = 1;
        int rc = import(st, gone ? FILE_OF("", "") : FILE_OF("{\"domain_id\":\"shop\",\"display_name\":\"New\"}", ""), &n);
        st->ops = g_real;
        ASSERT_EQ(rc, 0);
        const ForgoAuthStoreDomain *d = st->ops->find_domain(st, "shop");
        if (gone)
            ASSERT_NULL(d);
        else
            ASSERT_STR_EQ(d->display_name, "New");
        st->ops->destroy(st);
    }
}

TEST(file_replaces_what_an_older_version_left) {
    ForgoAuthStore *st = test_store_create();
    ForgoAuthRecordsImport n;
    ForgoAuthStoreClient old = {.client_id = "app", .has_secret = 1, .confidential = 1};
    ASSERT_EQ(st->ops->put_client(st, &old), 0);
    snprintf(old.client_id, sizeof(old.client_id), "stranger");
    ASSERT_EQ(st->ops->put_client(st, &old), 0);
    ASSERT_EQ(import(st, FILE_OF(SHOP, APP("one")), &n), 0);
    ASSERT_NEQ(st->ops->find_client(st, "app")->secret_hash[0] | st->ops->find_client(st, "app")->secret_hash[1], 0);
    ASSERT_NOT_NULL(st->ops->find_client(st, "stranger")); /* only warned about */
    st->ops->destroy(st);
}

TEST(file_with_a_mistake_changes_nothing) {
    static const char *const FILES[] = {
        FILE_OF(SHOP, "{\"client_id\":\"\"}"),
        FILE_OF(SHOP, "{\"client_id\":\"a b\",\"domain_id\":\"shop\"}"),
        FILE_OF(SHOP, "{\"client_id\":\"token\",\"domain_id\":\"shop\"}"),
        FILE_OF(SHOP, "{\"client_id\":\"lost\"}"),
        FILE_OF(SHOP, "{\"client_id\":\"lost\",\"domain_id\":\"none\"}"),
        FILE_OF(SHOP, CLI "," CLI),
        FILE_OF(SHOP "," SHOP, CLI),
        FILE_OF(SHOP, "{\"client_id\":\"c\",\"domain_id\":\"shop\",\"confidential\":true}"),
        FILE_OF(SHOP, "{\"client_id\":\"c\",\"domain_id\":\"shop\",\"grant_types\":[\"password\"]}"),
        FILE_OF(SHOP, "{\"client_id\":\"c\",\"domain_id\":\"shop\",\"allowed_scopes\":\"read\"}"),
        FILE_OF(SHOP, "{\"client_id\":\"c\",\"domain_id\":\"shop\",\"allowed_scopes\":[\"a b\"]}"),
        FILE_OF(SHOP, "{\"client_id\":\"c\",\"domain_id\":\"shop\",\"redirect_uri\":7}"),
        FILE_OF("{\"domain_id\":\"d\",\"default_role\":\"x\",\"roles\":{\"y\":{}}}", ""),
        FILE_OF("{\"domain_id\":\"d\",\"links\":[{\"label\":\"x\",\"url\":\"javascript:1\"}]}", ""),
        FILE_OF("{\"domain_id\":\"d\",\"scopes\":[{\"name\":\"x\"},{\"name\":\"x\"}]}", ""),
        FILE_OF("{\"domain_id\":\"d\",\"scopes\":[\"x\"]}", ""),
        "{\"clients\":{}}",
        FILE_OF(SHOP, "{\"client_id\":\"c\",\"domain_id\":\"shop\",\"redirect_uris\":[\"https://a\"]}"),
        FILE_OF("{\"domain_id\":\"d\",\"member_only\":true}", ""),
        FILE_OF("{\"domain_id\":\"d\",\"members_only\":\"yes\"}", ""),
        FILE_OF(SHOP, APP("change-me-to-a-secure-secret")),
    };
    ForgoAuthStore *st = test_store_create();
    ForgoAuthRecordsImport n;
    for (size_t i = 0; i < sizeof(FILES) / sizeof(FILES[0]); i++) {
        if (import(st, FILES[i], &n) != -1)
            printf("    taken: %s\n", FILES[i]);
        ASSERT_EQ(import(st, FILES[i], &n), -1);
        ASSERT_NEQ(g_why[0], 0);
        ASSERT_NULL(st->ops->find_domain(st, "shop"));
    }
    st->ops->destroy(st);
}

TEST(lists_that_dont_fit_are_refused) {
    char json[8192] = "{\"client_id\":\"c\",\"allowed_scopes\":[";
    for (int i = 0; i < 100; i++)
        snprintf(json + strlen(json), sizeof(json) - strlen(json), "%s\"scope:%d\"", i ? "," : "", i);
    strcat(json, "]}");
    ForgoAuthStoreClient c = {0};
    ASSERT_EQ(forgo_auth_records_read_client(&c, json, g_why, sizeof(g_why)), -1);
    snprintf(json, sizeof(json), "{\"domain_id\":\"d\",\"display_name\":\"%0300d\"}", 0);
    ForgoAuthStoreDomain d = {0};
    ASSERT_EQ(forgo_auth_records_read_domain(&d, json, g_why, sizeof(g_why)), -1);
    snprintf(json, sizeof(json), "{\"domain_id\":\"d\",\"scopes\":{");
    for (int i = 0; i < FORGO_AUTH_STORE_MAX_DOMAIN_SCOPES + 1; i++)
        snprintf(json + strlen(json), sizeof(json) - strlen(json), "%s\"s%d\":\"\"", i ? "," : "", i);
    strcat(json, "}}");
    memset(&d, 0, sizeof(d));
    ASSERT_EQ(forgo_auth_records_read_domain(&d, json, g_why, sizeof(g_why)), -1);
}

TEST(old_roles_get_their_domain) {
    ForgoAuthStore *st = test_store_create();
    ForgoAuthRecordsImport n;
#define ROLES(...) "\"roles\":{" __VA_ARGS__ "}}"
    ASSERT_EQ(import(st, FILE_OF("{\"domain_id\":\"a\"," ROLES("\"admin\":{},\"only-a\":{}") ","
                                 "{\"domain_id\":\"b\"," ROLES("\"admin\":{},\"b:editor\":{}"), ""), &n), 0);
    static const struct { const char *role, *domain; } OLD[] = {
        {"only-a", "a"}, {"b:editor", "b"}, {"admin", ""}, {"nobody's", ""}, {"a:gone", "a"}};
    for (int i = 0; i < 5; i++) {
        char user[16];
        snprintf(user, sizeof(user), "usr_%d", i);
        ASSERT_EQ(st->ops->add_user_role(st, user, "", OLD[i].role), 0);
    }
    for (int again = 0; again < 2; again++) {
        ASSERT_EQ(forgo_auth_records_assign_old_roles(st), 0);
        for (int i = 0; i < 5; i++) {
            char user[16];
            ForgoAuthStoreUserRole roles[2];
            snprintf(user, sizeof(user), "usr_%d", i);
            ASSERT_EQ(st->ops->list_user_roles(st, user, NULL, roles, 2), 1);
            ASSERT_STR_EQ(roles[0].domain_id, OLD[i].domain);
        }
    }
    st->ops->destroy(st);
}

int main(void) {
    printf("\n=== forgo_auth_records tests ===\n\n");
    RUN(file_sets_up_an_empty_store);
    RUN(file_and_admin_dont_undo_each_other);
    RUN(file_brings_a_domain_back_with_a_new_client);
    RUN(what_cant_be_read_isnt_gone);
    RUN(file_mends_or_removes_an_unreadable_domain);
    RUN(file_replaces_what_an_older_version_left);
    RUN(file_with_a_mistake_changes_nothing);
    RUN(lists_that_dont_fit_are_refused);
    RUN(old_roles_get_their_domain);
    return test_summary();
}
