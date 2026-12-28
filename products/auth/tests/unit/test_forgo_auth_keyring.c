/*
    test_forgo_auth_keyring.c
    -------------------------
    Unit tests for forgo_auth_keyring: signing keys in a directory.
*/

#include "test_framework.h"
#include "forgo_auth_keyring.h"

#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char g_dir[64];

static void new_dir(void) {
    snprintf(g_dir, sizeof(g_dir), "/tmp/forgo_keyring_XXXXXX");
    if (!mkdtemp(g_dir))
        abort();
}

static void remove_dir(void) {
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "rm -r %s", g_dir);
    ASSERT_EQ(system(cmd), 0);
}

static ForgoAuthKeyring two_keys(void) {
    ForgoAuthKeyring r = {.n = 2};
    for (int i = 0; i < 2; i++) {
        ForgoEd25519Key *k = &r.keys[i].key;
        if (forgo_crypto_ed25519_keygen(k) != 0)
            abort();
        r.keys[i].created_at = 1000 + i;
    }
    r.keys[1].active = 1;
    return r;
}

static void put(const char *text) {
    char path[128];
    snprintf(path, sizeof(path), "%s/keyring.json", g_dir);
    FILE *f = fopen(path, "w");
    fputs(text, f);
    fclose(f);
}

TEST(keyring_comes_back_as_it_was) {
    new_dir();
    ForgoAuthKeyring r = two_keys(), got;
    ASSERT_EQ(forgo_auth_keyring_read(g_dir, &got), 0); /* none yet */
    ForgoAuthKeyringStamp none = forgo_auth_keyring_stamp(g_dir);
    forgo_auth_keyring_add_retired(&r, "0123456789abcdef");
    ASSERT_EQ(forgo_auth_keyring_write(g_dir, &r), 0);
    ForgoAuthKeyringStamp first = forgo_auth_keyring_stamp(g_dir);
    ASSERT(memcmp(&none, &first, sizeof(none)) != 0);
    ASSERT_EQ(forgo_auth_keyring_read(g_dir, &got), 1);
    ASSERT_EQ(got.n, 2);
    ASSERT_EQ(got.keys[0].active, 0);
    ASSERT_EQ(got.keys[1].active, 1);
    ASSERT_EQ(got.keys[1].created_at, 1001);
    ASSERT_MEM_EQ(got.keys[1].key.pubkey, r.keys[1].key.pubkey, 32);
    ASSERT_EQ(forgo_auth_keyring_is_retired(&got, "0123456789abcdef"), 1);
    ASSERT_EQ(forgo_auth_keyring_is_retired(&got, "0123456789abcdee"), 0);

    char kid[17], path[128];
    struct stat st;
    forgo_auth_oauth_key_id(&r.keys[0].key, kid);
    snprintf(path, sizeof(path), "%s/key-%s.pem", g_dir, kid);
    ASSERT_EQ(stat(path, &st), 0);
    ASSERT_EQ(st.st_mode & 0777, 0600);

    /* Retired: its private part is gone from the disk */
    got.keys[0] = got.keys[1];
    got.n = 1;
    forgo_auth_keyring_add_retired(&got, kid);
    ASSERT_EQ(forgo_auth_keyring_write(g_dir, &got), 0);
    ASSERT(stat(path, &st) != 0);
    ForgoAuthKeyringStamp second = forgo_auth_keyring_stamp(g_dir);
    ASSERT(memcmp(&first, &second, sizeof(first)) != 0);
    ASSERT_EQ(forgo_auth_keyring_read(g_dir, &got), 1);
    ASSERT_EQ(got.n, 1);
    ASSERT_EQ(got.num_retired, 2);
    remove_dir();
}

TEST(keyring_that_is_broken_is_refused) {
    new_dir();
    ForgoAuthKeyring r = two_keys(), got;
    ASSERT_EQ(forgo_auth_keyring_write(g_dir, &r), 0);
    char a[17], b[17], text[512], pa[128], pb[128];
    forgo_auth_oauth_key_id(&r.keys[0].key, a);
    forgo_auth_oauth_key_id(&r.keys[1].key, b);

    put("");
    ASSERT_EQ(forgo_auth_keyring_read(g_dir, &got), -1);
    put("{\"signing_keys\":[]}");
    ASSERT_EQ(forgo_auth_keyring_read(g_dir, &got), -1);
    put("{\"signing_keys\":[{\"kid\":\"../../../../etc\",\"status\":\"active\"}]}");
    ASSERT_EQ(forgo_auth_keyring_read(g_dir, &got), -1);
    snprintf(text, sizeof(text),
             "{\"signing_keys\":[{\"kid\":\"%s\",\"status\":\"active\"},"
             "{\"kid\":\"%s\",\"status\":\"active\"}]}", a, b);
    put(text);
    ASSERT_EQ(forgo_auth_keyring_read(g_dir, &got), -1); /* two sign */

    /* As the version before wrote it */
    snprintf(text, sizeof(text),
             "{\"signing_keys\":[\n  {\"kid\":\"%s\",\"pem\":\"key-%s.pem\","
             "\"status\":\"active\",\"created_at\":17},\n"
             "  {\"kid\":\"%s\",\"pem\":\"key-%s.pem\",\"status\":\"retired\","
             "\"created_at\":16}\n]}\n", a, a, b, b);
    put(text);
    ASSERT_EQ(forgo_auth_keyring_read(g_dir, &got), 1);
    ASSERT_EQ(got.n, 1);
    ASSERT_EQ(got.keys[0].created_at, 17);
    ASSERT_EQ(forgo_auth_keyring_is_retired(&got, b), 1);

    /* The file of one key has another in it */
    snprintf(pa, sizeof(pa), "%s/key-%s.pem", g_dir, a);
    snprintf(pb, sizeof(pb), "%s/key-%s.pem", g_dir, b);
    ASSERT_EQ(rename(pb, pa), 0);
    ASSERT_EQ(forgo_auth_keyring_read(g_dir, &got), -1);
    remove_dir();
}

int main(void) {
    printf("\n=== forgo_auth_keyring tests ===\n\n");
    RUN(keyring_comes_back_as_it_was);
    RUN(keyring_that_is_broken_is_refused);

    return test_summary();
}
