/*
    test_client.h
    -------------
    Clients for tests, in a domain "test" that has the scopes they ask for: one
    without a domain gives nobody a token.
*/

#ifndef TEST_CLIENT_H
#define TEST_CLIENT_H

#include "forgo_auth_oauth.h"
#include "forgo_auth_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_put_in_domain(ForgoAuthStore *st, const char *client_id) {
    const ForgoAuthStoreClient *found = st->ops->find_client(st, client_id);
    if (!found)
        return;
    ForgoAuthStoreClient c = *found;
    ForgoAuthStoreDomain *d = calloc(1, sizeof(*d));
    const ForgoAuthStoreDomain *before = st->ops->find_domain(st, "test");
    if (before)
        *d = *before;
    snprintf(d->domain_id, sizeof(d->domain_id), "test");
    snprintf(d->display_name, sizeof(d->display_name), "Test");
    char words[FORGO_AUTH_STORE_MAX_SCOPE], *rest = NULL;
    snprintf(words, sizeof(words), "%s", c.allowed_scopes);
    for (char *w = strtok_r(words, " ", &rest); w; w = strtok_r(NULL, " ", &rest)) {
        int known = 0;
        for (int i = 0; i < d->num_scopes; i++)
            known |= strcmp(d->scopes[i].name, w) == 0;
        if (!known && d->num_scopes < FORGO_AUTH_STORE_MAX_DOMAIN_SCOPES)
            snprintf(d->scopes[d->num_scopes++].name, sizeof(d->scopes[0].name), "%s", w);
    }
    st->ops->put_domain(st, d);
    free(d);
    snprintf(c.domain_id, sizeof(c.domain_id), "test");
    st->ops->put_client(st, &c);
}

static inline int test_add_client_ext(ForgoAuthOAuthServer *srv, const char *client_id,
                                      const char *secret, const char *redirect_uri,
                                      int confidential, int grants, const char *scopes,
                                      const char *role) {
    int rc = forgo_auth_oauth_add_client_ext(srv, client_id, secret, redirect_uri,
                                             confidential, grants, scopes, role);
    if (rc == FORGO_AUTH_OAUTH_OK)
        test_put_in_domain(forgo_auth_oauth_get_store(srv), client_id);
    return rc;
}

static inline int test_add_client(ForgoAuthOAuthServer *srv, const char *client_id,
                                  const char *secret, const char *redirect_uri,
                                  int confidential) {
    return test_add_client_ext(srv, client_id, secret, redirect_uri, confidential, 0, NULL, NULL);
}

#define forgo_auth_oauth_add_client_ext test_add_client_ext
#define forgo_auth_oauth_add_client test_add_client

#endif
