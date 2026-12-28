/*
    forgo_auth_store_rules.h
    ------------------------
    The rules of a domain (its scopes, roles and links) as JSON: what the SQL
    backends save and the admin API takes.
*/

#ifndef FORGO_AUTH_STORE_RULES_H
#define FORGO_AUTH_STORE_RULES_H

#include "forgo_auth_store.h"
#include "forgo_json.h"

/* A name of a scope or role: 1 to cap-1 characters that OAuth allows in one
   (RFC 6749 section 3.3), so no spaces. */
int forgo_auth_store_name_ok(const char *name, size_t cap);

/* Set the rules that a JSON object has, and leave the others:

     "scopes": [{"name": "...", "description": "..."}],
     "roles": [{"name": "...", "scopes": ["..."]}],
     "links": [{"label": "...", "url": "..."}],
     "members_only": false

   Scopes and roles may be objects too, as in the configuration file:
   {"name": "description"} and {"name": {"scopes": ["..."]}}.

   Returns 0, or -1 with the reason in why if one isn't valid or doesn't fit:
   d is then of no use. */
int forgo_auth_store_read_rules(ForgoAuthStoreDomain *d, const char *json,
                                char *why, size_t cap);

/* The same JSON, for the caller to free, or NULL */
char *forgo_auth_store_rules_json(const ForgoAuthStoreDomain *d);

const ForgoAuthStoreRole *
forgo_auth_store_find_role(const ForgoAuthStoreDomain *d, const char *name);

#endif /* FORGO_AUTH_STORE_RULES_H */
