/*
    forgo_auth_records.h
    --------------------
    Clients and domains as JSON: in requests to the admin API, and in the
    configuration file.
*/

#ifndef FORGO_AUTH_RECORDS_H
#define FORGO_AUTH_RECORDS_H

#include "forgo_auth_store.h"

#include <stddef.h>

/* Set what a JSON object says of a record, and leave the rest. Its id is only
   taken if it has none. They return 0, or -1 with the reason in why if
   something in it isn't valid or doesn't fit: the record is then of no use.
   For a client, 1 if all it lacks is a secret. */
int forgo_auth_records_read_client(ForgoAuthStoreClient *c, const char *json,
                                   char *why, size_t cap);
int forgo_auth_records_read_domain(ForgoAuthStoreDomain *d, const char *json,
                                   char *why, size_t cap);

typedef struct {
  int clients, domains; /* in the file */
  int saved, removed;   /* that it changed in the store */
} ForgoAuthRecordsImport;

/* Take the clients and domains of a configuration file, which is JSON.

   The store is what counts, and the file only says what is to be set up. The
   store remembers each entry it took. One that is new or changed in the file
   replaces what is in the store, and one that is gone from it is removed there.
   All others stay as they are in the store: also those that were changed, or
   removed, by the admin API since. Only a domain that was removed comes back,
   with a client of it that is new or changed.

   With is_public, secrets that are only placeholders in an example aren't
   taken: anyone can know them.

   Several servers may do this at once. Returns 0, or -1 with the reason in why:
   nothing is changed if an entry isn't valid. */
int forgo_auth_records_import(ForgoAuthStore *st, const char *file,
                              int is_public, ForgoAuthRecordsImport *done,
                              char *why, size_t cap);

/* Give the roles of older versions, which belonged to no domain, to the one
   that they are of. Where that isn't certain they give nothing, and a warning
   says so. Returns 0, or -1 if the store failed. */
int forgo_auth_records_assign_old_roles(ForgoAuthStore *st);

/* Tell the operator, on stderr, which clients and domains in the store aren't
   set up so that they work, or are safe. Returns 0, or -1 if it failed. */
int forgo_auth_records_warn(ForgoAuthStore *st);

#endif /* FORGO_AUTH_RECORDS_H */
