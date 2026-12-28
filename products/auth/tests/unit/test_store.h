/*
    test_store.h
    ------------
    The store a test runs on, chosen when the test is compiled: in memory, or
    SQLite with -DTEST_STORE_SQLITE, or PostgreSQL with -DTEST_STORE_POSTGRES.
    Each call gives an empty one.
*/

#ifndef TEST_STORE_H
#define TEST_STORE_H

#include "forgo_auth_store.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(TEST_STORE_POSTGRES)
#include <libpq-fe.h>

static ForgoAuthStore *test_store_create(void) {
    const char *uri = getenv("TEST_POSTGRES_URI");
    PGconn *conn = PQconnectdb(uri ? uri : "");
    /* It deletes everything in the database: only in one made for tests */
    if (!uri || PQstatus(conn) != CONNECTION_OK || !strstr(PQdb(conn), "test")) {
        fprintf(stderr, "Set TEST_POSTGRES_URI to a running database with "
                        "\"test\" in its name. Everything in it is deleted.\n");
        exit(1);
    }
    PQclear(PQexec(conn, "SET client_min_messages = error"));
    PQclear(PQexec(conn, "DROP SCHEMA public CASCADE"));
    PQclear(PQexec(conn, "CREATE SCHEMA public"));
    PQfinish(conn);
    return forgo_auth_store_postgres_create(uri);
}
#elif defined(TEST_STORE_SQLITE)
static ForgoAuthStore *test_store_create(void) {
    return forgo_auth_store_sqlite_create(":memory:");
}
#else
static ForgoAuthStore *test_store_create(void) {
    return forgo_auth_store_memory_create();
}
#endif

#endif /* TEST_STORE_H */
