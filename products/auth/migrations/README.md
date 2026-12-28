# Database Migrations

The complete schema as SQL, to read or to apply by hand.

**The server doesn't read these files.** At startup it creates missing tables
itself, from the schema in `libs/forgo_auth_store/src/`, and adds the columns
and indexes that an older database lacks. Its schema has no foreign keys or
triggers, which these files have.

So there is seldom a reason to run one. If you do: make a backup, stop the
servers, run each file that the database doesn't have yet, once, and stop at the
first error:

```sh
sqlite3 -bail forgo.db < migrations/sqlite/006_records.sql
psql -v ON_ERROR_STOP=1 "$FORGO_AUTH_STORE" -f migrations/postgres/006_records.sql
```

A database that a server of this version has used has them all.

With PostgreSQL, a server changes the schema only at the first start of a
version that has another one, and keeps in `settings` which one that was. While
something else reads the tables, such as `pg_dump`, it tries again for up to two
minutes.

## Changing the schema

1. Change the schema in both `forgo_auth_store_sqlite.c` and
   `forgo_auth_store_postgres.c`. A new column also goes in SQLite's
   `ADDED_COLUMNS`, and in PostgreSQL's `ALTER TABLE ... IF NOT EXISTS`. A new
   index goes in `SQL_INDEXES` in `forgo_auth_store_sql.c`.
2. Add a numbered file here, for both: `NNN_description.sql`.
3. Run `make test-unit-sqlite SQLITE=1` and
   `make test-unit-postgres POSTGRES=1`. They start the server's store on a
   database made from these files.

## Directory structure

```
migrations/
├── sqlite/
│   ├── 001_initial.sql
│   ├── 002_login_state.sql
│   ├── 003_login_nonce.sql
│   ├── 004_email_codes.sql
│   ├── 005_settings.sql
│   ├── 006_records.sql
│   └── 007_login_failures.sql
├── postgres/
│   ├── 001_initial.sql
│   ├── 002_login_state.sql
│   ├── 003_login_nonce.sql
│   ├── 004_email_codes.sql
│   ├── 005_settings.sql
│   ├── 006_records.sql
│   └── 007_login_failures.sql
└── README.md
```

The initial migration defines the complete schema (14 tables, indexes, and
constraints). Future migrations add incremental changes on top.
