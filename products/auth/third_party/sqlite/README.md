# SQLite

The amalgamation of SQLite 3.55.0, unchanged, from
<https://sqlite.org/2026/sqlite-amalgamation-3550000.zip>.

SHA3-256 of the zip file, as sqlite.org/download.html gives it:
`d1ae05ff834bde94ce8d795034d3727ea12fae09711b96703539ba580b824214`

To update it: download the new one, compare its SHA3-256 with that page, replace
`sqlite3.c` and `sqlite3.h`, change this file, and run the tests with `SQLITE=1`.
