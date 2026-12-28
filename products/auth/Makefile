# =============================================================================
# forgo-auth top-level Makefile
#
# Orchestrates builds across all libraries and tools.
# Libraries are built first, then tools link against them.
#
# Usage:
#     make              # build everything (release)
#     make debug        # build everything (debug, with sanitizers)
#     make clean        # remove all build artifacts
#     make test         # run all tests
#     make help         # show all targets
# =============================================================================

# -- Toolchain ----------------------------------------------------------------

CC       ?= cc
AR       ?= ar
CFLAGS   := -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes \
             -Wno-overlength-strings -MMD -MP

# What a store lookup returns is const, as changes to it are not saved. Both
# compilers only warn when const is lost, each under its own name: an error.
CONST_ERROR := $(shell $(CC) -Werror -Werror=discarded-qualifiers -fsyntax-only -x c /dev/null 2>/dev/null \
             && echo -Werror=discarded-qualifiers \
             || echo -Werror=incompatible-pointer-types-discards-qualifiers)
CFLAGS += $(CONST_ERROR)

# Make memory bugs harder to use: checks on the stack and in libc, addresses
# that can't be known, and tables that can't be written
HARDEN_CFLAGS  := -fstack-protector-strong -fPIE
HARDEN_LDFLAGS :=
ifeq ($(shell uname -s),Linux)
HARDEN_LDFLAGS := -pie -Wl,-z,relro,-z,now,-z,noexecstack
endif
CFLAGS += $(HARDEN_CFLAGS)

# For flags of your own: make EXTRA_CFLAGS=... Setting CFLAGS would replace all
# of the above
CFLAGS += $(EXTRA_CFLAGS)

# Version: from this product's own tags (auth@1.2.3), or else the commit. Only
# changes in this directory make it dirty: the repository has other projects.
VERSION := $(shell v=$$(git describe --tags --always --match 'auth@*' 2>/dev/null) || v=dev; \
	[ "$$v" = dev ] || git diff --quiet HEAD -- . 2>/dev/null || v=$$v-dirty; \
	echo "$$v" | sed 's/^auth@//')

# Release flags (default)
RELEASE_CFLAGS := -O3 -DNDEBUG -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2
DEBUG_CFLAGS   := -U_FORTIFY_SOURCE -O0 -g -fsanitize=address,undefined -fno-omit-frame-pointer
VERSION_CFLAGS := -DFORGO_VERSION=\"$(VERSION)\"

# -- Directories --------------------------------------------------------------

BUILD    := build
LIBS_DIR := libs
TOOLS_DIR := tools

# -- Libraries (link order: dependents before dependencies) -------------------
# The linker resolves symbols left-to-right, so libraries that USE symbols
# must appear before libraries that PROVIDE them.

LIBS := forgo_auth_admin forgo_auth_records forgo_auth_vault forgo_auth_keyring forgo_auth_oauth forgo_auth_email forgo_auth_config forgo_auth_store forgo_crypto forgo_json forgo_base64url forgo_auth_util forgo_http_server forgo_http forgo_tpl forgo_qr

# -- Tools --------------------------------------------------------------------

TOOLS := forgo-auth-server forgo-auth

# -- Derived paths ------------------------------------------------------------

LIB_ARCHIVES := $(foreach lib,$(LIBS),$(BUILD)/lib/lib$(lib).a)
LIB_INCLUDES := $(foreach lib,$(LIBS),-I$(LIBS_DIR)/$(lib)/include)
TOOL_BINS    := $(foreach tool,$(TOOLS),$(BUILD)/bin/$(tool))

# Shared include for forgo_auth_util (needed by most libs)
UTIL_INC := -I$(LIBS_DIR)/forgo_auth_util/include
CRYPTO_INC := -I$(LIBS_DIR)/forgo_crypto/include
JSON_INC := -I$(LIBS_DIR)/forgo_json/include
BASE64URL_INC := -I$(LIBS_DIR)/forgo_base64url/include

# -- Include extracted build rules --------------------------------------------

include mk/lib.mk
include mk/sodium.mk
include mk/store.mk

# =============================================================================
# Targets
# =============================================================================

# Build targets
.PHONY: all debug clean libs $(TOOLS) docker docker-postgres

# Test targets
.PHONY: test test-unit test-integration test-e2e test-horizontal
.PHONY: test-horizontal-postgres test-horizontal-postgres-docker test-sqlite
.PHONY: test-security test-single-use test-attacks test-keys test-records test-logins test-web test-proxy test-unit-sqlite test-unit-postgres

# Coverage targets
.PHONY: coverage

# Dev targets
.PHONY: ui-modules fmt fmt-check lint help demo seed bootstrap install-hooks install test-go watch test-cluster dev

all: libs $(TOOLS)

# Install binaries to PREFIX (default: /usr/local/bin)
PREFIX ?= /usr/local/bin
install: forgo-auth-server forgo-auth
	@mkdir -p $(PREFIX)
	cp $(BUILD)/bin/forgo-auth-server $(PREFIX)/forgo-auth-server
	cp $(BUILD)/bin/forgo-auth $(PREFIX)/forgo-auth
	@echo "Installed forgo-auth-server and forgo-auth to $(PREFIX)"

debug: CFLAGS += $(DEBUG_CFLAGS)
debug: RELEASE_CFLAGS :=
debug: libs $(TOOLS)

# -- Libraries ----------------------------------------------------------------

libs: $(LIB_ARCHIVES)

# forgo_auth_util (no external deps, built first)
$(eval $(call simple_lib,forgo_auth_util,,))

# forgo_json (no external deps)
$(eval $(call simple_lib,forgo_json,,))

# forgo_base64url (no external deps)
$(eval $(call simple_lib,forgo_base64url,,))

# forgo_auth_config (depends on forgo_auth_util + forgo_json)
$(eval $(call simple_lib,forgo_auth_config,$(CRYPTO_INC) $(UTIL_INC) $(JSON_INC),$(BUILD)/lib/libforgo_auth_util.a $(BUILD)/lib/libforgo_json.a))

# forgo_auth_oauth (depends on crypto + config + store + util + base64url + json)
$(eval $(call simple_lib,forgo_auth_oauth,$(CRYPTO_INC) -I$(LIBS_DIR)/forgo_auth_config/include -I$(LIBS_DIR)/forgo_auth_store/include $(UTIL_INC) $(BASE64URL_INC) $(JSON_INC),$(BUILD)/lib/libforgo_crypto.a $(BUILD)/lib/libforgo_auth_config.a $(BUILD)/lib/libforgo_auth_store.a $(BUILD)/lib/libforgo_auth_util.a $(BUILD)/lib/libforgo_base64url.a $(BUILD)/lib/libforgo_json.a))

# forgo_auth_records (depends on config + store + crypto + util + json + base64url)
RECORDS_INC := -I$(LIBS_DIR)/forgo_auth_records/include
$(eval $(call simple_lib,forgo_auth_records,-I$(LIBS_DIR)/forgo_auth_config/include -I$(LIBS_DIR)/forgo_auth_store/include $(CRYPTO_INC) $(UTIL_INC) $(JSON_INC) $(BASE64URL_INC),$(BUILD)/lib/libforgo_auth_config.a $(BUILD)/lib/libforgo_auth_store.a $(BUILD)/lib/libforgo_crypto.a $(BUILD)/lib/libforgo_auth_util.a $(BUILD)/lib/libforgo_json.a $(BUILD)/lib/libforgo_base64url.a))

# forgo_auth_admin (depends on records + crypto + config + store + oauth + util + json + base64url)
$(eval $(call simple_lib,forgo_auth_admin,$(RECORDS_INC) -I$(LIBS_DIR)/forgo_auth_vault/include $(CRYPTO_INC) -I$(LIBS_DIR)/forgo_auth_config/include -I$(LIBS_DIR)/forgo_auth_store/include -I$(LIBS_DIR)/forgo_auth_oauth/include -I$(LIBS_DIR)/forgo_base64url/include $(UTIL_INC) $(JSON_INC),$(BUILD)/lib/libforgo_crypto.a $(BUILD)/lib/libforgo_auth_config.a $(BUILD)/lib/libforgo_auth_store.a $(BUILD)/lib/libforgo_auth_oauth.a $(BUILD)/lib/libforgo_auth_util.a $(BUILD)/lib/libforgo_json.a $(BUILD)/lib/libforgo_base64url.a))

# forgo_auth_email (depends on crypto + util + base64url)
EMAIL_INC := -I$(LIBS_DIR)/forgo_auth_email/include
$(eval $(call simple_lib,forgo_auth_email,$(CRYPTO_INC) $(UTIL_INC) $(BASE64URL_INC) $(JSON_INC),$(BUILD)/lib/libforgo_json.a $(BUILD)/lib/libforgo_crypto.a $(BUILD)/lib/libforgo_auth_util.a $(BUILD)/lib/libforgo_base64url.a))

# forgo_auth_vault (depends on store + crypto + util)
VAULT_INC := -I$(LIBS_DIR)/forgo_auth_vault/include
$(eval $(call simple_lib,forgo_auth_vault,-I$(LIBS_DIR)/forgo_auth_store/include $(CRYPTO_INC) $(UTIL_INC),$(BUILD)/lib/libforgo_auth_store.a $(BUILD)/lib/libforgo_crypto.a $(BUILD)/lib/libforgo_auth_util.a))

# forgo_auth_keyring (depends on oauth + crypto + json)
$(eval $(call simple_lib,forgo_auth_keyring,-I$(LIBS_DIR)/forgo_auth_oauth/include -I$(LIBS_DIR)/forgo_auth_store/include $(CRYPTO_INC) $(JSON_INC),$(BUILD)/lib/libforgo_auth_oauth.a $(BUILD)/lib/libforgo_crypto.a $(BUILD)/lib/libforgo_json.a))

# forgo_crypto (multi-source — stays as explicit rules)

CRYPTO_SRC := $(LIBS_DIR)/forgo_crypto/src
CRYPTO_SRCS := $(CRYPTO_SRC)/sodium.c \
               $(CRYPTO_SRC)/sha1.c \
               $(CRYPTO_SRC)/totp.c \
               $(CRYPTO_SRC)/pem.c \
               $(CRYPTO_SRC)/legacy.c
CRYPTO_OBJS := $(patsubst $(CRYPTO_SRC)/%.c,$(BUILD)/obj/%.o,$(CRYPTO_SRCS))

$(BUILD)/obj/%.o: $(CRYPTO_SRC)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(RELEASE_CFLAGS) $(CRYPTO_INC) $(SODIUM_CFLAGS) \
		-c $< -o $@

$(BUILD)/lib/libforgo_crypto.a: $(CRYPTO_OBJS)
	@mkdir -p $(BUILD)/lib
	$(AR) rcs $@ $^

# forgo_http (no external deps)
$(eval $(call simple_lib,forgo_http,,))

# forgo_http_server (depends on http)
$(eval $(call simple_lib,forgo_http_server,-I$(LIBS_DIR)/forgo_http/include,$(BUILD)/lib/libforgo_http.a))

# forgo_tpl (no external deps)
$(eval $(call simple_lib,forgo_tpl,,))

# forgo_qr (no external deps — standalone QR code encoder)
$(eval $(call simple_lib,forgo_qr,,))

# forgo_auth_store — rules in mk/store.mk

# -- Embed tool (host tool, built first) --------------------------------------

EMBED := $(BUILD)/tools/embed

$(EMBED): tools/embed/embed.c
	@mkdir -p $(BUILD)/tools
	$(CC) -std=c11 -O2 -Wall $< -o $@

# -- Generated web assets ----------------------------------------------------

WEB_DIR   := $(TOOLS_DIR)/forgo_auth_server/web

# forgo-ui: a pinned release, fetched once and kept when `make clean` runs. Only
# the files the pages load are embedded: web/ui-modules.txt has them, and
# `make ui-modules` writes it anew.
UI         := .cache/forgo-ui
UI_FETCHED := $(UI)/.sha256
UI_FILES   := $(shell cat $(WEB_DIR)/ui-modules.txt)
UI_ARGS    := $(foreach f,$(UI_FILES),$(UI)/$(f):/static/ui/$(f))

$(UI_FETCHED): scripts/fetch-forgo-ui.sh
	@scripts/fetch-forgo-ui.sh $(UI) && touch $@

ui-modules: $(UI_FETCHED)
	scripts/ui-modules.py $(UI) > $(WEB_DIR)/ui-modules.txt

# Vendored forgo-ui library (pinned via scripts/sync-forgo-ui.sh). Each .js
# is embedded at a URL that mirrors its on-disk path under web/, so the
# library's relative-import graph resolves unchanged once served.
VENDOR_UI      := $(WEB_DIR)/vendor/forgo-ui
VENDOR_UI_JS   := $(wildcard $(VENDOR_UI)/src/*.js $(VENDOR_UI)/src/*/*.js $(VENDOR_UI)/src/*/*/*.js)
VENDOR_UI_ARGS := $(foreach f,$(VENDOR_UI_JS),$(f):/static/$(patsubst $(WEB_DIR)/%,%,$(f)))

WEB_FILES := $(wildcard $(WEB_DIR)/*.html $(WEB_DIR)/*.css $(WEB_DIR)/*.js) \
              $(wildcard $(WEB_DIR)/shared/*.js) \
              $(wildcard $(WEB_DIR)/pages/admin/*.js $(WEB_DIR)/pages/admin/*/*.js) \
              $(VENDOR_UI_JS) \
              $(VENDOR_UI)/theme/forgo-theme.css
WEB_GEN   := $(BUILD)/gen/web_assets.c

$(WEB_GEN): $(EMBED) $(WEB_FILES) $(UI_FETCHED) $(WEB_DIR)/ui-modules.txt $(wildcard $(WEB_DIR)/partials/*.html)
	@mkdir -p $(BUILD)/gen
	$(EMBED) \
		$(WEB_DIR)/style.css:/static/style.css \
		$(WEB_DIR)/pages.css:/static/pages.css \
		$(WEB_DIR)/ui.js:/static/ui.js \
		$(WEB_DIR)/shell.js:/static/shell.js \
		$(WEB_DIR)/name-check.js:/static/name-check.js \
		$(UI_ARGS) \
		$(VENDOR_UI)/theme/forgo-theme.css:/static/theme/forgo-theme.css \
		$(WEB_DIR)/admin.html:/admin/ \
		$(WEB_DIR)/admin.js:/static/admin.js \
		$(WEB_DIR)/pages/admin/state.js:/static/pages/admin/state.js \
		$(WEB_DIR)/pages/admin/util.js:/static/pages/admin/util.js \
		$(WEB_DIR)/pages/admin/data-table.js:/static/pages/admin/data-table.js \
		$(WEB_DIR)/pages/admin/overview.js:/static/pages/admin/overview.js \
		$(WEB_DIR)/pages/admin/sse.js:/static/pages/admin/sse.js \
		$(WEB_DIR)/pages/admin/logs.js:/static/pages/admin/logs.js \
		$(WEB_DIR)/pages/admin/domains/domains.js:/static/pages/admin/domains/domains.js \
		$(WEB_DIR)/pages/admin/domains/domain-detail.js:/static/pages/admin/domains/domain-detail.js \
		$(WEB_DIR)/pages/admin/domains/domain-clients.js:/static/pages/admin/domains/domain-clients.js \
		$(WEB_DIR)/pages/admin/domains/domain-scopes.js:/static/pages/admin/domains/domain-scopes.js \
		$(WEB_DIR)/pages/admin/domains/domain-roles.js:/static/pages/admin/domains/domain-roles.js \
		$(WEB_DIR)/pages/admin/domains/domain-links.js:/static/pages/admin/domains/domain-links.js \
		$(WEB_DIR)/pages/admin/users/users.js:/static/pages/admin/users/users.js \
		$(WEB_DIR)/pages/admin/users/user-detail.js:/static/pages/admin/users/user-detail.js \
		$(WEB_DIR)/pages/admin/users/sessions.js:/static/pages/admin/users/sessions.js \
		$(WEB_DIR)/pages/admin/users/invites.js:/static/pages/admin/users/invites.js \
		$(WEB_DIR)/pages/admin/users/usernames.js:/static/pages/admin/users/usernames.js \
		$(WEB_DIR)/components.js:/static/components.js \
		$(WEB_DIR)/shared/api.js:/static/shared/api.js \
		$(WEB_DIR)/shared/escape.js:/static/shared/escape.js \
		$(WEB_DIR)/shared/positioning.js:/static/shared/positioning.js \
		$(WEB_DIR)/shared/focus-trap.js:/static/shared/focus-trap.js \
		$(VENDOR_UI_ARGS) \
		$(WEB_DIR)/login.html:/admin/login \
		$(WEB_DIR)/authorize.html:/authorize \
		$(WEB_DIR)/device.html:/device \
		$(WEB_DIR)/device_confirm.html:/tpl/device_confirm \
		$(WEB_DIR)/device_ok.html:/device/ok \
		$(WEB_DIR)/device_err.html:/device/err \
		$(WEB_DIR)/user_login.html:/login \
		$(WEB_DIR)/register.html:/register \
		$(WEB_DIR)/invite.html:/invite \
		$(WEB_DIR)/account.html:/account \
		$(WEB_DIR)/disabled.html:/disabled \
		$(WEB_DIR)/qr.js:/static/qr.js \
		$(WEB_DIR)/theme.js:/static/theme.js \
		$(WEB_DIR)/totp_setup.js:/static/totp_setup.js \
		$(WEB_DIR)/login_totp.js:/static/login_totp.js \
		$(WEB_DIR)/utils.js:/static/utils.js \
		$(WEB_DIR)/account.js:/static/account.js \
		$(WEB_DIR)/invite.js:/static/invite.js \
		$(WEB_DIR)/components_showcase.html:/components \
		$(WEB_DIR)/components_showcase.css:/static/components_showcase.css \
		$(WEB_DIR)/components_showcase.js:/static/components_showcase.js \
		$(WEB_DIR)/status.html:/tpl/status \
		$(WEB_DIR)/login_email.html:/tpl/login_email \
		$(WEB_DIR)/login_totp.html:/tpl/login_totp \
		$(WEB_DIR)/admin_403.html:/tpl/admin_403 \
		$(WEB_DIR)/disabled_done.html:/tpl/disabled_done \
		$(WEB_DIR)/totp_setup.html:/tpl/totp_setup \
		$(WEB_DIR)/recovery_codes.html:/tpl/recovery_codes \
		$(WEB_DIR)/recover.html:/tpl/recover \
		$(WEB_DIR)/invite_invalid.html:/tpl/invite_invalid \
		$(WEB_DIR)/verify_email_unverified.html:/tpl/verify_email_unverified \
		$(WEB_DIR)/email_confirm.html:/tpl/email_confirm \
		$(WEB_DIR)/email_verified.html:/tpl/email_verified \
		> $@

# -- Tools --------------------------------------------------------------------

forgo-auth-server: $(BUILD)/bin/forgo-auth-server

$(BUILD)/bin/forgo-auth-server: $(TOOLS_DIR)/forgo_auth_server/src/main.c $(LIB_ARCHIVES) $(WEB_GEN)
	@mkdir -p $(BUILD)/bin
	$(CC) $(CFLAGS) $(RELEASE_CFLAGS) $(VERSION_CFLAGS) $(STORE_CFLAGS) $(CRYPTO_INC) \
		-I$(LIBS_DIR)/forgo_auth_oauth/include \
		-I$(LIBS_DIR)/forgo_auth_config/include \
		-I$(LIBS_DIR)/forgo_auth_store/include \
		-I$(LIBS_DIR)/forgo_auth_admin/include $(RECORDS_INC) \
		-I$(LIBS_DIR)/forgo_auth_email/include \
		-I$(LIBS_DIR)/forgo_auth_vault/include \
		-I$(LIBS_DIR)/forgo_auth_keyring/include \
		-I$(LIBS_DIR)/forgo_http/include \
		-I$(LIBS_DIR)/forgo_http_server/include \
		-I$(LIBS_DIR)/forgo_tpl/include $(UTIL_INC) \
		$(JSON_INC) $(BASE64URL_INC) \
		-I$(BUILD)/gen \
		$< $(LIB_ARCHIVES) $(STORE_LDFLAGS) $(SODIUM_LIBS) $(HARDEN_LDFLAGS) $(LDFLAGS) \
		-o $@

# forgo-auth (unified CLI — admin + device flow + JWT decode)
forgo-auth: $(BUILD)/bin/forgo-auth

FORGO_CLI_LIBS := $(BUILD)/lib/libforgo_qr.a $(BUILD)/lib/libforgo_auth_util.a \
	$(BUILD)/lib/libforgo_crypto.a $(BUILD)/lib/libforgo_json.a $(BUILD)/lib/libforgo_base64url.a

$(BUILD)/bin/forgo-auth: $(TOOLS_DIR)/forgo_auth_cli/src/main.c $(FORGO_CLI_LIBS)
	@mkdir -p $(BUILD)/bin
	$(CC) $(CFLAGS) $(RELEASE_CFLAGS) $(VERSION_CFLAGS) \
		-I$(LIBS_DIR)/forgo_qr/include $(UTIL_INC) $(CRYPTO_INC) $(JSON_INC) $(BASE64URL_INC) \
		$< $(FORGO_CLI_LIBS) $(SODIUM_LIBS) $(HARDEN_LDFLAGS) $(LDFLAGS) -o $@

# -- Docker -------------------------------------------------------------------

docker:
	docker build -f deploy/docker/Dockerfile --build-arg VERSION="$(VERSION)" -t forgo-auth-server .

docker-postgres:
	docker build -f deploy/docker/Dockerfile --build-arg POSTGRES=1 --build-arg VERSION="$(VERSION)" -t forgo-auth-server:postgres .

# -- Housekeeping -------------------------------------------------------------

clean:
	rm -rf $(BUILD)

test: test-unit test-integration

test-go:
	cd sdk/go/forgoverify && go test -count=1 ./...

test-integration:
	@./tests/run_tests.sh

test-e2e: forgo-auth-server
	@./tests/e2e.sh

# What may be used once, against parallel requests. STORE=sqlite:PATH or
# postgres://... picks the store, and then runs several workers.
test-single-use: forgo-auth-server
	@python3 tests/test_single_use.py

# Slow, rude and guessing clients. STORE as above.
test-attacks: forgo-auth-server
	@python3 tests/test_server_attacks.py

# The wrong keys, and changing them. STORE as above.
test-keys: forgo-auth-server
	@python3 tests/test_keys.py

# Clients, domains and roles, and requests of other sites. STORE as above.
test-records: forgo-auth-server
	@python3 tests/test_records.py

# Who is locked out, and what ends with a login. STORE as above.
test-logins: forgo-auth-server
	@python3 tests/test_logins.py

# What the pages are made of. Needs no server.
test-web: $(UI_FETCHED)
	@python3 tests/test_web.py

test-security: forgo-auth-server
	@./tests/test_auth_security.sh

test-proxy: forgo-auth-server
	@./tests/test_reverse_proxy.sh

test-horizontal:
	@./tests/test_horizontal.sh

test-horizontal-postgres:
	@./tests/test_horizontal_postgres.sh

# Start compose Postgres, run horizontal tests against it, then stop it
test-horizontal-postgres-docker:
	@docker compose --profile pg up -d postgres
	@echo "Waiting for PostgreSQL..."
	@until docker compose --profile pg exec postgres pg_isready -q 2>/dev/null; do sleep 0.2; done
	@PGURI=postgres://forgo_auth:forgo_auth@localhost ./tests/test_horizontal_postgres.sh; \
		rc=$$?; docker compose --profile pg down; exit $$rc

# Convenience: build + test with SQLite
test-sqlite:
	$(MAKE) SQLITE=1 test test-horizontal

# -- Unit tests ---------------------------------------------------------------

UNIT_DIR     := tests/unit
UNIT_INC     := -I$(UNIT_DIR) $(LIB_INCLUDES) $(CRYPTO_INC)
UNIT_ALL_LIBS := $(LIB_ARCHIVES) $(SODIUM_LIBS)

UNIT_TESTS := test_forgo_crypto test_forgo_json test_forgo_base64url test_forgo_auth_util test_forgo_auth_store test_forgo_auth_config test_forgo_auth_oauth test_forgo_auth_admin test_forgo_auth_records test_forgo_auth_vault test_forgo_auth_keyring test_forgo_auth_email test_forgo_http test_forgo_http_server test_forgo_tpl test_forgo_qr test_security

$(BUILD)/test/%: $(UNIT_DIR)/%.c $(LIB_ARCHIVES)
	@mkdir -p $(BUILD)/test
	$(CC) $(CFLAGS) $(DEBUG_CFLAGS) $(UNIT_INC) $< $(UNIT_ALL_LIBS) -o $@

test-unit: $(foreach t,$(UNIT_TESTS),$(BUILD)/test/$(t))
	@echo ""
	@echo "=== Running unit tests ==="
	@echo ""
	@failed=0; \
	for t in $(UNIT_TESTS); do \
		$(BUILD)/test/$$t || failed=1; \
	done; \
	if [ $$failed -eq 1 ]; then echo "\nUnit tests FAILED"; exit 1; fi
	@echo "\nAll unit tests passed."

# -- Store backend parity tests -----------------------------------------------
# The suites that use a store, on SQLite and on PostgreSQL. Their binaries
# have names of their own, beside the in-memory ones that test-unit runs.
# The libraries are built for one set of backends, so these need SQLITE=1 or
# POSTGRES=1 on the command line, which every part of the build then sees.

STORE_TESTS := test_forgo_auth_store test_forgo_auth_records test_forgo_auth_vault test_forgo_auth_oauth test_forgo_auth_admin test_security

ifdef SQLITE
$(BUILD)/test/%_sqlite: $(UNIT_DIR)/%.c $(UNIT_DIR)/test_store.h $(LIB_ARCHIVES)
	@mkdir -p $(BUILD)/test
	$(CC) $(CFLAGS) $(DEBUG_CFLAGS) $(UNIT_INC) -DTEST_STORE_SQLITE \
		-DFORGO_SQLITE -I$(CURDIR)/third_party/sqlite \
		$< $(UNIT_ALL_LIBS) $(STORE_LDFLAGS) -o $@

test-unit-sqlite: $(foreach t,$(STORE_TESTS),$(BUILD)/test/$(t)_sqlite)
	@for t in $^; do $$t || exit 1; done
else
test-unit-sqlite:
	@echo "Run: make test-unit-sqlite SQLITE=1"; exit 1
endif

ifdef POSTGRES
$(BUILD)/test/%_postgres: $(UNIT_DIR)/%.c $(UNIT_DIR)/test_store.h $(LIB_ARCHIVES)
	@mkdir -p $(BUILD)/test
	$(CC) $(CFLAGS) $(DEBUG_CFLAGS) $(UNIT_INC) -DTEST_STORE_POSTGRES \
		-DFORGO_POSTGRES $(LIBPQ_CFLAGS) \
		$< $(UNIT_ALL_LIBS) $(STORE_LDFLAGS) -o $@

# Deletes everything in the database that TEST_POSTGRES_URI names
test-unit-postgres: $(foreach t,$(STORE_TESTS),$(BUILD)/test/$(t)_postgres)
	@for t in $^; do $$t || exit 1; done
else
test-unit-postgres:
	@echo "Run: make test-unit-postgres POSTGRES=1"; exit 1
endif

# -- Code coverage (gcov + lcov) ----------------------------------------------
# Rebuilds everything with coverage instrumentation, runs unit tests, then
# generates an HTML report under build/coverage/. gcc can count a line of a
# function that never ran as run, which newer versions of lcov refuse.

coverage: CFLAGS += --coverage -fprofile-arcs -ftest-coverage
coverage: LDFLAGS += --coverage
coverage: DEBUG_CFLAGS := --coverage -O0 -g -fno-omit-frame-pointer
coverage: clean test-unit
	@echo "Generating coverage report..."
	lcov --capture --directory $(BUILD) --output-file $(BUILD)/coverage.info \
		--rc geninfo_unexecuted_blocks=1 --ignore-errors source,inconsistent
	lcov --remove $(BUILD)/coverage.info '/usr/*' 'tests/*' \
		--output-file $(BUILD)/coverage.info --ignore-errors inconsistent
	genhtml $(BUILD)/coverage.info --output-directory $(BUILD)/coverage \
		--ignore-errors inconsistent
	@echo "Coverage report: $(BUILD)/coverage/index.html"

# Formatting uses a pinned clang-format version via Docker so that local dev,
# pre-commit hooks, and CI all produce identical output regardless of host OS.
FMT_IMAGE := forgo-fmt

$(BUILD)/.fmt-image: deploy/docker/Dockerfile.fmt
	@docker build -q -t $(FMT_IMAGE) -f $< . >/dev/null
	@mkdir -p $(BUILD) && touch $@

# The files go through a pipe, as Docker in a VM may not see this directory.
FMT_RUN = COPYFILE_DISABLE=1 tar cf - .clang-format libs tools \
	| docker run -i --rm $(FMT_IMAGE) sh -c
FMT_FILES = mkdir /w && cd /w && tar xf - \
	&& find libs tools -name "*.c" -o -name "*.h" > /files

fmt: $(BUILD)/.fmt-image
	@$(FMT_RUN) '$(FMT_FILES) && xargs clang-format -i < /files \
		&& tar cf - -T /files' > $(BUILD)/fmt.tar
	@tar xf $(BUILD)/fmt.tar && rm $(BUILD)/fmt.tar
	@echo "Done."

fmt-check: $(BUILD)/.fmt-image
	@$(FMT_RUN) '$(FMT_FILES) && xargs clang-format --dry-run --Werror < /files' \
		|| (echo "Formatting issues found. Run: make fmt" && exit 1)
	@echo "All files formatted correctly."

# -- Static analysis ----------------------------------------------------------
# What these find fails, so that nothing is found and forgotten. Of
# clang-tidy, only the analyzer: the other checks of .clang-tidy are for
# editors. A false alarm gets a `cppcheck-suppress` comment that says why.
# Not embed.c, which only runs during the build. And not ArrayBound: it takes
# any count that fread or a loop gives for one that may be too large.

LINT_FILES := $(shell find $(LIBS_DIR) $(TOOLS_DIR) -name '*.c' ! -name embed.c)
LINT_CFLAGS := -std=c11 -D_DEFAULT_SOURCE $(VERSION_CFLAGS) $(LIB_INCLUDES) \
	-I$(BUILD)/gen -isystem third_party/sqlite -DFORGO_SQLITE \
	$(SODIUM_CFLAGS) $(shell pkg-config --cflags libpq 2>/dev/null)

lint: $(WEB_GEN)
	clang-tidy --quiet --warnings-as-errors='*' \
		--checks='-*,clang-analyzer-*,-clang-analyzer-optin.performance.Padding,-clang-analyzer-security.insecureAPI.*,-clang-analyzer-security.ArrayBound' \
		$(LINT_FILES) -- $(LINT_CFLAGS)
	cppcheck --quiet --error-exitcode=1 --inline-suppr \
		--enable=warning,performance,portability \
		--suppress=missingIncludeSystem $(LIB_INCLUDES) \
		-i $(TOOLS_DIR)/embed $(LIBS_DIR) $(TOOLS_DIR)

# -- Bootstrap / Demo ---------------------------------------------------------

# One-command: build + start + seed + demo app
demo: forgo-auth-server
	@chmod +x scripts/demo.sh scripts/seed.sh
	@./scripts/demo.sh

# Seed example data into a running instance
seed:
	@chmod +x scripts/seed.sh
	@./scripts/seed.sh $(SERVER) $(TOKEN)

# Local Kubernetes testbed (requires kind or k3d + docker + kubectl)
k8s-up:
	@chmod +x scripts/k8s-testbed.sh
	@./scripts/k8s-testbed.sh

k8s-test:
	@chmod +x scripts/k8s-testbed.sh
	@./scripts/k8s-testbed.sh --test

k8s-down:
	@chmod +x scripts/k8s-testbed.sh
	@./scripts/k8s-testbed.sh --down

# -- Git hooks ----------------------------------------------------------------

install-hooks:
	@hook="$$(git rev-parse --git-path hooks)/pre-commit"; \
	if [ -e "$$hook" ] && ! cmp -s scripts/pre-commit "$$hook"; then \
		echo "There is another hook at $$hook: not replaced"; exit 1; \
	fi; \
	mkdir -p "$$(dirname "$$hook")" && \
	cp scripts/pre-commit "$$hook" && chmod +x "$$hook" && \
	echo "Installed pre-commit hook."

# -- Dev server (zero-config) -------------------------------------------------

dev: debug
	@mkdir -p $(BUILD)/dev
	@ADMIN_TOKEN=$$(openssl rand -hex 32) && \
	openssl genpkey -algorithm ed25519 -out $(BUILD)/dev/signing.pem 2>/dev/null && \
	MASTER_KEY=$$(openssl rand -base64 32) && \
	printf '{\n\
  "issuer": "http://localhost:8080",\n\
  "port": 8080,\n\
  "signing_alg": "EdDSA",\n\
  "privkey_path": "$(CURDIR)/$(BUILD)/dev/signing.pem",\n\
  "admin_token": "%s",\n\
  "registration_enabled": true,\n\
  "access_token_ttl": 3600,\n\
  "refresh_token_ttl": 2592000,\n\
  "domains": [\n\
    {\n\
      "domain_id": "dev",\n\
      "display_name": "Development",\n\
      "description": "Local development environment",\n\
      "audience_url": "http://localhost:8080",\n\
      "default_role": "user",\n\
      "discoverable": true,\n\
      "scopes": {\n\
        "openid": "OpenID Connect",\n\
        "profile": "User profile",\n\
        "email": "Email address",\n\
        "api:read": "Read API access",\n\
        "api:write": "Write API access",\n\
        "admin": "Administrative access"\n\
      },\n\
      "roles": {\n\
        "user": { "scopes": ["openid", "profile", "api:read"] },\n\
        "admin": { "scopes": ["openid", "profile", "api:read", "api:write", "admin"] }\n\
      },\n\
      "links": [\n\
        { "label": "Demo App", "url": "http://localhost:9090" }\n\
      ],\n\
      "client_ids": ["demo-web-app"]\n\
    }\n\
  ],\n\
  "clients": [\n\
    {\n\
      "client_id": "demo-web-app",\n\
      "redirect_uri": "http://localhost:9090/callback",\n\
      "confidential": false,\n\
      "grant_types": ["authorization_code", "refresh_token"],\n\
      "allowed_scopes": ["openid", "profile", "email", "api:read", "api:write"],\n\
      "domain_id": "dev"\n\
    }\n\
  ]\n\
}\n' "$$ADMIN_TOKEN" > $(BUILD)/dev/config.json && \
	echo "" && \
	echo "  forgo-auth dev server" && \
	echo "  ─────────────────────────────────────────" && \
	echo "  Server:   http://localhost:8080" && \
	echo "  Admin:    http://localhost:8080/admin/" && \
	echo "  Token:    $$ADMIN_TOKEN" && \
	echo "  Config:   $(CURDIR)/$(BUILD)/dev/config.json" && \
	echo "  Assets:   $(CURDIR)/tools/forgo_auth_server/web/" && \
	echo "  ─────────────────────────────────────────" && \
	echo "" && \
	FORGO_AUTH_ENCRYPTION_KEY="$$MASTER_KEY" \
	$(BUILD)/bin/forgo-auth-server \
		--config $(BUILD)/dev/config.json \
		--dev-assets $(CURDIR)/tools/forgo_auth_server/web

# -- Watch mode (auto-rebuild + restart on source changes) --------------------

watch: debug
	@./scripts/watch.sh

# -- Local cluster test (kind + 2 replicas) ----------------------------------

test-cluster:
	@./scripts/k8s-testbed.sh; rc=$$?; ./scripts/k8s-testbed.sh --down; exit $$rc

# -- Help ---------------------------------------------------------------------

help:
	@echo "Build targets:"
	@echo "  make                  Build everything (release)"
	@echo "  make debug            Build everything (debug + sanitizers)"
	@echo "  make libs             Build all libraries"
	@echo "  make forgo-auth-server   Build the OAuth server"
	@echo "  make forgo-auth       Build the unified CLI"
	@echo "  make install          Install server + CLI to PREFIX (default: /usr/local/bin)"
	@echo "  make clean            Remove all build artifacts"
	@echo ""
	@echo "Test targets:"
	@echo "  make test             Unit + integration tests (memory backend)"
	@echo "  make test-unit        Unit tests only"
	@echo "  make test-go          Go SDK tests (sdk/go/forgoverify)"
	@echo "  make test-integration Integration smoke tests"
	@echo "  make test-e2e         End-to-end flow tests (all OAuth grants; STORE=uri)"
	@echo "  make test-single-use  Invites, tokens and codes in parallel requests (STORE=uri)"
	@echo "  make test-horizontal  2-replica horizontal scaling (SQLite)"
	@echo "  make test-horizontal-postgres        Horizontal scaling (Postgres)"
	@echo "  make test-horizontal-postgres-docker  Same, starts Postgres via Compose"
	@echo "  make test-unit-sqlite SQLITE=1      Suites that use a store, on SQLite"
	@echo "  make test-unit-postgres POSTGRES=1  Same on PostgreSQL (TEST_POSTGRES_URI)"
	@echo "  make test-sqlite      Convenience: SQLITE=1 build + test + horizontal"
	@echo "  make test-cluster     Local K8s cluster test (kind or k3d), then teardown"
	@echo "  make coverage         Build with gcov, run unit tests, generate HTML report"
	@echo ""
	@echo "Dev targets:"
	@echo "  make dev              Build debug + start dev server (zero config)"
	@echo "  make watch            Auto-rebuild + restart on source changes (fswatch/inotify)"
	@echo "  make demo             Build, seed, and launch demo app"
	@echo "  make seed             Seed example data (SERVER=url TOKEN=tok)"
	@echo "  make k8s-up           Local K8s testbed (kind/k3d + docker + kubectl)"
	@echo "  make k8s-test         Run smoke tests against testbed"
	@echo "  make k8s-down         Tear down testbed cluster"
	@echo "  make fmt              Format all C source (Docker, matches CI)"
	@echo "  make fmt-check        Check formatting (Docker, matches CI)"
	@echo "  make lint             Static analysis (clang-tidy, cppcheck)"
	@echo "  make docker           Build forgo-auth Docker image"
	@echo "  make install-hooks    Install git pre-commit hook (format check)"
	@echo ""
	@echo "Build flags:"
	@echo "  SQLITE=1              Enable SQLite backend"
	@echo "  POSTGRES=1            Enable PostgreSQL backend"

# -- Incremental build support -----------------------------------------------
# Include generated dependency files (.d) from -MMD -MP.
# On first build these don't exist (fine — everything compiles).
# On subsequent builds they tell make exactly which .o files to recompile.
#
# .DEFAULT_GOAL must be set explicitly because GNU Make 3.81 (macOS default)
# resets the default goal when -include'd .d files contain target rules.
.DEFAULT_GOAL := all
-include $(wildcard $(BUILD)/obj/*.d $(BUILD)/obj/**/*.d)
