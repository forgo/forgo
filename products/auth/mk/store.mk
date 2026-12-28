# mk/store.mk — Store backend detection and build rules
#
# Inputs (from main Makefile):
#   LIBS_DIR, BUILD, CC, CFLAGS, RELEASE_CFLAGS, UTIL_INC, CURDIR
#
# Outputs:
#   STORE_CFLAGS, STORE_LDFLAGS, STORE_OBJS  (consumed by main Makefile)
#
# Optional backends:
#   make SQLITE=1          - enable SQLite backend (bundled amalgamation)
#   make POSTGRES=1        - enable PostgreSQL backend (requires libpq)
#   make SQLITE=1 POSTGRES=1  - enable both

STORE_SRC    := $(LIBS_DIR)/forgo_auth_store/src
STORE_INC    := -I$(LIBS_DIR)/forgo_auth_store/include
STORE_SRCS   := $(STORE_SRC)/forgo_auth_store.c $(STORE_SRC)/forgo_auth_store_rules.c
STORE_OBJS   := $(BUILD)/obj/forgo_auth_store.o $(BUILD)/obj/forgo_auth_store_rules.o
STORE_CFLAGS :=
STORE_LDFLAGS :=

# -- SQLite ------------------------------------------------------------------

ifdef SQLITE
STORE_CFLAGS  += -DFORGO_SQLITE -I$(CURDIR)/third_party/sqlite
STORE_SRCS    += $(STORE_SRC)/forgo_auth_store_sqlite.c third_party/sqlite/sqlite3.c
STORE_OBJS    += $(BUILD)/obj/forgo_auth_store_sqlite.o $(BUILD)/obj/sqlite3.o
STORE_LDFLAGS += -lpthread
endif

# -- PostgreSQL --------------------------------------------------------------

ifdef POSTGRES
# Try pkg-config first, then Homebrew unlinked formulas, then system paths
LIBPQ_CFLAGS := $(shell pkg-config --cflags libpq 2>/dev/null)
LIBPQ_LIBS   := $(shell pkg-config --libs libpq 2>/dev/null)
ifeq ($(LIBPQ_CFLAGS),)
  # Homebrew keeps versioned PostgreSQL unlinked — find the .pc file
  LIBPQ_PC := $(shell find $(shell brew --prefix 2>/dev/null)/lib -name "libpq.pc" -path "*/pkgconfig/*" 2>/dev/null | head -1)
  ifneq ($(LIBPQ_PC),)
    LIBPQ_CFLAGS := $(shell PKG_CONFIG_PATH=$(dir $(LIBPQ_PC)) pkg-config --cflags libpq 2>/dev/null)
    LIBPQ_LIBS   := $(shell PKG_CONFIG_PATH=$(dir $(LIBPQ_PC)) pkg-config --libs libpq 2>/dev/null)
  endif
endif
ifeq ($(LIBPQ_LIBS),)
  LIBPQ_LIBS := -lpq
endif
STORE_CFLAGS  += -DFORGO_POSTGRES $(LIBPQ_CFLAGS)
STORE_SRCS    += $(STORE_SRC)/forgo_auth_store_postgres.c
STORE_OBJS    += $(BUILD)/obj/forgo_auth_store_postgres.o
STORE_LDFLAGS += $(LIBPQ_LIBS)
endif

# What the SQL backends share
ifneq ($(SQLITE)$(POSTGRES),)
STORE_SRCS    += $(STORE_SRC)/forgo_auth_store_sql.c $(STORE_SRC)/forgo_auth_store_sql_lists.c
STORE_OBJS    += $(BUILD)/obj/forgo_auth_store_sql.o $(BUILD)/obj/forgo_auth_store_sql_lists.o
endif

# -- Build rules -------------------------------------------------------------

$(BUILD)/obj/forgo_auth_%.o: $(STORE_SRC)/forgo_auth_%.c
	@mkdir -p $(BUILD)/obj
	$(CC) $(CFLAGS) $(RELEASE_CFLAGS) $(STORE_CFLAGS) $(STORE_INC) $(UTIL_INC) \
		$(JSON_INC) -c $< -o $@

ifdef SQLITE
$(BUILD)/obj/sqlite3.o: third_party/sqlite/sqlite3.c
	@mkdir -p $(BUILD)/obj
	$(CC) -std=c11 -O2 -w -MMD -MP $(HARDEN_CFLAGS) -DSQLITE_THREADSAFE=2 \
		-DSQLITE_DQS=0 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_TRUSTED_SCHEMA=0 \
		-DSQLITE_DEFAULT_WAL_SYNCHRONOUS=1 \
		-c $< -o $@
endif

$(BUILD)/lib/libforgo_auth_store.a: $(STORE_OBJS) \
                                $(LIBS_DIR)/forgo_auth_store/include/forgo_auth_store.h \
                                $(BUILD)/lib/libforgo_json.a \
                                $(BUILD)/lib/libforgo_auth_util.a
	@mkdir -p $(BUILD)/lib
	$(AR) rcs $@ $(STORE_OBJS)
