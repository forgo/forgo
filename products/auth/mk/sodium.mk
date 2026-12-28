# mk/sodium.mk — libsodium, for all cryptography (see libs/forgo_crypto)
#
# Outputs:
#   SODIUM_CFLAGS, SODIUM_LIBS
#
# The static library is taken if there is one, so that the binary needs no
# other file. SODIUM_LIBS=-lsodium links the shared one.

SODIUM_CFLAGS := $(shell pkg-config --cflags libsodium 2>/dev/null)
SODIUM_LIBDIR := $(shell pkg-config --variable=libdir libsodium 2>/dev/null)
SODIUM_LIBS   := $(or $(wildcard $(SODIUM_LIBDIR)/libsodium.a),$(shell pkg-config --libs libsodium 2>/dev/null),-lsodium)

# These targets compile nothing with it
NO_SODIUM := clean docker docker-postgres fmt fmt-check help install-hooks test-go test-web
ifneq ($(filter-out $(NO_SODIUM),$(or $(MAKECMDGOALS),all)),)
ifeq ($(shell printf '\043include <sodium.h>\n' | $(CC) $(SODIUM_CFLAGS) -E -x c - >/dev/null 2>&1 && echo yes),)
$(error libsodium is needed: apt install libsodium-dev, brew install libsodium, or apk add libsodium-dev libsodium-static)
endif
endif
