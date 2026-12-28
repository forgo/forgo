# =============================================================================
# forgo-auth Docker image
#
# Multi-stage build:
#   1. Alpine build stage: compile fully static binaries (musl)
#   2. Scratch runtime: just the binary + optional config
#
# Build:
#   docker build -f deploy/docker/Dockerfile -t forgo-auth-server .
#
# With PostgreSQL support:
#   docker build -f deploy/docker/Dockerfile --build-arg POSTGRES=1 \
#     -t forgo-auth-server:postgres .
#
# Run:
#   docker run -p 127.0.0.1:8080:8080 forgo-auth-server
#
# It listens on FORGO_AUTH_PORT, 8080 if that isn't set.
#
# The image has about 4 MB, or 12 MB with PostgreSQL.
# =============================================================================

# -- Build stage --------------------------------------------------------------

FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 AS build

ARG POSTGRES=0
# There is no git here to ask for it: --build-arg VERSION=...
ARG VERSION=dev

RUN apk add --no-cache gcc musl-dev make pkgconf libsodium-dev libsodium-static && \
    if [ "$POSTGRES" = "1" ]; then \
        apk add --no-cache libpq-dev openssl-dev openssl-libs-static; \
    fi

WORKDIR /src
COPY Makefile ./
COPY mk/ mk/
COPY libs/ libs/
COPY tools/ tools/
COPY third_party/ third_party/
COPY scripts/ scripts/
COPY LICENSE THIRD_PARTY_NOTICES.md ./

# Static libpq needs its own dependencies, and the variants of two that are
# meant for it.
RUN set -- SQLITE=1 LDFLAGS=-static-pie VERSION="$VERSION"; \
    if [ "$POSTGRES" = "1" ]; then \
        set -- "$@" POSTGRES=1 LIBPQ_LIBS="$(pkg-config --libs --static libpq | \
            sed 's/-lpgcommon/-lpgcommon_shlib/g; s/-lpgport/-lpgport_shlib/g')"; \
    fi; \
    unset POSTGRES VERSION; \
    make -j"$(nproc)" forgo-auth-server forgo-auth "$@" && \
    strip build/bin/forgo-auth-server build/bin/forgo-auth && \
    mkdir /data

# -- Runtime stage ------------------------------------------------------------

FROM scratch

COPY --from=build /src/build/bin/forgo-auth-server /forgo-auth-server
COPY --from=build /src/build/bin/forgo-auth /forgo-auth
COPY --from=build /src/LICENSE /src/THIRD_PARTY_NOTICES.md /licenses/

# Not root. /data is for what is kept, in a volume: a new one gets this owner
COPY --from=build --chown=65534:65534 --chmod=700 /data /data
USER 65534:65534

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=5s CMD ["/forgo-auth", "health"]

ENTRYPOINT ["/forgo-auth-server"]
