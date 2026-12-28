# Reverse Proxy Examples

forgo-auth does not terminate TLS. In production, it must sit behind a TLS-terminating reverse proxy.

This is a deliberate design decision:

- **Smaller attack surface** -- no TLS implementation in the server binary
- **Simpler certificate management** -- handled by the proxy or a cloud load balancer
- **Defense in depth** -- the proxy can add limits and access controls to forgo-auth's own

## Configurations

### nginx (`nginx.conf`)

Full-featured configuration with:

- TLS 1.3 (Mozilla "Modern" profile)
- OCSP stapling
- HTTP to HTTPS redirect
- Rate limiting on `/oauth/token` and `/oauth/device/code` (10 req/s per IP)
- Admin API network restriction (commented out, ready to enable)
- Health check endpoints excluded from access logs

**Usage:**

```bash
# Edit server_name and certificate paths, then:
nginx -t -c /path/to/nginx.conf   # validate
nginx -c /path/to/nginx.conf      # start
```

### Caddy (`Caddyfile`)

Minimal configuration with automatic TLS via Let's Encrypt:

- Zero-config HTTPS (automatic certificate issuance and renewal)
- Admin API restriction (commented out, ready to enable)

**Usage:**

```bash
# Edit the domain name (auth.example.com), then:
caddy run --config Caddyfile
```

Caddy will automatically obtain a TLS certificate from Let's Encrypt on first request. DNS must already point to your server.

## Quick Start with Docker Compose

To run forgo-auth with nginx in Docker Compose, add a service to your `docker-compose.yml`:

```yaml
services:
  forgo:
    image: forgo-auth-server
    expose:
      - "8080"
    environment:
      FORGO_AUTH_ISSUER: "https://auth.example.com"
      FORGO_AUTH_ADMIN_TOKEN: "${ADMIN_TOKEN}"
      # nginx below, which says who the client is. Without this, all clients
      # share one rate limit. Only that address: with the whole network, what a
      # client says of itself would be believed where Docker relays connections
      FORGO_AUTH_TRUSTED_PROXIES: "172.30.0.10"

  nginx:
    image: nginx:alpine
    ports:
      - "443:443"
      - "80:80"
    volumes:
      - ./examples/reverse-proxy/nginx.conf:/etc/nginx/nginx.conf:ro
      - ./certs:/etc/nginx/ssl:ro
    depends_on:
      - forgo
    networks:
      default:
        ipv4_address: 172.30.0.10

networks:
  default:
    ipam:
      config:
        - subnet: 172.30.0.0/24
```

This keeps everything in memory. For more, set `FORGO_AUTH_STORE` and `FORGO_AUTH_ENCRYPTION_KEY` as in the [README](../../README.md#docker).

When running behind a proxy, update the upstream in `nginx.conf` from `127.0.0.1:8080` to `forgo:8080` (the Docker service name) and set `FORGO_AUTH_ISSUER` to your public HTTPS URL so JWT issuer claims are correct.
