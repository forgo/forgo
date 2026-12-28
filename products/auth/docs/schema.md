# Database Schema Reference

This document describes the database schema used by forgo-auth-server. The schema is identical across SQLite and PostgreSQL backends, with minor type differences noted where applicable.

## Table of Contents

- [Relations](#relations)
- [OAuth Core Tables](#oauth-core-tables)
  - [clients](#clients)
  - [auth_codes](#auth_codes)
  - [device_codes](#device_codes)
  - [sessions](#sessions)
  - [revoked_tokens](#revoked_tokens)
- [User Identity Tables](#user-identity-tables)
  - [users](#users)
  - [user_sessions](#user_sessions)
  - [invites](#invites)
  - [settings](#settings)
  - [email_codes](#email_codes)
  - [login_failures](#login_failures)
  - [reserved_usernames](#reserved_usernames)
  - [blocked_usernames](#blocked_usernames)
- [Domains & Authorization Tables](#domains--authorization-tables)
  - [domains](#domains)
  - [user_roles](#user_roles)
- [Audit Tables](#audit-tables)
  - [audit_events](#audit_events)
- [Field Size Constraints](#field-size-constraints)
- [Encryption](#encryption)
- [Indexes](#indexes)
- [Backend Differences](#backend-differences)
- [Username Validation](#username-validation)

---

## Relations

```
domains 1 --- N clients          clients.domain_id
domains 1 --- N user_roles       user_roles.domain_id
users   1 --- N user_roles       user_roles.user_id
users   1 --- N user_sessions    user_sessions.user_id
users   1 --- N sessions         sessions.user_id
clients 1 --- N sessions, auth_codes, device_codes   (client_id)
```

**Key relationships:**
- A client belongs to one domain. Deleting a domain deletes its clients, their codes and tokens, and the roles users have in it, in one transaction
- A user has a role in a domain. The role itself is part of the domain's `rules`
- `auth_codes`, `device_codes`, and `sessions` reference `client_id` by value (no FK constraint for performance)
- `audit_events` is append-only with no foreign keys

---

## OAuth Core Tables

### clients

OAuth 2.0 client registrations.

| Column | SQLite Type | PG Type | C Max Size | Description |
|--------|-------------|---------|------------|-------------|
| `client_id` | TEXT | TEXT | 128 | **PK.** Unique client identifier (e.g. `my-app`) |
| `secret_hash` | BLOB | TEXT | 32 bytes | SHA-256 hash of the client secret. NULL for public clients. PG stores hex-encoded. |
| `has_secret` | INTEGER | INTEGER | -- | 0/1 flag: whether the client has a secret |
| `redirect_uri` | TEXT | TEXT | 1024 | Registered redirect URI for authorization code flow |
| `confidential` | INTEGER | INTEGER | -- | 0=public client, 1=confidential client |
| `grant_types` | INTEGER | INTEGER | -- | Bitmask of allowed grant types |
| `allowed_scopes` | TEXT | TEXT | 256 | Space-separated list of scopes the client may request |
| `domain_id` | TEXT | TEXT | 128 | The domain it belongs to |
| `description` | TEXT | TEXT | 256 | For admins |
| `version` | INTEGER | INTEGER | -- | Counts changes: a change is only saved over the version it was made from |

**Grant type bitmask values:**

| Bit | Grant Type |
|-----|------------|
| 1 | `authorization_code` |
| 2 | `client_credentials` |
| 4 | `device_code` |
| 8 | `token_exchange` |

Refresh tokens come with `authorization_code` and `device_code`.

### auth_codes

Short-lived authorization codes for the Authorization Code + PKCE flow.

| Column | SQLite Type | PG Type | C Max Size | Description |
|--------|-------------|---------|------------|-------------|
| `code` | TEXT | TEXT | 64 | **PK.** SHA-256 of the authorization code, in base64url |
| `client_id` | TEXT | TEXT | 128 | Requesting client |
| `redirect_uri` | TEXT | TEXT | 1024 | Redirect URI from the authorize request |
| `code_challenge` | TEXT | TEXT | 64 | S256 PKCE code challenge |
| `scope` | TEXT | TEXT | 256 | Granted scope (space-separated) |
| `user_id` | TEXT | TEXT | 128 | Authenticated user who approved the request |
| `expires_at` | INTEGER | BIGINT | -- | Unix timestamp of expiration |
| `used` | INTEGER | INTEGER | -- | 0=unused, 1=exchanged. If it comes back, the login it gave is revoked |
| `nonce` | TEXT | TEXT | 256 | OpenID Connect `nonce`, for the id_token |

### device_codes

Device authorization grants (RFC 8628).

| Column | SQLite Type | PG Type | C Max Size | Description |
|--------|-------------|---------|------------|-------------|
| `device_code` | TEXT | TEXT | 64 | **PK.** SHA-256 of the device code, in base64url |
| `user_code` | TEXT | TEXT | 10 | **Unique.** Short user-facing code (e.g. `WDJB-MJHT`) |
| `client_id` | TEXT | TEXT | 128 | Requesting client |
| `scope` | TEXT | TEXT | 256 | Requested scope |
| `user_id` | TEXT | TEXT | 128 | Set when user approves; empty while pending |
| `expires_at` | INTEGER | BIGINT | -- | Unix timestamp of expiration |
| `last_poll` | INTEGER | BIGINT | -- | Unix timestamp of last poll (for slow_down enforcement) |
| `authorized` | INTEGER | INTEGER | -- | 0=pending, 1=approved, -1=denied |

### sessions

OAuth refresh token sessions. Each refresh token maps to a session that tracks the client, user, and granted scope.

| Column | SQLite Type | PG Type | C Max Size | Description |
|--------|-------------|---------|------------|-------------|
| `refresh_token` | TEXT | TEXT | 64 | **PK.** SHA-256 of the refresh token, in base64url |
| `session_id` | TEXT | TEXT | 64 | Logical session grouper |
| `client_id` | TEXT | TEXT | 128 | Client this session belongs to |
| `user_id` | TEXT | TEXT | 128 | Authenticated user (empty for client_credentials) |
| `scope` | TEXT | TEXT | 256 | Granted scope |
| `created_at` | INTEGER | BIGINT | -- | Unix timestamp of session creation |
| `expires_at` | INTEGER | BIGINT | -- | Unix timestamp of session expiration |
| `revoked` | INTEGER | INTEGER | -- | 0=active, 1=revoked |

### revoked_tokens

Blacklist of revoked JWT token IDs (jti claims). Used to reject tokens that have been explicitly revoked before their natural expiration.

| Column | SQLite Type | PG Type | C Max Size | Description |
|--------|-------------|---------|------------|-------------|
| `jti` | TEXT | TEXT | 64 | **PK.** JWT token ID |
| `expires_at` | INTEGER | BIGINT | -- | Original token expiration (for cleanup) |

---

## User Identity Tables

### users

User accounts with encrypted PII. Email, TOTP secret, and recovery codes are encrypted at rest using ChaCha20-Poly1305.

| Column | SQLite Type | PG Type | C Max Size | Description |
|--------|-------------|---------|------------|-------------|
| `user_id` | TEXT | TEXT | 128 | **PK.** Format: `usr_xxxxxxxxxxxx` |
| `username` | TEXT | TEXT | 33 (32+NUL) | **Unique.** Lowercase, starts with letter, letters/digits/underscores |
| `display_name` | TEXT | TEXT | 128 | Human-readable display name |
| `has_email` | INTEGER | INTEGER | -- | 0/1: whether the user has an email address |
| `email_hash` | BLOB | TEXT | 32 bytes | HMAC of the normalized address |
| `email_enc` | BLOB | TEXT | 512 | ChaCha20-Poly1305 encrypted email. PG stores hex. |
| `email_nonce` | BLOB | TEXT | 12 bytes | ChaCha20 nonce for email encryption |
| `email_tag` | BLOB | TEXT | 16 bytes | Poly1305 authentication tag for email |
| `email_verified` | INTEGER | INTEGER | -- | 0/1: whether the email address has been verified |
| `totp_secret_enc` | BLOB | TEXT | 512 | Encrypted TOTP secret (base32 seed) |
| `totp_nonce` | BLOB | TEXT | 12 bytes | ChaCha20 nonce for TOTP encryption |
| `totp_tag` | BLOB | TEXT | 16 bytes | Poly1305 tag for TOTP |
| `totp_last_step` | INTEGER | BIGINT | -- | Last used TOTP time step (replay guard) |
| `recovery_codes_enc` | BLOB | TEXT | 512 | Encrypted recovery codes |
| `recovery_nonce` | BLOB | TEXT | 12 bytes | ChaCha20 nonce for recovery codes |
| `recovery_tag` | BLOB | TEXT | 16 bytes | Poly1305 tag for recovery codes |
| `recovery_used_mask` | INTEGER | INTEGER | -- | Bitmask tracking which recovery codes have been used |
| `status` | INTEGER | INTEGER | -- | User status (see below) |
| `created_at` | INTEGER | BIGINT | -- | Unix timestamp of account creation |
| `expires_at` | INTEGER | BIGINT | -- | Unix timestamp of account expiration (0=no expiry) |

**User status values:**

| Value | Name | Description |
|-------|------|-------------|
| 0 | `pending` | Awaiting admin approval |
| 1 | `active` | Fully active account |
| 2 | `disabled` | Disabled by admin |
| 3 | `email_unverified` | Email not yet verified |
| 4 | `setup_required` | Account exists but TOTP not yet enrolled |

### user_sessions

Authenticated browser sessions (distinct from OAuth refresh token sessions). Created on login, destroyed on logout or admin revocation.

| Column | SQLite Type | PG Type | C Max Size | Description |
|--------|-------------|---------|------------|-------------|
| `session_id` | TEXT | TEXT | 64 | **PK.** SHA-256 of the session cookie, in base64url |
| `user_id` | TEXT | TEXT | 128 | **FK -> users.user_id.** Owning user |
| `auth_method` | TEXT | TEXT | 16 | Authentication method: `"totp"` or `"passkey"` |
| `ip` | TEXT | TEXT | 46 | Client IP address at login (IPv4 or IPv6) |
| `user_agent` | TEXT | TEXT | 256 | Browser User-Agent string at login |
| `created_at` | INTEGER | BIGINT | -- | Unix timestamp of session creation |
| `expires_at` | INTEGER | BIGINT | -- | Unix timestamp of session expiration |

**Additional C struct field (not persisted in standard SQL schema):**

| C Field | Size | Description |
|---------|------|-------------|
| `pending_totp_hex` | 128 | TOTP secret being enrolled, encrypted with ChaCha20-Poly1305 for that session (nonce, tag and ciphertext in hex). Cleared once enrolled |

### invites

Invite codes with optional email and username reservation. Invites are one-time-use tokens that allow new user registration.

| Column | SQLite Type | PG Type | C Max Size | Description |
|--------|-------------|---------|------------|-------------|
| `code` | TEXT | TEXT | 64 | **PK.** Random invite code |
| `email_enc` | BLOB | TEXT | 512 | Encrypted target email (optional) |
| `email_nonce` | BLOB | TEXT | 12 bytes | ChaCha20 nonce |
| `email_tag` | BLOB | TEXT | 16 bytes | Poly1305 tag |
| `has_email` | INTEGER | INTEGER | -- | 0/1: whether invite targets a specific email |
| `reserved_username` | TEXT | TEXT | 33 | Username reserved for this invite (empty if none) |
| `created_by` | TEXT | TEXT | 128 | User/admin ID who created the invite |
| `expires_at` | INTEGER | BIGINT | -- | Unix timestamp of expiration |
| `used` | INTEGER | INTEGER | -- | 0=unused, 1=redeemed |

### settings

Settings of the store itself.

| Column | SQLite Type | PG Type | Description |
|--------|-------------|---------|-------------|
| `name` | TEXT | TEXT | **PK.** What it is |
| `value` | TEXT | TEXT | |

| `name` | `value` |
|--------|---------|
| `encryption_key` | The ID of the key, which gives nothing of it away |
| `schema` | PostgreSQL: which schema was made last, so that a start with the same one changes nothing |
| `file:...` | A hash of each client and domain that was taken from the configuration file |

### email_codes

Codes sent by email, to log in or to confirm a new address. The code isn't stored: it is an HMAC of `user_id`, `purpose` and `nonce` under the server's key.

| Column | SQLite Type | PG Type | C Max Size | Description |
|--------|-------------|---------|------------|-------------|
| `user_id` | TEXT | TEXT | 128 | **PK.** Whose code it is |
| `purpose` | TEXT | TEXT | 80 | **PK.** `login`, or `change:` and the HMAC of the new address. `verify:` and the HMAC of an address only says when a link was sent to it: `user_id` is `mail` then |
| `nonce` | TEXT | TEXT | 33 | Random, in hex |
| `attempts` | INTEGER | INTEGER | -- | Not used any more: the codes are too long to guess |
| `used` | INTEGER | INTEGER | -- | 1 once it was used |
| `sent_at` | INTEGER | BIGINT | -- | When it was last mailed |
| `expires_at` | INTEGER | BIGINT | -- | Unix timestamp of expiration |

### login_failures

Failed logins of a user, counted for each place they come from. Rows go 30 days after the last failure.

| Column | SQLite Type | PG Type | C Max Size | Description |
|--------|-------------|---------|------------|-------------|
| `user_id` | TEXT | TEXT | 128 | **PK.** Whose login |
| `place` | TEXT | TEXT | 64 | **PK.** `browser:` and the ID of a browser the user logged in with before, `net:` and an address (or IPv6 /64), or `others` for all unknown browsers together |
| `attempts` | INTEGER | INTEGER | -- | Failures since the last lock |
| `locks` | INTEGER | INTEGER | -- | How often it was locked: each lasts twice as long as the one before |
| `locked_until` | INTEGER | BIGINT | -- | Unix timestamp |
| `last_at` | INTEGER | BIGINT | -- | Unix timestamp of the last failure |

### reserved_usernames

Admin-reserved usernames that cannot be registered by regular users. An invite can be linked to release the reservation.

| Column | SQLite Type | PG Type | C Max Size | Description |
|--------|-------------|---------|------------|-------------|
| `username` | TEXT | TEXT | 33 | **PK.** Reserved username |
| `reason` | TEXT | TEXT | 256 | Why the username is reserved |
| `invite_code` | TEXT | TEXT | 64 | Linked invite code (empty if not linked) |
| `created_at` | INTEGER | BIGINT | -- | Unix timestamp of reservation |

### blocked_usernames

Permanently blocked username patterns. Unlike reserved usernames, these cannot be released via invite.

| Column | SQLite Type | PG Type | C Max Size | Description |
|--------|-------------|---------|------------|-------------|
| `username` | TEXT | TEXT | 33 | **PK.** Blocked username |
| `reason` | TEXT | TEXT | 256 | Why the username is blocked |
| `created_at` | INTEGER | BIGINT | -- | Unix timestamp |

---

## Domains & Authorization Tables

### domains

Domains group clients, and say which scopes and roles there are.

| Column | SQLite Type | PG Type | C Max Size | Description |
|--------|-------------|---------|------------|-------------|
| `domain_id` | TEXT | TEXT | 128 | **PK.** Domain identifier (e.g. `shop`) |
| `display_name` | TEXT | TEXT | 256 | Human-readable domain name |
| `description` | TEXT | TEXT | 256 | Shown to users who can join it |
| `audience_url` | TEXT | TEXT | 1024 | JWT `aud` claim for tokens in this domain |
| `icon_url` | TEXT | TEXT | 1024 | Icon URL for UI display |
| `default_role` | TEXT | TEXT | 128 | The role of users who weren't given another one |
| `discoverable` | INTEGER | INTEGER | -- | 0/1: users see it on their account page, and can join it |
| `rules` | TEXT | TEXT | -- | JSON: `scopes`, `roles` with their scopes, `links`, and `members_only` |
| `version` | INTEGER | INTEGER | -- | Counts changes, as for clients |
| `created_at` | INTEGER | BIGINT | -- | Unix timestamp |

### user_roles

Roles that users were given. What a role allows is in the `rules` of its domain. A user's roles count again at each refresh, and are in the access token.

| Column | SQLite Type | PG Type | C Max Size | Description |
|--------|-------------|---------|------------|-------------|
| `user_id` | TEXT | TEXT | 128 | **PK (composite).** User ID |
| `domain_id` | TEXT | TEXT | 128 | **PK (composite).** The domain the role is of. Empty for roles of older versions that couldn't be told: they give nothing |
| `role_name` | TEXT | TEXT | 128 | **PK (composite).** Role name |
| `assigned_at` | INTEGER | BIGINT | -- | Unix timestamp of assignment |

---

## Audit Tables

### audit_events

Append-only audit log. Records all significant operations for compliance (NIST 800-53 AU-3, PCI DSS 10.3).

| Column | SQLite Type | PG Type | C Max Size | Description |
|--------|-------------|---------|------------|-------------|
| `seq` | INTEGER AUTOINCREMENT | BIGSERIAL | -- | **PK.** Monotonically increasing event ID |
| `timestamp` | INTEGER | BIGINT | -- | Unix timestamp of the event |
| `event` | TEXT | TEXT | 64 | Event type (e.g. `oauth.token.granted`, `admin.user.created`) |
| `actor_id` | TEXT | TEXT | 128 | Who performed the action (user_id, client_id, or `"admin"`) |
| `actor_type` | TEXT | TEXT | 16 | `"admin"`, `"client"`, or `"user"` |
| `target_id` | TEXT | TEXT | 128 | ID of the affected resource |
| `ip` | TEXT | TEXT | 46 | Client IP address |
| `detail` | TEXT | TEXT | 256 | Additional context (e.g. `grant_type=client_credentials`) |
| `severity` | INTEGER | INTEGER | -- | 0=info, 1=warning, 2=critical |

---

## Field Size Constraints

These constants are defined in `forgo_auth_store.h` and apply across all backends:

| Constant | Value | Used For |
|----------|-------|----------|
| `MAX_ID` | 128 | client_id, user_id, actor_id, target_id, created_by |
| `MAX_SECRET` | 128 | Client secret (before hashing) |
| `MAX_CODE` | 64 | auth code, device_code, refresh_token, session_id |
| `MAX_SCOPE` | 256 | Scope strings (space-separated) |
| `MAX_URI` | 1024 | redirect_uri, audience_url, icon_url |
| `MAX_USER_CODE` | 10 | Device flow user code (e.g. `WDJB-MJHT`) |
| `MAX_ROLE` | 128 | Role names (e.g. `shop:admin`) |
| `MAX_USERNAME` | 33 | Username (32 chars + NUL terminator) |
| `MAX_DISPLAY_NAME` | 128 | Display name |
| `MAX_ENCRYPTED` | 512 | Encrypted PII blob (email, TOTP, recovery) |
| `MAX_INVITE_CODE` | 64 | Invite codes |
| `MAX_REASON` | 256 | Reserved/blocked username reasons |
| `MAX_IP` | 46 | IP address string (max IPv6 length) |
| `MAX_USER_AGENT` | 256 | Browser User-Agent string |
| `MAX_AUDIT_DETAIL` | 256 | Audit event detail text |
| `MAX_DOMAIN_ID` | 128 | Domain identifiers |
| `MAX_DOMAIN_NAME` | 256 | Domain display names and descriptions |
| `MAX_SCOPE_NAME` | 128 | Name of one scope |
| `MAX_DOMAIN_SCOPES` | 32 | Scopes of a domain |
| `MAX_DOMAIN_ROLES` | 16 | Roles of a domain |
| `MAX_DOMAIN_LINKS` | 8 | Links of a domain |

What doesn't fit is refused, never cut.

---

## Encryption

### What is encrypted

Three categories of PII are encrypted at rest using **ChaCha20-Poly1305** (AEAD):

| Data | Fields |
|------|--------|
| **Email address** | `email_enc`, `email_nonce`, `email_tag` |
| **TOTP secret** | `totp_secret_enc`, `totp_nonce`, `totp_tag` |
| **Recovery codes** (their HMACs, and the key of those) | `recovery_codes_enc`, `recovery_nonce`, `recovery_tag` |

### How encryption works

1. `FORGO_AUTH_ENCRYPTION_KEY` is 32 bytes in base64. The key for each purpose is an HMAC-SHA256 of a label such as `forgo:2:email` under it.
2. `*_enc` is the ciphertext, `*_nonce` 12 random bytes, `*_tag` the Poly1305 tag. The field's name and `user_id` are authenticated with it, so a record opens for its own user only.
3. `email_hash` is an HMAC of the normalized address, to find a user by it.
4. `settings` has `encryption_key`: an ID made from the key, which tells whose store it is.

All of it is in `libs/forgo_auth_vault`. To change the key, see [Encryption Key Rotation](operations.md#encryption-key-rotation).

### What is NOT encrypted

- Usernames, display names, and status fields are stored in plaintext (needed for search/filter).
- Client secrets are stored as SHA-256 hashes (not reversible, not encrypted).
- All timestamps, IDs, and configuration data are plaintext.

---

## Indexes

### OAuth expiration cleanup

| Index | Table | Column(s) | Rationale |
|-------|-------|-----------|-----------|
| `idx_auth_codes_expires` | auth_codes | expires_at | Periodic cleanup of expired authorization codes |
| `idx_device_codes_expires` | device_codes | expires_at | Periodic cleanup of expired device codes |
| `idx_sessions_client` | sessions | client_id | Delete a client with its tokens |
| `idx_sessions_family` | sessions | session_id | Whether a login still counts, for each access token that is checked |
| `idx_sessions_user` | sessions | user_id | End all logins of a user |
| `idx_sessions_expires` | sessions | expires_at | Periodic cleanup of expired refresh sessions |
| `idx_auth_codes_client`, `idx_device_codes_client` | auth_codes, device_codes | client_id | Delete those of a client with it |
| `idx_device_codes_user_code` | device_codes | user_code | Find the code a user typed |
| `idx_email_codes_expires` | email_codes | expires_at | Cleanup |
| `idx_auth_codes_user`, `idx_device_codes_user` | auth_codes, device_codes | user_id | End those of a user with all logins |
| `idx_login_failures_last` | login_failures | last_at | Cleanup |
| `idx_revoked_tokens_expires` | revoked_tokens | expires_at | Cleanup revoked token entries after original token would have expired |

### User lookup and admin filtering

| Index | Table | Column(s) | Rationale |
|-------|-------|-----------|-----------|
| `idx_users_verified_email` (UNIQUE, partial) | users | email_hash WHERE has_email=1 AND email_verified=1 | An address belongs to the one user who has verified it. Others can claim it, but not verify it. |
| `idx_users_created_at` | users | created_at | Sort users by registration date in admin UI |
| `idx_users_status` | users | status | Filter users by status (active, pending, disabled) in admin UI |

### User sessions

| Index | Table | Column(s) | Rationale |
|-------|-------|-----------|-----------|
| `idx_user_sessions_user` | user_sessions | user_id | List all sessions for a user (account page, admin revocation) |
| `idx_user_sessions_expires` | user_sessions | expires_at | Periodic cleanup of expired browser sessions |

### Audit log

| Index | Table | Column(s) | Rationale |
|-------|-------|-----------|-----------|
| `idx_audit_timestamp` | audit_events | timestamp | Time-range queries on audit log |
| `idx_audit_event` | audit_events | event | Filter audit log by event type prefix |

### Admin list operations

| Index | Table | Column(s) | Rationale |
|-------|-------|-----------|-----------|
| `idx_clients_domain` | clients | domain_id | The clients of a domain |
| `idx_user_roles_domain` | user_roles | domain_id, role_name | Who has a role of a domain |

---

## Backend Differences

### Type mapping

| Concept | SQLite | PostgreSQL | Notes |
|---------|--------|------------|-------|
| Timestamps | `INTEGER` | `BIGINT` | Both store Unix epoch seconds |
| Binary data | `BLOB` | `TEXT` (hex) | PG uses hex encoding via `to_hex()`/`from_hex()` |
| Booleans | `INTEGER` | `INTEGER` | Both use 0/1; C code uses `atoi()` |
| Auto-increment | `INTEGER PRIMARY KEY AUTOINCREMENT` | `SERIAL PRIMARY KEY` | Only `audit_events.seq` uses auto-increment |

### Constraint enforcement

The server checks all of it itself, in the same way for each store. The files in `migrations/` also have foreign keys, and constraints for the format of usernames: a database that the server made has neither.

### Limits

With PostgreSQL a statement may take 10 seconds, and wait 4 for a lock. If the server says nothing for 15 seconds, the connection is given up. The request is answered with `503`, and so are others for a moment.

### Storage characteristics

| Feature | SQLite | PostgreSQL |
|---------|--------|------------|
| Concurrency | WAL mode for concurrent reads | Full MVCC |
| External deps | None (bundled amalgamation) | Requires libpq |
| Connection | File path (`sqlite:path.db`) | Connection string (`postgres://...`) |
| Best for | Single-node, dev, small deployments | Production horizontal scaling |

---

## Username Validation


**Rules:**
- 1-32 characters
- Lowercase letters (`a-z`), digits (`0-9`), and underscores (`_`)
- Must start with a letter
- Must be unique across the `users` table

A name that is longer or has other characters is refused wherever one is given: registration, invites, renaming, reserving and blocking. `/username/check` says whether a name is free.
