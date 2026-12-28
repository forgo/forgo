# User State Machine

Canonical reference for the forgo-auth user lifecycle. Every user record has an integer `status` field that governs what they can do, how sessions behave, and what transitions are available.

---

## State Diagram

```mermaid
stateDiagram-v2
    [*] --> PENDING : Self-registration
    [*] --> EMAIL_UNVERIFIED : Invite redemption (has email)
    [*] --> ACTIVE : Invite redemption (no email)\nAdmin create (default)

    PENDING --> EMAIL_UNVERIFIED : Admin approve (has unverified email)
    PENDING --> ACTIVE : Admin approve (no email / email verified)
    PENDING --> DELETED : Admin delete

    EMAIL_UNVERIFIED --> ACTIVE : Email verify (has TOTP)
    EMAIL_UNVERIFIED --> SETUP_REQUIRED : Email verify (no TOTP)
    EMAIL_UNVERIFIED --> ACTIVE : TOTP enroll
    EMAIL_UNVERIFIED --> DELETED : Admin delete\nSelf-delete

    SETUP_REQUIRED --> ACTIVE : TOTP enroll
    SETUP_REQUIRED --> DELETED : Admin delete\nSelf-delete

    ACTIVE --> DISABLED : Admin disable
    ACTIVE --> DELETED : Admin delete\nSelf-delete

    DISABLED --> ACTIVE : Admin re-enable (set status=1)
    DISABLED --> DELETED : Admin delete

    DELETED --> [*]
```

---

## State Descriptions

| Value | Constant | Name | Description |
|-------|----------|------|-------------|
| 0 | `FORGO_AUTH_STORE_USER_PENDING` | `pending` | User registered but not yet approved by an admin. Cannot log in: the answer is the same as for a name that doesn't exist. No session can be created. |
| 1 | `FORGO_AUTH_STORE_USER_ACTIVE` | `active` | Fully active. Can log in, authorize OAuth flows, and access all self-service endpoints. |
| 2 | `FORGO_AUTH_STORE_USER_DISABLED` | `disabled` | Administratively disabled. Cannot log in: the answer is the same as for a name that doesn't exist. They can appeal at `/disabled?user=<username>`. All sessions and applications' logins end. |
| 3 | `FORGO_AUTH_STORE_USER_EMAIL_UNVERIFIED` | `email_unverified` | Approved but email not yet verified. Can log in to applications too: one that needs a verified address must not take it for granted. Account page shows a "resend verification email" banner. |
| 4 | `FORGO_AUTH_STORE_USER_SETUP_REQUIRED` | `setup_required` | Email verified but TOTP not yet enrolled. Can log in with codes sent by email, to applications too. Account page shows a "set up authenticator" banner. |
| — | *(row removed)* | DELETED | Terminal state. User record removed from the store. All sessions revoked. Not a stored status value — the row ceases to exist. |

### What each may do

| Status | Log in | Use sessions and tokens | Log in to applications |
|--------|--------|-------------------------|------------------------|
| PENDING | No | No | No |
| ACTIVE | Yes | Yes | Yes |
| DISABLED | No | No | No |
| EMAIL_UNVERIFIED | Yes | Yes | Yes |
| SETUP_REQUIRED | Yes | Yes | Yes |

---

## Transitions

### Creation

| Trigger | Target State | Notes |
|---------|-------------|-------|
| **Self-registration** | PENDING | Always pending — requires admin approval. |
| **Invite redemption** (has email) | EMAIL_UNVERIFIED | Invited users skip PENDING. Email verification still required. TOTP can be set up on the same page. |
| **Invite redemption** (no email) | ACTIVE | Active at once if they gave no address. |
| **Admin create** | ACTIVE (default) | Status defaults to ACTIVE but can be overridden via the `status` JSON field. |

### Admin Actions

| Trigger | Source | Target | Notes |
|---------|--------|--------|-------|
| **Approve** | PENDING | EMAIL_UNVERIFIED | If user has an unverified email. |
| **Approve** | PENDING | ACTIVE | If no email or email already verified. |
| **Disable** (update status=2) | *any* | DISABLED | All sessions and applications' logins end at once. SSE kick sent with reason `"disabled"`. |
| **Re-enable** (update status=1) | DISABLED | ACTIVE | Admin sets status back to 1 via the update endpoint. No special function — uses generic status update. |
| **Delete** | *any* | DELETED | User record removed. All sessions revoked. Cannot delete the `@admin` user (403). SSE kick sent with reason `"deleted"`. |

### User Self-Service

| Trigger | Source | Target | Notes |
|---------|--------|--------|-------|
| **Email verify** (has TOTP) | EMAIL_UNVERIFIED | ACTIVE | User already enrolled TOTP before verifying email. |
| **Email verify** (no TOTP) | EMAIL_UNVERIFIED | SETUP_REQUIRED | Must still enroll TOTP. |
| **Email change** (has TOTP) | EMAIL_UNVERIFIED | ACTIVE | The code that was sent to the new address verifies it. |
| **Email change** (no TOTP) | EMAIL_UNVERIFIED | SETUP_REQUIRED | Same as above but TOTP still needed. |
| **TOTP enroll** | SETUP_REQUIRED | ACTIVE | Completes user setup. Recovery codes generated at the same time. |
| **TOTP enroll** | EMAIL_UNVERIFIED | ACTIVE | Enrolling TOTP before verifying email also transitions to ACTIVE. |
| **Recovery code login** | *any active* | SETUP_REQUIRED | The user is asked to set up an authenticator again. All sessions and applications' logins end, and a restricted session is created. |
| **Self-delete** | *non-PENDING, non-DISABLED* | DELETED | Cannot delete `@admin` (403). Session cookie cleared. |

---

## Edge Cases & Real-Time Behavior

### Active sessions during disable/delete

When an admin disables or deletes a user, the server:

1. **Revokes all browser sessions** in the store (`revoke_user_sessions_for_user`).
2. **Sends an SSE kick event** to any connected browser tabs via `user_sse_kick()`.
3. The kick event payload is `{"reason":"<reason>"}` where reason is `"disabled"` or `"deleted"`.
4. The browser-side JavaScript receives the kick event and redirects to `/kicked?reason=<reason>`.

Individual sessions can also be revoked via `user_sse_kick_session()` with reason `"session_revoked"`.

### The `/kicked` page

Displays a message based on the `reason` query parameter:

| Reason | Title | Message |
|--------|-------|---------|
| `deleted` | Account Deleted | This account has been deleted by an administrator. |
| `disabled` | Account Disabled | Your account has been disabled by an administrator. |
| `session_revoked` | Session Revoked | Your session was revoked by an administrator. |
| *(other/empty)* | Signed Out | You have been signed out. |

All cases clear the `forgo_sid` cookie and link back to `/login`.

### The `/disabled` appeal page

A disabled user can appeal at `/disabled?user=<username>`. The login page doesn't send them there, as it would tell others that they are disabled.

- **GET**: Shows an appeal form. If an appeal already exists, shows "already submitted" message.
- **POST**: Sanitizes the message (max 200 chars), writes an audit log entry (`user.appeal`), and confirms submission. Only one appeal per user.

### Login rejection by status

| Status | Login behavior |
|--------|---------------|
| PENDING | "Unable to sign in with this username.", as for a name that doesn't exist |
| DISABLED | The same |
| EMAIL_UNVERIFIED | Allowed to log in |
| SETUP_REQUIRED | Allowed to log in |
| ACTIVE | Allowed to log in |

### OAuth grants check the user status

A login code, device code, refresh token or token exchange gives no token if the user is pending, disabled, deleted or past `expires_at`. Disabling or deleting a user also revokes their browser sessions and refresh tokens. Access tokens already given out can't be taken back from services that check them on their own: they last until `exp`. Introspection answers `active: false` for them at once.

### Dual session model

forgo-auth has two independent session stores:

| Session Type | Cookie/Token | Store Operation | Revoked on Disable | Revoked on Delete |
|-------------|-------------|-----------------|--------------------|--------------------|
| **Browser session** (`user_session`) | `forgo_sid` cookie | `find_user_session` / `revoke_user_sessions_for_user` | Yes | Yes |
| **OAuth session** (refresh token) | Bearer token | `find_session` / `revoke_sessions_for_user` | Yes | Yes |

---

## Endpoint Reference

| Endpoint | Method | Transition Triggered | Auth Required |
|----------|--------|---------------------|---------------|
| `/register` | POST | → PENDING | No |
| `/invite/<code>` | POST | → EMAIL_UNVERIFIED or ACTIVE | No |
| `/login` | POST | *(no transition — creates session)* | No |
| `/account/delete` | POST | → DELETED (self) | Session |
| `/account/email/verify` | GET | EMAIL_UNVERIFIED → ACTIVE or SETUP_REQUIRED | No (token-based) |
| `/account/email/change` | POST | EMAIL_UNVERIFIED → ACTIVE or SETUP_REQUIRED | Session |
| `/account/totp/setup` | POST | SETUP_REQUIRED or EMAIL_UNVERIFIED → ACTIVE | Session |
| `/recover` | POST | → SETUP_REQUIRED | No (code-based) |
| `/disabled` | GET/POST | *(no transition — appeal submission)* | No |
| `/kicked` | GET | *(no transition — informational)* | No |
| **Admin API** | | | |
| `POST /api/v1/users` | POST | → ACTIVE (default) or specified status | Admin |
| `POST /api/v1/users/:id/approve` | POST | PENDING → EMAIL_UNVERIFIED or ACTIVE | Admin |
| `PUT /api/v1/users/:id` | PUT | *any* → specified status | Admin |
| `DELETE /api/v1/users/:id` | DELETE | → DELETED | Admin |
