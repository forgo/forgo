/*
    forgo_auth_email.h
    ------------------
    Email delivery abstraction for forgo.

    Supports two delivery mechanisms (configured independently):
    - Webhook: POST JSON to a configured URL
    - Raw SMTP: minimal EHLO/MAIL/RCPT/DATA/QUIT over TCP

    If email_webhook is configured, uses webhook. Else if smtp_host is
    configured, uses raw SMTP. Else logs a warning and skips.

    Also provides HMAC-based stateless token generation/validation for
    email verification, recovery, and email change flows.
*/

#ifndef FORGO_AUTH_EMAIL_H
#define FORGO_AUTH_EMAIL_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

/* ---- Email types ---- */

#define FORGO_AUTH_EMAIL_VERIFICATION "email_verification"
#define FORGO_AUTH_EMAIL_OTP "email_otp"
#define FORGO_AUTH_EMAIL_RECOVERY "recovery_initiated"
#define FORGO_AUTH_EMAIL_SECURITY_ALERT "security_alert"

/* ---- Email delivery configuration ---- */

typedef struct {
  const char *webhook_url;    /* NULL or "" = not configured */
  const char *smtp_host;      /* NULL or "" = not configured */
  int smtp_port;              /* default 25 */
  const char *smtp_from;      /* envelope sender */
  const char *webhook_secret; /* signs the body: X-Forgo-Signature */
} ForgoAuthEmailConfig;

/* ---- Email delivery ---- */

/*
 * Send an email via the configured delivery mechanism.
 *
 * type:     one of FORGO_AUTH_EMAIL_* constants
 * to:       recipient email address (plaintext)
 * subject:  email subject line
 * code:     OTP code (or NULL if not applicable)
 * link:     verification/action link (or NULL)
 * user_id:  user ID (for webhook payload)
 * username: username (for webhook payload)
 *
 * Returns 0 on success (or skip), -1 on error.
 */
int forgo_auth_email_send(const ForgoAuthEmailConfig *cfg, const char *type,
                          const char *to, const char *subject, const char *code,
                          const char *link, const char *user_id,
                          const char *username);

/* ---- Stateless HMAC tokens ---- */

/*
 * Generate a stateless verification token:
 *   base64url(user_id:purpose:expires_unix:HMAC-SHA256(key, user_id:purpose:expires_unix:email_hash_hex))
 *
 * purpose: "verify", "recover", "email_change"
 * email_hash: 32-byte SHA-256 of normalized email (binds token to current email)
 * ttl: seconds until expiry
 * key: 32-byte HMAC key
 *
 * Returns length of token written to out, or 0 on error.
 */
size_t forgo_auth_email_token_generate(const char *user_id, const char *purpose,
                                       const uint8_t email_hash[32], int ttl,
                                       const uint8_t key[32], char *out,
                                       size_t out_cap);

/*
 * Validate a stateless verification token.
 *
 * Returns 0 if valid, -1 if invalid/expired/wrong purpose/wrong email.
 * On success, writes the user_id to user_id_out.
 */
int forgo_auth_email_token_validate(const char *token,
                                    const char *expected_purpose,
                                    const uint8_t email_hash[32],
                                    const uint8_t key[32], char *user_id_out,
                                    size_t user_id_cap);

#endif /* FORGO_AUTH_EMAIL_H */
