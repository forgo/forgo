// Package forgoverify verifies forgo-auth JWTs using JWKS discovery.
//
// It fetches Ed25519 public keys from a forgo-auth server's JWKS endpoint,
// caches them, and verifies JWT signatures + standard claims (exp, nbf, iss,
// aud). Only access tokens are accepted: an id_token tells a client who logged
// in, and gives no access. Zero external dependencies beyond the Go standard library.
//
// Usage:
//
//	v, err := forgoverify.New("https://auth.example.com",
//	    forgoverify.WithAudience("https://api.example.com"))
//	claims, err := v.Verify(tokenString)
//	if err != nil {
//	    // token invalid
//	}
//	fmt.Println(claims.Sub, claims.Scope)
package forgoverify

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Claims holds the standard JWT claims extracted from a verified token.
type Claims struct {
	Iss   string `json:"iss"`
	Sub   string `json:"sub"`
	Aud   string `json:"aud"`
	Scope string `json:"scope"`
	Jti   string `json:"jti"`
	Iat   int64  `json:"iat"`
	Exp   int64  `json:"exp"`
	Nbf   int64  `json:"nbf"`

	// Raw contains all claims as a map for custom claim access.
	Raw map[string]any `json:"-"`
}

// Verifier fetches JWKS from a forgo-auth server and verifies JWTs.
type Verifier struct {
	issuer      string
	jwksURL     string
	audience    string // aud claim must match, unless anyAudience
	anyAudience bool

	mu      sync.Mutex
	keys    map[string]ed25519.PublicKey // kid → public key
	fetched time.Time
	tried   time.Time // the last fetch, whether it worked or not
	running *fetch    // now, or nil

	client   *http.Client
	cacheTTL time.Duration
	maxStale time.Duration
}

// fetch is one request for the keys, which others may wait for.
type fetch struct {
	done chan struct{} // closed when it is over
	err  error
}

// Option configures a Verifier.
type Option func(*Verifier)

// WithAudience requires the aud claim to match the given value: the audience
// of the domain this service belongs to.
func WithAudience(aud string) Option {
	return func(v *Verifier) { v.audience = aud }
}

// WithAnyAudience accepts tokens meant for any service of the issuer. Then a
// token given to one service works at all the others.
func WithAnyAudience() Option {
	return func(v *Verifier) { v.anyAudience = true }
}

// WithHTTPClient sets a custom HTTP client for JWKS fetches.
func WithHTTPClient(c *http.Client) Option {
	return func(v *Verifier) { v.client = c }
}

// WithCacheTTL sets how long JWKS keys are cached before re-fetching.
// Default: 5 minutes.
func WithCacheTTL(d time.Duration) Option {
	return func(v *Verifier) { v.cacheTTL = d }
}

// WithMaxStale sets how long keys are still used when the issuer can't be
// reached: it may have retired one meanwhile. Default: 1 hour, which is as long
// as the issuer's access tokens last unless it is configured otherwise.
func WithMaxStale(d time.Duration) Option {
	return func(v *Verifier) { v.maxStale = d }
}

// New creates a Verifier that fetches keys from the issuer's JWKS endpoint.
// The issuer should be the base URL of the forgo-auth server
// (e.g., "https://auth.example.com").
func New(issuer string, opts ...Option) (*Verifier, error) {
	issuer = strings.TrimRight(issuer, "/")
	v := &Verifier{
		issuer:   issuer,
		jwksURL:  issuer + "/.well-known/jwks.json",
		keys:     make(map[string]ed25519.PublicKey),
		client:   &http.Client{Timeout: 10 * time.Second},
		cacheTTL: 5 * time.Minute,
		maxStale: time.Hour,
	}
	for _, o := range opts {
		o(v)
	}
	if v.audience == "" && !v.anyAudience {
		return nil, errors.New("forgoverify: WithAudience is required (or WithAnyAudience)")
	}
	// Eagerly fetch keys so misconfiguration fails fast.
	if err := v.refreshKeys(); err != nil {
		return nil, fmt.Errorf("forgoverify: failed to fetch JWKS from %s: %w", v.jwksURL, err)
	}
	return v, nil
}

// Verify parses and verifies a JWT string. Returns claims on success.
func (v *Verifier) Verify(token string) (*Claims, error) {
	parts := strings.SplitN(token, ".", 3)
	if len(parts) != 3 {
		return nil, errors.New("forgoverify: invalid JWT format")
	}

	// Decode header
	headerJSON, err := base64URLDecode(parts[0])
	if err != nil {
		return nil, fmt.Errorf("forgoverify: invalid header encoding: %w", err)
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, fmt.Errorf("forgoverify: invalid header JSON: %w", err)
	}
	if header.Alg != "EdDSA" {
		return nil, fmt.Errorf("forgoverify: unsupported algorithm %q (expected EdDSA)", header.Alg)
	}

	if header.Typ != "at+jwt" {
		return nil, fmt.Errorf("forgoverify: not an access token (typ %q)", header.Typ)
	}

	// Decode signature
	sig, err := base64URLDecode(parts[2])
	if err != nil {
		return nil, fmt.Errorf("forgoverify: invalid signature encoding: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("forgoverify: invalid signature length %d", len(sig))
	}

	// Find key
	key, err := v.findKey(header.Kid)
	if err != nil {
		return nil, err
	}

	// Verify signature over "header.payload"
	signed := []byte(parts[0] + "." + parts[1])
	if !ed25519.Verify(key, signed, sig) {
		return nil, errors.New("forgoverify: signature verification failed")
	}

	// Decode payload
	payloadJSON, err := base64URLDecode(parts[1])
	if err != nil {
		return nil, fmt.Errorf("forgoverify: invalid payload encoding: %w", err)
	}
	var claims Claims
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		return nil, fmt.Errorf("forgoverify: invalid payload JSON: %w", err)
	}
	// Also unmarshal into Raw for custom claim access
	var raw map[string]any
	json.Unmarshal(payloadJSON, &raw) //nolint: keep raw best-effort
	claims.Raw = raw

	// Validate standard claims
	now := time.Now().Unix()
	if claims.Exp == 0 {
		return nil, errors.New("forgoverify: token has no expiry")
	}
	if now >= claims.Exp {
		return nil, fmt.Errorf("forgoverify: token expired at %d (now %d)", claims.Exp, now)
	}
	if claims.Nbf > 0 && now < claims.Nbf {
		return nil, fmt.Errorf("forgoverify: token not valid before %d (now %d)", claims.Nbf, now)
	}
	if v.issuer != "" && claims.Iss != v.issuer {
		return nil, fmt.Errorf("forgoverify: issuer mismatch: got %q, want %q", claims.Iss, v.issuer)
	}
	if !v.anyAudience && claims.Aud != v.audience {
		return nil, fmt.Errorf("forgoverify: audience mismatch: got %q, want %q", claims.Aud, v.audience)
	}

	return &claims, nil
}

// HasScope checks if the token's scope claim contains the given scope.
func (c *Claims) HasScope(scope string) bool {
	for _, s := range strings.Fields(c.Scope) {
		if s == scope {
			return true
		}
	}
	return false
}

// ── JWKS fetching ───────────────────────────────────────────────────────────

type jwksResponse struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid"`
	Use string `json:"use"`
}

// minRefresh is the least time between two fetches of the keys.
const minRefresh = 10 * time.Second

func (v *Verifier) findKey(kid string) (ed25519.PublicKey, error) {
	v.mu.Lock()
	key, ok := v.keys[kid]
	age := time.Since(v.fetched)
	if ok && age > v.cacheTTL+v.maxStale {
		ok = false // unless the issuer still has it
	}
	f := v.running
	if ok && (age <= v.cacheTTL || f != nil || time.Since(v.tried) < minRefresh) {
		v.mu.Unlock()
		return key, nil
	}
	first := f == nil
	if first {
		if time.Since(v.tried) < minRefresh {
			// Anyone can send tokens with made-up keys: they mustn't make this
			// service send as many requests to the issuer.
			v.mu.Unlock()
			return nil, fmt.Errorf("forgoverify: key %q not found in JWKS", kid)
		}
		f = &fetch{done: make(chan struct{})}
		v.running = f
	}
	v.mu.Unlock()

	// One asks, and all others who need an answer wait for the same one
	if first {
		func() {
			defer func() {
				v.mu.Lock()
				v.running = nil
				v.mu.Unlock()
				close(f.done)
			}()
			f.err = errors.New("the request was broken off")
			f.err = v.refreshKeys()
		}()
	} else {
		<-f.done
	}

	if f.err != nil {
		if ok {
			return key, nil // the cached one is good for a while yet
		}
		return nil, fmt.Errorf("forgoverify: JWKS refresh failed: %w", f.err)
	}
	v.mu.Lock()
	key, ok = v.keys[kid]
	v.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("forgoverify: key %q not found in JWKS", kid)
	}
	return key, nil
}

func (v *Verifier) refreshKeys() error {
	v.mu.Lock()
	v.tried = time.Now()
	v.mu.Unlock()

	resp, err := v.client.Get(v.jwksURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("JWKS returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1 MB limit
	if err != nil {
		return err
	}

	var jwks jwksResponse
	if err := json.Unmarshal(body, &jwks); err != nil {
		return fmt.Errorf("invalid JWKS JSON: %w", err)
	}

	keys := make(map[string]ed25519.PublicKey)
	for _, k := range jwks.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" {
			continue
		}
		pubBytes, err := base64URLDecode(k.X)
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			continue
		}
		keys[k.Kid] = ed25519.PublicKey(pubBytes)
	}

	if len(keys) == 0 {
		return errors.New("no Ed25519 keys found in JWKS")
	}

	v.mu.Lock()
	v.keys = keys
	v.fetched = time.Now()
	v.mu.Unlock()

	return nil
}

// ── base64url helpers ───────────────────────────────────────────────────────

func base64URLDecode(s string) ([]byte, error) {
	// Add padding if needed
	switch len(s) % 4 {
	case 2:
		s += "=="
	case 3:
		s += "="
	}
	return base64.URLEncoding.DecodeString(s)
}
