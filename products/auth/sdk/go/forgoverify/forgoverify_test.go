package forgoverify

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// testKeypair generates a deterministic Ed25519 keypair for testing.
func testKeypair() (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv
}

// b64url encodes bytes to unpadded base64url.
func b64url(data []byte) string {
	return strings.TrimRight(base64.URLEncoding.EncodeToString(data), "=")
}

// signJWT creates a signed JWT with the given claims.
func signJWT(priv ed25519.PrivateKey, kid string, claims map[string]any) string {
	return signTyped(priv, kid, "at+jwt", claims)
}

func signTyped(priv ed25519.PrivateKey, kid, typ string, claims map[string]any) string {
	header := map[string]string{"alg": "EdDSA", "typ": typ, "kid": kid}
	hJSON, _ := json.Marshal(header)
	cJSON, _ := json.Marshal(claims)
	unsigned := b64url(hJSON) + "." + b64url(cJSON)
	sig := ed25519.Sign(priv, []byte(unsigned))
	return unsigned + "." + b64url(sig)
}

// mockJWKS creates a test server that serves a JWKS endpoint.
func mockJWKS(pub ed25519.PublicKey, kid string) *httptest.Server {
	jwks := map[string]any{
		"keys": []map[string]string{
			{
				"kty": "OKP",
				"crv": "Ed25519",
				"x":   b64url(pub),
				"kid": kid,
				"use": "sig",
			},
		},
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/jwks.json":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(jwks)
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestVerifyValid(t *testing.T) {
	pub, priv := testKeypair()
	srv := mockJWKS(pub, "test-kid-1")
	defer srv.Close()

	v, err := New(srv.URL, WithAnyAudience())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	token := signJWT(priv, "test-kid-1", map[string]any{
		"iss":   srv.URL,
		"sub":   "usr_abc123",
		"scope": "api:read api:write",
		"iat":   time.Now().Unix(),
		"exp":   time.Now().Add(time.Hour).Unix(),
	})

	claims, err := v.Verify(token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.Sub != "usr_abc123" {
		t.Errorf("Sub = %q, want usr_abc123", claims.Sub)
	}
	if claims.Scope != "api:read api:write" {
		t.Errorf("Scope = %q, want 'api:read api:write'", claims.Scope)
	}
}

func TestVerifyExpired(t *testing.T) {
	pub, priv := testKeypair()
	srv := mockJWKS(pub, "k1")
	defer srv.Close()

	v, err := New(srv.URL, WithAnyAudience())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	token := signJWT(priv, "k1", map[string]any{
		"iss": srv.URL,
		"sub": "usr_1",
		"exp": time.Now().Add(-time.Hour).Unix(),
	})

	_, err = v.Verify(token)
	if err == nil {
		t.Fatal("expected error for expired token")
	}
	if !strings.Contains(err.Error(), "expired") {
		t.Errorf("error should mention 'expired': %v", err)
	}
}

func TestVerifyBadSignature(t *testing.T) {
	pub, _ := testKeypair()
	srv := mockJWKS(pub, "k1")
	defer srv.Close()

	v, err := New(srv.URL, WithAnyAudience())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Sign with a different key
	_, otherPriv, _ := ed25519.GenerateKey(nil)
	token := signJWT(otherPriv, "k1", map[string]any{
		"iss": srv.URL,
		"sub": "usr_1",
		"exp": time.Now().Add(time.Hour).Unix(),
	})

	_, err = v.Verify(token)
	if err == nil {
		t.Fatal("expected signature verification failure")
	}
	if !strings.Contains(err.Error(), "signature") {
		t.Errorf("error should mention 'signature': %v", err)
	}
}

func TestVerifyWrongIssuer(t *testing.T) {
	pub, priv := testKeypair()
	srv := mockJWKS(pub, "k1")
	defer srv.Close()

	v, err := New(srv.URL, WithAnyAudience())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	token := signJWT(priv, "k1", map[string]any{
		"iss": "https://evil.example.com",
		"sub": "usr_1",
		"exp": time.Now().Add(time.Hour).Unix(),
	})

	_, err = v.Verify(token)
	if err == nil {
		t.Fatal("expected issuer mismatch error")
	}
	if !strings.Contains(err.Error(), "issuer mismatch") {
		t.Errorf("error should mention 'issuer mismatch': %v", err)
	}
}

func TestVerifyAudience(t *testing.T) {
	pub, priv := testKeypair()
	srv := mockJWKS(pub, "k1")
	defer srv.Close()

	v, err := New(srv.URL, WithAudience("https://api.shop.example.com"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Wrong audience
	token := signJWT(priv, "k1", map[string]any{
		"iss": srv.URL,
		"aud": "https://wrong.example.com",
		"sub": "usr_1",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	_, err = v.Verify(token)
	if err == nil {
		t.Fatal("expected audience mismatch")
	}

	// Correct audience
	token = signJWT(priv, "k1", map[string]any{
		"iss": srv.URL,
		"aud": "https://api.shop.example.com",
		"sub": "usr_1",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	claims, err := v.Verify(token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.Aud != "https://api.shop.example.com" {
		t.Errorf("Aud = %q", claims.Aud)
	}
}

func TestHasScope(t *testing.T) {
	c := &Claims{Scope: "api:read api:write admin"}
	if !c.HasScope("api:read") {
		t.Error("should have api:read")
	}
	if !c.HasScope("admin") {
		t.Error("should have admin")
	}
	if c.HasScope("delete") {
		t.Error("should not have delete")
	}
	if c.HasScope("api:rea") {
		t.Error("partial match should not pass")
	}
}

func TestVerifyNotBeforeInFuture(t *testing.T) {
	pub, priv := testKeypair()
	srv := mockJWKS(pub, "k1")
	defer srv.Close()

	v, err := New(srv.URL, WithAnyAudience())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	token := signJWT(priv, "k1", map[string]any{
		"iss": srv.URL,
		"sub": "usr_1",
		"nbf": time.Now().Add(time.Hour).Unix(),
		"exp": time.Now().Add(2 * time.Hour).Unix(),
	})

	_, err = v.Verify(token)
	if err == nil {
		t.Fatal("expected not-before error")
	}
	if !strings.Contains(err.Error(), "not valid before") {
		t.Errorf("error should mention 'not valid before': %v", err)
	}
}

func TestVerifyUnsupportedAlgorithm(t *testing.T) {
	pub, _ := testKeypair()
	srv := mockJWKS(pub, "k1")
	defer srv.Close()

	v, err := New(srv.URL, WithAnyAudience())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Manually craft a token with RS256 algorithm
	header := map[string]string{"alg": "RS256", "typ": "at+jwt", "kid": "k1"}
	hJSON, _ := json.Marshal(header)
	cJSON, _ := json.Marshal(map[string]any{"sub": "usr_1"})
	token := b64url(hJSON) + "." + b64url(cJSON) + "." + b64url([]byte("fake"))

	_, err = v.Verify(token)
	if err == nil {
		t.Fatal("expected unsupported algorithm error")
	}
	if !strings.Contains(err.Error(), "unsupported algorithm") {
		t.Errorf("error should mention 'unsupported algorithm': %v", err)
	}
}

func TestVerifyInvalidFormat(t *testing.T) {
	pub, _ := testKeypair()
	srv := mockJWKS(pub, "k1")
	defer srv.Close()

	v, err := New(srv.URL, WithAnyAudience())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, err = v.Verify("not-a-jwt")
	if err == nil {
		t.Fatal("expected format error")
	}
}

func TestVerifyRawClaims(t *testing.T) {
	pub, priv := testKeypair()
	srv := mockJWKS(pub, "k1")
	defer srv.Close()

	v, err := New(srv.URL, WithAnyAudience())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	token := signJWT(priv, "k1", map[string]any{
		"iss":         srv.URL,
		"sub":         "usr_1",
		"exp":         time.Now().Add(time.Hour).Unix(),
		"custom_role": "host",
	})

	claims, err := v.Verify(token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.Raw["custom_role"] != "host" {
		t.Errorf("Raw[custom_role] = %v, want 'host'", claims.Raw["custom_role"])
	}
}

func TestKeyRotation(t *testing.T) {
	pub1, priv1 := testKeypair()
	pub2, priv2, _ := ed25519.GenerateKey(nil)

	// Start with key1 only, use a channel to coordinate key updates
	type keyEntry struct {
		pub ed25519.PublicKey
		kid string
	}
	keys := make(chan []keyEntry, 1)
	keys <- []keyEntry{{pub1, "k1"}}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/jwks.json" {
			http.NotFound(w, r)
			return
		}
		active := <-keys
		var jwkKeys []map[string]string
		for _, k := range active {
			jwkKeys = append(jwkKeys, map[string]string{
				"kty": "OKP", "crv": "Ed25519",
				"x": b64url(k.pub), "kid": k.kid, "use": "sig",
			})
		}
		keys <- active
		json.NewEncoder(w).Encode(map[string]any{"keys": jwkKeys})
	}))
	defer srv.Close()

	v, err := New(srv.URL, WithAnyAudience(), WithCacheTTL(10*time.Millisecond))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Token signed with key1 works
	tok1 := signJWT(priv1, "k1", map[string]any{
		"iss": srv.URL, "sub": "u1", "exp": time.Now().Add(time.Hour).Unix(),
	})
	if _, err := v.Verify(tok1); err != nil {
		t.Fatalf("key1 token failed: %v", err)
	}

	// Add key2 to JWKS
	active := <-keys
	active = append(active, keyEntry{pub2, "k2"})
	keys <- active

	// Wait for cache expiry, and for the time between fetches
	time.Sleep(20 * time.Millisecond)
	v.tried = time.Time{}

	// Token signed with key2 should work after refresh
	tok2 := signJWT(priv2, "k2", map[string]any{
		"iss": srv.URL, "sub": "u2", "exp": time.Now().Add(time.Hour).Unix(),
	})
	if _, err := v.Verify(tok2); err != nil {
		t.Fatalf("key2 token failed: %v", err)
	}

	// Old key still works
	if _, err := v.Verify(tok1); err != nil {
		t.Fatalf("key1 token should still work: %v", err)
	}
}

func TestAudienceIsRequired(t *testing.T) {
	pub, _ := testKeypair()
	srv := mockJWKS(pub, "k1")
	defer srv.Close()
	if _, err := New(srv.URL); err == nil {
		t.Fatal("a verifier with no audience was made")
	}
}

func TestOnlyAccessTokens(t *testing.T) {
	pub, priv := testKeypair()
	srv := mockJWKS(pub, "k1")
	defer srv.Close()
	v, err := New(srv.URL, WithAudience("app"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	claims := map[string]any{
		"iss": srv.URL, "sub": "u1", "aud": "app", "exp": time.Now().Add(time.Hour).Unix(),
	}
	if _, err := v.Verify(signTyped(priv, "k1", "at+jwt", claims)); err != nil {
		t.Fatalf("access token: %v", err)
	}
	for _, typ := range []string{"JWT", ""} {
		if _, err := v.Verify(signTyped(priv, "k1", typ, claims)); err == nil {
			t.Errorf("a token of type %q was accepted", typ)
		}
	}
}

func TestExpiryIsRequired(t *testing.T) {
	pub, priv := testKeypair()
	srv := mockJWKS(pub, "k1")
	defer srv.Close()
	v, err := New(srv.URL, WithAnyAudience())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := v.Verify(signJWT(priv, "k1", map[string]any{"iss": srv.URL, "sub": "u1"})); err == nil {
		t.Fatal("a token with no expiry was accepted")
	}
}

func TestUnknownKeysDontFloodTheIssuer(t *testing.T) {
	pub, priv := testKeypair()
	var fetches atomic.Int32
	keys := mockJWKS(pub, "k1")
	defer keys.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		keys.Config.Handler.ServeHTTP(w, r)
	}))
	defer srv.Close()
	v, err := New(srv.URL, WithAnyAudience())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for i := 0; i < 50; i++ {
		token := signJWT(priv, fmt.Sprintf("made-up-%d", i), map[string]any{
			"iss": srv.URL, "sub": "u1", "exp": time.Now().Add(time.Hour).Unix(),
		})
		if _, err := v.Verify(token); err == nil {
			t.Fatal("a token with an unknown key was accepted")
		}
	}
	if n := fetches.Load(); n != 1 {
		t.Errorf("%d fetches of the keys, want 1", n)
	}
}

func TestStaleKeysEnd(t *testing.T) {
	pub, priv := testKeypair()
	srv := mockJWKS(pub, "k1")
	token := signJWT(priv, "k1", map[string]any{
		"iss": srv.URL, "sub": "u1", "exp": time.Now().Add(9 * time.Hour).Unix(),
	})
	v, err := New(srv.URL, WithAnyAudience(), WithMaxStale(time.Hour))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv.Close() // the issuer can't be reached any more
	for _, c := range []struct {
		age time.Duration
		ok  bool
	}{{time.Minute, true}, {time.Hour, true}, {2 * time.Hour, false}} {
		v.fetched = time.Now().Add(-c.age)
		for i := 0; i < 2; i++ { // the second time, too soon to ask again
			if _, err := v.Verify(token); (err == nil) != c.ok {
				t.Errorf("keys of %v ago: %v", c.age, err)
			}
		}
		v.tried = time.Time{}
	}
}

// After a rotation many requests come with the new key at once. One of them
// asks for it, and the others wait for the answer.
func TestParallelRequestsShareOneFetch(t *testing.T) {
	pub, priv := testKeypair()
	var kid atomic.Value
	var fetches atomic.Int32
	kid.Store("old")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		time.Sleep(100 * time.Millisecond)
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{
			{"kty": "OKP", "crv": "Ed25519", "x": b64url(pub), "kid": kid.Load().(string)}}})
	}))
	defer srv.Close()
	v, err := New(srv.URL, WithAnyAudience())
	if err != nil {
		t.Fatal(err)
	}
	kid.Store("new")
	v.mu.Lock()
	v.tried = time.Time{}
	v.mu.Unlock()
	fetches.Store(0)

	token := signJWT(priv, "new", map[string]any{
		"iss": srv.URL, "sub": "u", "exp": time.Now().Add(time.Hour).Unix()})
	errs := make(chan error, 50)
	for i := 0; i < cap(errs); i++ {
		go func() {
			_, err := v.Verify(token)
			errs <- err
		}()
	}
	for i := 0; i < cap(errs); i++ {
		if err := <-errs; err != nil {
			t.Errorf("a valid token was refused: %v", err)
		}
	}
	if n := fetches.Load(); n != 1 {
		t.Errorf("%d fetches, want 1", n)
	}
}
