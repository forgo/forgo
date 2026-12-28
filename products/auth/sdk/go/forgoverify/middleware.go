package forgoverify

import (
	"context"
	"net/http"
	"strings"
)

type contextKey struct{}

// FromContext retrieves the verified claims from the request context.
// Returns nil if no claims are present (unauthenticated request).
func FromContext(ctx context.Context) *Claims {
	c, _ := ctx.Value(contextKey{}).(*Claims)
	return c
}

// Middleware returns an HTTP middleware that verifies forgo JWTs.
// Requests with a valid "Authorization: Bearer <token>" header have their
// claims attached to the request context. Requests without a token or with
// an invalid token receive a 401 response.
//
// Usage:
//
//	v, _ := forgoverify.New("https://auth.example.com",
//	    forgoverify.WithAudience("https://api.shop.example.com"))
//	mux.Handle("/api/", v.Middleware()(apiHandler))
func (v *Verifier) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Get("Authorization")
			if !strings.HasPrefix(auth, "Bearer ") {
				http.Error(w, `{"error":"missing_token"}`, http.StatusUnauthorized)
				return
			}
			token := strings.TrimPrefix(auth, "Bearer ")

			claims, err := v.Verify(token)
			if err != nil {
				http.Error(w, `{"error":"invalid_token"}`, http.StatusUnauthorized)
				return
			}

			ctx := context.WithValue(r.Context(), contextKey{}, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireScope returns a middleware that checks for a specific scope
// in the verified claims. Must be used after Middleware().
func RequireScope(scope string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims := FromContext(r.Context())
			if claims == nil {
				http.Error(w, `{"error":"missing_token"}`, http.StatusUnauthorized)
				return
			}
			if !claims.HasScope(scope) {
				http.Error(w, `{"error":"insufficient_scope"}`, http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
