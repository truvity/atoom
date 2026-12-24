// Package rejected carries, in the context of a request, the access token that the API has just refused, so that a token source
// that keeps one can drop it.
package rejected

import "context"

type key struct{}

// With says that the API refused token.
func With(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, key{}, token)
}

// Is reports whether token is the one the API refused.
func Is(ctx context.Context, token string) bool {
	t, ok := ctx.Value(key{}).(string)
	return ok && t == token
}
