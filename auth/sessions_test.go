package auth

import (
	"regexp"
	"testing"
	"time"
)

var tokenForm = regexp.MustCompile(`^[0-9a-f]{64}$`)

func TestSessionToken(t *testing.T) {
	s := newSessions()
	now := time.Unix(1e9, 0)
	live := func(string, uint64) bool { return true }
	seen := map[string]bool{}
	for _, tc := range []struct{ name, user string }{
		{"first", "admin"}, {"second of the same account", "admin"}, {"other account", "viewer"},
	} {
		sess, token, ok := s.create(Account{UserName: tc.user}, "", now, time.Hour, DefaultMaxSessions, live)
		if !ok {
			t.Fatalf("%s: no session", tc.name)
		}
		if !tokenForm.MatchString(token) {
			t.Errorf("%s: token %q is not 64 lowercase hex digits", tc.name, token)
		}
		if seen[token] {
			t.Errorf("%s: token repeated", tc.name)
		}
		seen[token] = true
		if got, ok := s.lookup(token, now, time.Hour); !ok || got.id != sess.id {
			t.Errorf("%s: lookup of the token = %v, %v", tc.name, got.id, ok)
		}
	}
}
