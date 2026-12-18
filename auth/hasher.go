package auth

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
)

// Hasher makes and checks the password hashes of Accounts. Accounts takes
// care of the rest of a login: it limits how many passwords are hashed at a
// time, locks user names and remembers verified passwords. The hash is an
// opaque text without white space, which Accounts stores as it is.
//
// Cost is counted in units of the Hasher's choice, which only have to be
// the same in Cost, Inspect and Pad: the work of one new hash, of checking a
// stored one, and of doing nothing useful for the same time. Accounts uses
// them so that logins with an unknown user name, or with an account whose
// hash is weaker than a new one, take as long as the others and do not tell
// which names exist.
//
// A Hasher is safe for concurrent use. The default is PBKDF2; a service with
// another policy, such as argon2id tuned for its CPU and memory, gives its own
// to NewAccountsWith.
type Hasher interface {
	// Hash returns the hash of password under a new random salt, at the
	// current cost.
	Hash(password string) (string, error)
	// Verify reports whether password matches hash, a hash for which
	// Inspect reported true.
	Verify(hash, password string) bool
	// Fake returns a hash, as expensive to check as Hash makes, that no
	// password matches. The salt and the key are random.
	Fake() string
	// Cost returns the work of one new hash, or an error if the Hasher is
	// not usable as configured; logins fail with it.
	Cost() (int, error)
	// Inspect reports whether hash is one that Verify can check, which may
	// have been made by an older configuration. It returns the work of
	// checking it, and whether it is weaker than a new hash: Accounts then
	// replaces it at the next login with the right password.
	Inspect(hash string) (work int, stale, ok bool)
	// Pad spends work units of work for nothing, with the same resources as
	// checking a hash, so that a failed login with a weaker hash takes as
	// long as one with a current hash.
	Pad(work int)
}

// PBKDF2 is the Hasher of PBKDF2-HMAC-SHA256 hashes, stored as
// "$pbkdf2-sha256$<iterations>$<salt>$<key>" with the salt and key in
// unpadded base64. The zero value hashes with DefaultIterations.
type PBKDF2 struct {
	// Iterations of new hashes; DefaultIterations when zero. Stored hashes
	// keep the count they were made with.
	Iterations int
}

func (p PBKDF2) iterations() int {
	if p.Iterations > 0 {
		return p.Iterations
	}
	return DefaultIterations
}

// Hash implements Hasher.
func (p PBKDF2) Hash(password string) (string, error) {
	return hash(password, p.iterations())
}

// Verify implements Hasher.
func (PBKDF2) Verify(hash, password string) bool {
	ph, _ := parseHash(hash)
	return ph.matches(password)
}

// Fake implements Hasher.
func (p PBKDF2) Fake() string {
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$pbkdf2-sha256$%d$%s$%s", p.iterations(), b64.EncodeToString(randomBytes(16)), b64.EncodeToString(randomBytes(sha256.Size)))
}

// Cost implements Hasher; it fails when Iterations is above the most a stored
// hash may have, so that logins do not hash with a count that could not be
// stored.
func (p PBKDF2) Cost() (int, error) {
	if n := p.iterations(); n <= maxIterations {
		return n, nil
	}
	return 0, fmt.Errorf("auth: %d PBKDF2 iterations, want 1 to %d", p.iterations(), maxIterations)
}

// Inspect implements Hasher.
func (p PBKDF2) Inspect(hash string) (work int, stale, ok bool) {
	ph, ok := parseHash(hash)
	return ph.work(), ph.iter < p.iterations(), ok
}

// Pad implements Hasher.
func (PBKDF2) Pad(work int) {
	_, _ = pbkdf2.Key(sha256.New, "", padSalt[:], work, sha256.Size)
}

var padSalt [16]byte

// hash returns the PBKDF2 hash of password with a new salt.
func hash(password string, iter int) (string, error) {
	if iter < 1 || iter > maxIterations {
		return "", fmt.Errorf("auth: %d PBKDF2 iterations, want 1 to %d", iter, maxIterations)
	}
	salt := randomBytes(16)
	key, err := pbkdf2.Key(sha256.New, password, salt, iter, sha256.Size)
	if err != nil {
		return "", err
	}
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$pbkdf2-sha256$%d$%s$%s", iter, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// pbkdf2Hash is a stored password hash, split.
type pbkdf2Hash struct {
	iter      int
	salt, key []byte
}

// parseHash splits a stored hash, and reports whether it is one that can be
// checked. The zero pbkdf2Hash, of a hash that cannot, matches no password.
func parseHash(h string) (pbkdf2Hash, bool) {
	f := strings.Split(h, "$")
	if len(f) != 5 || f[0] != "" || f[1] != "pbkdf2-sha256" {
		return pbkdf2Hash{}, false
	}
	iter, err := strconv.Atoi(f[2])
	if err != nil || iter < 1 || iter > maxIterations {
		return pbkdf2Hash{}, false
	}
	b64 := base64.RawStdEncoding
	salt, err1 := b64.DecodeString(f[3])
	key, err2 := b64.DecodeString(f[4])
	if err1 != nil || err2 != nil || len(salt) < 8 || len(salt) > 64 || len(key) < 16 || len(key) > 64 {
		return pbkdf2Hash{}, false
	}
	return pbkdf2Hash{iter, salt, key}, true
}

// hashIterations returns the iteration count of a stored hash, 0 if it has
// none.
func hashIterations(h string) int {
	p, _ := parseHash(h)
	return p.iter
}

// work returns the PBKDF2 iterations that checking the hash takes: its count
// for each SHA-256 block of its key.
func (p pbkdf2Hash) work() int {
	return p.iter * ((len(p.key) + sha256.Size - 1) / sha256.Size)
}

// matches reports whether password matches the hash.
func (p pbkdf2Hash) matches(password string) bool {
	if p.iter == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, p.salt, p.iter, len(p.key))
	return err == nil && subtle.ConstantTimeCompare(got, p.key) == 1
}
