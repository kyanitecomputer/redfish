// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package authtest is the test of what an auth.AccountStore must do, for
// every store to run, so that they behave alike.
package authtest

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"src.kyanite.computer/redfish/auth"
	"src.kyanite.computer/redfish/server"
)

// Passwords of the tests: acceptable to every store, whatever its policy.
const (
	PW1 = "correct horse battery"
	PW2 = "another long passphrase"
	PW3 = "third passphrase here!"
)

func status(err error) int {
	if e, ok := errors.AsType[*server.Error](err); ok {
		return e.Status
	}
	return 0
}

func wantStatus(t *testing.T, what string, err error, want int) {
	t.Helper()
	if got := status(err); got != want {
		t.Errorf("%s: error %v has status %d, want %d", what, err, got, want)
	}
}

// Run runs the tests on the stores that newStore returns, each test on a new
// empty one. The store has to hash fast enough for tests, and to follow the
// default policy until a test changes it: passwords of 12 to 128 characters,
// no lockout.
func Run(t *testing.T, newStore func(t *testing.T) auth.AccountStore) {
	t.Run("create and get", func(t *testing.T) { testCreate(t, newStore(t)) })
	t.Run("login", func(t *testing.T) { testLogin(t, newStore(t)) })
	t.Run("change", func(t *testing.T) { testChange(t, newStore(t)) })
	t.Run("last administrator", func(t *testing.T) { testLastAdmin(t, newStore(t)) })
	t.Run("superseded", func(t *testing.T) { testSuperseded(t, newStore(t)) })
	t.Run("policy", func(t *testing.T) { testPolicy(t, newStore(t)) })
	t.Run("lockout", func(t *testing.T) { testLockout(t, newStore(t)) })
	t.Run("password change required", func(t *testing.T) { testChangeRequired(t, newStore(t)) })
	t.Run("delete", func(t *testing.T) { testDelete(t, newStore(t)) })
}

// RunFailure runs the test of a store whose storage fails. newStore returns a
// new empty store and the function that makes its storage fail from then on.
// The errors must not pass for a refused request or a wrong password, and
// what was not saved must not hold.
func RunFailure(t *testing.T, newStore func(t *testing.T) (s auth.AccountStore, fail func())) {
	s, fail := newStore(t)
	mustCreate(t, s, "admin", PW1, auth.Administrator)
	mustCreate(t, s, "op", PW2, auth.Operator)
	ctx := context.Background()
	fail()
	off := false
	_, _, change := s.ChangeAccount(ctx, "op", auth.AccountChange{Enabled: &off})
	for _, c := range []struct {
		name string
		err  error
	}{
		{"create", s.CreateAccount(ctx, auth.NewAccount{UserName: "new", Password: PW3, RoleID: auth.Operator})},
		{"change", change},
		{"delete", s.DeleteAccount(ctx, "op")},
	} {
		if c.err == nil {
			t.Errorf("%s: no error although nothing was saved", c.name)
		}
		if st := status(c.err); st != 0 && st < http.StatusInternalServerError {
			t.Errorf("%s: %v has status %d, which blames the request", c.name, c.err, st)
		}
		if errors.Is(c.err, auth.InvalidLogin()) {
			t.Errorf("%s: %v is the error of a wrong password", c.name, c.err)
		}
	}
	if _, ok := s.Get("new"); ok {
		t.Error("an account that was not saved exists")
	}
	if acc, ok := s.Get("op"); !ok || !acc.Enabled {
		t.Errorf("a change that was not saved holds: %+v, %t", acc, ok)
	}
	if _, err := s.Login(ctx, "op", PW2); errors.Is(err, auth.InvalidLogin()) {
		t.Error("the right password is called wrong while the storage fails")
	}
}

func mustCreate(t *testing.T, s auth.AccountStore, name, password, role string) {
	t.Helper()
	req := auth.NewAccount{UserName: name, Password: password, RoleID: role}
	if err := s.CreateAccount(context.Background(), req); err != nil {
		t.Fatalf("CreateAccount(%s): %v", name, err)
	}
}

func testCreate(t *testing.T, s auth.AccountStore) {
	ctx := context.Background()
	mustCreate(t, s, "admin", PW1, auth.Administrator)
	mustCreate(t, s, "op", PW2, auth.Operator)
	if err := s.CreateAccount(ctx, auth.NewAccount{UserName: "off", Password: PW3, RoleID: auth.ReadOnly, Disabled: true}); err != nil {
		t.Fatal(err)
	}
	acc, ok := s.Get("admin")
	if !ok || acc.UserName != "admin" || acc.RoleID != auth.Administrator || !acc.Enabled || acc.Generation == 0 {
		t.Errorf("Get(admin) = %+v, %t", acc, ok)
	}
	if off, _ := s.Get("off"); off.Enabled {
		t.Error("an account created disabled is enabled")
	}
	if _, ok := s.Get("nobody"); ok {
		t.Error("Get found an account that does not exist")
	}
	var names []string
	for _, a := range s.List() {
		names = append(names, a.UserName)
	}
	if len(names) != 3 || names[0] != "admin" || names[1] != "op" || names[2] != "off" {
		t.Errorf("List = %v, want the accounts in the order they were created", names)
	}

	tests := []struct {
		name string
		req  auth.NewAccount
		want int
	}{
		{"duplicate", auth.NewAccount{UserName: "admin", Password: PW2, RoleID: auth.Operator}, http.StatusConflict},
		{"unknown role", auth.NewAccount{UserName: "x", Password: PW2, RoleID: "Root"}, http.StatusBadRequest},
		{"short password", auth.NewAccount{UserName: "x", Password: "short", RoleID: auth.Operator}, http.StatusBadRequest},
		{"empty name", auth.NewAccount{UserName: "", Password: PW2, RoleID: auth.Operator}, http.StatusBadRequest},
	}
	for _, tt := range tests {
		wantStatus(t, tt.name, s.CreateAccount(ctx, tt.req), tt.want)
	}
	if n := len(s.List()); n != 3 {
		t.Errorf("%d accounts after the refused creations, want 3", n)
	}
}

func testLogin(t *testing.T, s auth.AccountStore) {
	ctx := auth.WithSource(context.Background(), "192.0.2.1")
	mustCreate(t, s, "admin", PW1, auth.Administrator)
	if err := s.CreateAccount(ctx, auth.NewAccount{UserName: "off", Password: PW2, RoleID: auth.Operator, Disabled: true}); err != nil {
		t.Fatal(err)
	}
	if acc, err := s.Login(ctx, "admin", PW1); err != nil || acc.UserName != "admin" || acc.RoleID != auth.Administrator {
		t.Fatalf("Login = %+v, %v", acc, err)
	}
	for _, tt := range []struct{ name, user, pw string }{
		{"wrong password", "admin", "not the password"}, {"unknown name", "nobody", PW1}, {"another case", "ADMIN", PW1},
		{"disabled", "off", PW2}, {"empty password", "admin", ""},
	} {
		if _, err := s.Login(ctx, tt.user, tt.pw); !errors.Is(err, auth.InvalidLogin()) {
			t.Errorf("%s: Login = %v, want auth.InvalidLogin(): the error must not tell why", tt.name, err)
		}
	}
}

func testChange(t *testing.T, s auth.AccountStore) {
	ctx := context.Background()
	mustCreate(t, s, "admin", PW1, auth.Administrator)
	mustCreate(t, s, "op", PW2, auth.Operator)

	pw := PW3
	before, after, err := s.ChangeAccount(ctx, "op", auth.AccountChange{Password: &pw})
	if err != nil {
		t.Fatal(err)
	}
	if before.UserName != "op" || after.UserName != "op" || before.Generation == after.Generation {
		t.Errorf("a new password: before %+v, after %+v; the Generation must change, as it ends the sessions", before, after)
	}
	if _, err := s.Login(ctx, "op", PW2); err == nil {
		t.Error("the old password still works")
	}
	if _, err := s.Login(ctx, "op", PW3); err != nil {
		t.Errorf("the new password: %v", err)
	}

	ro := auth.ReadOnly
	if _, after, err := s.ChangeAccount(ctx, "op", auth.AccountChange{RoleID: &ro}); err != nil || after.RoleID != auth.ReadOnly {
		t.Errorf("role: %+v, %v", after, err)
	}
	off := false
	before, after, err = s.ChangeAccount(ctx, "op", auth.AccountChange{Enabled: &off})
	if err != nil || after.Enabled || before.Generation == after.Generation {
		t.Errorf("disable: %+v -> %+v, %v; the Generation must change", before, after, err)
	}
	if _, err := s.Login(ctx, "op", PW3); err == nil {
		t.Error("a disabled account logs in")
	}
	on := true
	if _, after, err := s.ChangeAccount(ctx, "op", auth.AccountChange{Enabled: &on}); err != nil || !after.Enabled {
		t.Errorf("enable: %+v, %v", after, err)
	}
	if _, err := s.Login(ctx, "op", PW3); err != nil {
		t.Errorf("login after enabling: %v", err)
	}

	same, _ := s.Get("op")
	if before, after, err := s.ChangeAccount(ctx, "op", auth.AccountChange{}); err != nil || before.Generation != same.Generation || after.Generation != same.Generation {
		t.Errorf("a change of nothing: %+v -> %+v, %v", before, after, err)
	}
	req := true
	if _, after, err := s.ChangeAccount(ctx, "op", auth.AccountChange{PasswordChangeRequired: &req}); err != nil || !after.PasswordChangeRequired {
		t.Errorf("PasswordChangeRequired: %+v, %v", after, err)
	}
	if got, _ := s.Get("op"); !got.PasswordChangeRequired {
		t.Error("the flag was not kept")
	}

	bad := []struct {
		name string
		to   string
		req  auth.AccountChange
		want int
	}{
		{"unknown account", "nobody", auth.AccountChange{Enabled: &on}, http.StatusNotFound},
		{"unknown role", "op", auth.AccountChange{RoleID: new("Root")}, http.StatusBadRequest},
		{"short password", "op", auth.AccountChange{Password: new("short")}, http.StatusBadRequest},
	}
	for _, tt := range bad {
		_, _, err := s.ChangeAccount(ctx, tt.to, tt.req)
		wantStatus(t, tt.name, err, tt.want)
	}
	if _, err := s.Login(ctx, "op", PW3); err != nil {
		t.Errorf("refused changes altered the account: %v", err)
	}
}

func testLastAdmin(t *testing.T, s auth.AccountStore) {
	ctx := context.Background()
	mustCreate(t, s, "admin", PW1, auth.Administrator)
	mustCreate(t, s, "op", PW2, auth.Operator)
	off, op := false, auth.Operator
	_, _, err := s.ChangeAccount(ctx, "admin", auth.AccountChange{Enabled: &off})
	wantStatus(t, "disable", err, http.StatusBadRequest)
	_, _, err = s.ChangeAccount(ctx, "admin", auth.AccountChange{RoleID: &op})
	wantStatus(t, "demote", err, http.StatusBadRequest)
	wantStatus(t, "delete", s.DeleteAccount(ctx, "admin"), http.StatusBadRequest)
	if acc, _ := s.Get("admin"); !acc.Enabled || acc.RoleID != auth.Administrator {
		t.Errorf("a refused change altered the account: %+v", acc)
	}
	admin := auth.Administrator
	if _, _, err := s.ChangeAccount(ctx, "op", auth.AccountChange{RoleID: &admin}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteAccount(ctx, "admin"); err != nil {
		t.Errorf("deleting one of two administrators: %v", err)
	}
	wantStatus(t, "the other is now the last", s.DeleteAccount(ctx, "op"), http.StatusBadRequest)
}

func testSuperseded(t *testing.T, s auth.AccountStore) {
	mustCreate(t, s, "admin", PW1, auth.Administrator)
	mustCreate(t, s, "op", PW2, auth.Operator)
	admin, _ := s.Get("admin")
	ctx := auth.WithPrincipal(context.Background(), auth.Principal{Account: admin})

	pw := PW3
	if _, _, err := s.ChangeAccount(ctx, "op", auth.AccountChange{Password: &pw}); err != nil {
		t.Fatalf("a change by an administrator that still holds: %v", err)
	}
	other := "an administrator's new password"
	if _, _, err := s.ChangeAccount(context.Background(), "admin", auth.AccountChange{Password: &other}); err != nil {
		t.Fatal(err)
	}
	off := false
	_, _, err := s.ChangeAccount(ctx, "op", auth.AccountChange{Enabled: &off})
	wantStatus(t, "change by an account that got another password", err, http.StatusConflict)
	wantStatus(t, "delete by the same", s.DeleteAccount(ctx, "op"), http.StatusConflict)
	wantStatus(t, "create by the same",
		s.CreateAccount(ctx, auth.NewAccount{UserName: "n", Password: PW2, RoleID: auth.Operator}), http.StatusConflict)
	if acc, _ := s.Get("op"); !acc.Enabled {
		t.Error("op was disabled by a superseded change")
	}
	if _, ok := s.Get("n"); ok {
		t.Error("an account was created by a superseded request")
	}
}

func testPolicy(t *testing.T, s auth.AccountStore) {
	ctx := context.Background()
	if p := s.Policy(); p.MinPasswordLength < 1 || p.MaxPasswordLength < p.MinPasswordLength || p.SessionTimeout <= 0 {
		t.Fatalf("the default policy is not usable: %+v", p)
	}
	if err := s.ChangePolicy(ctx, func(p *auth.Policy) { p.MinPasswordLength = 20 }); err != nil {
		t.Fatal(err)
	}
	if got := s.Policy().MinPasswordLength; got != 20 {
		t.Errorf("MinPasswordLength = %d, want 20", got)
	}
	wantStatus(t, "a 21-character password under a minimum of 20 is fine, a 17-character one is not",
		s.CreateAccount(ctx, auth.NewAccount{UserName: "x", Password: "seventeen chars...", RoleID: auth.Operator}), http.StatusBadRequest)
	if err := s.CreateAccount(ctx, auth.NewAccount{UserName: "x", Password: "twenty one characters", RoleID: auth.Operator}); err != nil {
		t.Errorf("a 21-character password: %v", err)
	}
	err := s.ChangePolicy(ctx, func(p *auth.Policy) { p.MinPasswordLength = p.MaxPasswordLength + 1 })
	wantStatus(t, "a minimum above the maximum", err, http.StatusBadRequest)
	if got := s.Policy().MinPasswordLength; got != 20 {
		t.Errorf("a refused policy was applied: MinPasswordLength = %d", got)
	}
	if err := s.ChangePolicy(ctx, func(p *auth.Policy) { p.BasicAuth = "Maybe" }); status(err) != http.StatusBadRequest {
		t.Errorf("Basic = Maybe: %v", err)
	}
	if err := s.ChangePolicy(ctx, func(p *auth.Policy) { p.BasicAuth = auth.BasicDisabled }); err != nil {
		t.Fatal(err)
	}
	if s.Policy().BasicAuth != auth.BasicDisabled || s.Policy().MinPasswordLength != 20 {
		t.Errorf("Policy = %+v: a change of one setting must keep the others", s.Policy())
	}
}

func testLockout(t *testing.T, s auth.AccountStore) {
	ctx := auth.WithSource(context.Background(), "192.0.2.9")
	mustCreate(t, s, "admin", PW1, auth.Administrator)
	mustCreate(t, s, "op", PW2, auth.Operator)
	err := s.ChangePolicy(ctx, func(p *auth.Policy) {
		p.LockoutThreshold, p.LockoutDuration, p.LockoutCounterResetAfter = 2, 10*time.Minute, 10*time.Minute
	})
	if err != nil {
		t.Fatal(err)
	}
	if s.Locked("op") {
		t.Fatal("locked before any failure")
	}
	for range 2 {
		_, _ = s.Login(ctx, "op", "wrong password!!")
	}
	if !s.Locked("op") || s.Locked("admin") {
		t.Errorf("Locked(op) = %t, Locked(admin) = %t after 2 failures of op", s.Locked("op"), s.Locked("admin"))
	}
	if _, err := s.Login(ctx, "op", PW2); err == nil {
		t.Error("a locked account logs in with the right password")
	}
	if _, _, err := s.ChangeAccount(context.Background(), "op", auth.AccountChange{Unlock: true}); err != nil {
		t.Fatal(err)
	}
	if s.Locked("op") {
		t.Error("still locked after an unlock")
	}
	if _, err := s.Login(ctx, "op", PW2); err != nil {
		t.Errorf("login after an unlock: %v", err)
	}
	for range 2 {
		_, _ = s.Login(ctx, "op", "wrong password!!")
	}
	if err := s.ChangePolicy(ctx, func(p *auth.Policy) { p.LockoutThreshold = 0 }); err != nil {
		t.Fatal(err)
	}
	if s.Locked("op") {
		t.Error("turning lockout off must unlock")
	}
}

// testChangeRequired has an Administrator who must change the password, as an
// Administrator may change everything else.
func testChangeRequired(t *testing.T, s auth.AccountStore) {
	mustCreate(t, s, "admin", PW1, auth.Administrator)
	yes, no := true, false
	require := func() context.Context {
		t.Helper()
		if _, _, err := s.ChangeAccount(context.Background(), "admin", auth.AccountChange{PasswordChangeRequired: &yes}); err != nil {
			t.Fatal(err)
		}
		acc, _ := s.Get("admin")
		return auth.WithPrincipal(context.Background(), auth.Principal{Account: acc})
	}
	ctx := require()
	same, other := PW1, PW2
	for _, tt := range []struct {
		name string
		req  auth.AccountChange
		want int
	}{
		{"clear the flag", auth.AccountChange{PasswordChangeRequired: &no}, http.StatusForbidden},
		{"the same password", auth.AccountChange{Password: &same}, http.StatusBadRequest},
		{"the same password and clear the flag", auth.AccountChange{Password: &same, PasswordChangeRequired: &no}, http.StatusBadRequest},
	} {
		_, _, err := s.ChangeAccount(ctx, "admin", tt.req)
		wantStatus(t, tt.name, err, tt.want)
		if acc, _ := s.Get("admin"); !acc.PasswordChangeRequired {
			t.Fatalf("%s: the flag is gone", tt.name)
		}
	}
	if _, after, err := s.ChangeAccount(ctx, "admin", auth.AccountChange{Password: &other}); err != nil || after.PasswordChangeRequired {
		t.Errorf("another password: %+v, %v", after, err)
	}

	// Without the flag the owner may keep the password, and the device may
	// always set any.
	acc, _ := s.Get("admin")
	ctx = auth.WithPrincipal(context.Background(), auth.Principal{Account: acc})
	if _, _, err := s.ChangeAccount(ctx, "admin", auth.AccountChange{Password: &other}); err != nil {
		t.Errorf("the same password when no change is required: %v", err)
	}
	require()
	if _, after, err := s.ChangeAccount(context.Background(), "admin", auth.AccountChange{Password: &other, PasswordChangeRequired: &no}); err != nil || after.PasswordChangeRequired {
		t.Errorf("the same password set by the device: %+v, %v", after, err)
	}
}

func testDelete(t *testing.T, s auth.AccountStore) {
	ctx := context.Background()
	mustCreate(t, s, "admin", PW1, auth.Administrator)
	mustCreate(t, s, "op", PW2, auth.Operator)
	if err := s.DeleteAccount(ctx, "op"); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Get("op"); ok {
		t.Error("the account is still there")
	}
	if _, err := s.Login(ctx, "op", PW2); err == nil {
		t.Error("a deleted account logs in")
	}
	wantStatus(t, "deleting twice", s.DeleteAccount(ctx, "op"), http.StatusNotFound)
	mustCreate(t, s, "op", PW3, auth.ReadOnly)
	if acc, _ := s.Get("op"); acc.RoleID != auth.ReadOnly {
		t.Errorf("an account created again: %+v", acc)
	}
}
