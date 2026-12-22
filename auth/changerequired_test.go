// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPasswordChangeRequired(t *testing.T) {
	ts := newTestService(t)
	ts.acc().RequireChange = true
	if w, _ := ts.do("POST", AccountsURI, "admin", `{"UserName":"new","Password":"set by the administrator","RoleId":"Operator"}`); w.Code != http.StatusCreated {
		t.Fatalf("create: status %d %s", w.Code, w.Body)
	}
	if acc, _ := ts.s.Accounts().Get("new"); !acc.PasswordChangeRequired {
		t.Fatal("an account created by an administrator does not have to change its password")
	}

	w, m := ts.do("GET", "/redfish/v1/Chassis", "new:set by the administrator", "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("GET Chassis: status %d, want 403", w.Code)
	}
	if e, _ := m["error"].(map[string]any); e["code"] != "Base.1.0.PasswordChangeRequired" {
		t.Errorf("error = %v", m)
	}
	w, m = ts.do("POST", SessionsURI, "", `{"UserName":"new","Password":"set by the administrator"}`)
	if w.Code != http.StatusCreated {
		t.Errorf("a session may be opened to change the password: status %d", w.Code)
	}
	info, _ := m["@Message.ExtendedInfo"].([]any)
	if len(info) != 1 || info[0].(map[string]any)["MessageId"] != "Base.1.0.PasswordChangeRequired" {
		t.Errorf("the login does not say that the password must be changed: %v", m["@Message.ExtendedInfo"])
	}
	if _, m := ts.do("POST", SessionsURI, "", `{"UserName":"op","Password":"`+pw+`"}`); m["@Message.ExtendedInfo"] != nil {
		t.Errorf("a login without the flag has messages: %v", m["@Message.ExtendedInfo"])
	}
	if w, m := ts.do("GET", AccountsURI+"/new", "new:set by the administrator", ""); w.Code != http.StatusOK || m["PasswordChangeRequired"] != true {
		t.Errorf("GET own account: status %d, PasswordChangeRequired = %v", w.Code, m["PasswordChangeRequired"])
	}
	for _, p := range []string{AccountsURI, AccountsURI + "/op", SessionsURI} {
		if w, _ := ts.do("GET", p, "new:set by the administrator", ""); w.Code != http.StatusForbidden {
			t.Errorf("GET %s: status %d, want 403", p, w.Code)
		}
	}
	if w, _ := ts.do("PATCH", AccountsURI+"/new", "new:set by the administrator", `{"PasswordChangeRequired":false}`); w.Code != http.StatusForbidden {
		t.Errorf("clearing the flag without a new password: status %d, want 403", w.Code)
	}

	target := AccountsURI + "/new/Actions/ManagerAccount.ChangePassword"
	body := `{"NewPassword":"chosen by the owner","SessionAccountPassword":"set by the administrator"}`
	if w, _ := ts.do("POST", target, "new:set by the administrator", body); w.Code != http.StatusNoContent {
		t.Fatalf("ChangePassword: status %d %s", w.Code, w.Body)
	}
	if acc, _ := ts.s.Accounts().Get("new"); acc.PasswordChangeRequired {
		t.Error("the owner's own password did not clear the flag")
	}
	if w, _ := ts.do("GET", "/redfish/v1/Chassis", "new:chosen by the owner", ""); w.Code != http.StatusOK {
		t.Errorf("GET Chassis after the change: status %d", w.Code)
	}
}

func TestPasswordChangeRequiredByPatch(t *testing.T) {
	ts := newTestService(t)
	ts.acc().RequireChange = true
	if w, _ := ts.do("PATCH", AccountsURI+"/op", "op", `{"PasswordChangeRequired":true}`); w.Code != http.StatusForbidden {
		t.Errorf("an operator sets the flag: status %d, want 403", w.Code)
	}
	if w, _ := ts.do("PATCH", AccountsURI+"/op", "admin", `{"Password":"reset by the administrator"}`); w.Code != http.StatusOK {
		t.Fatalf("reset: status %d %s", w.Code, w.Body)
	}
	if acc, _ := ts.s.Accounts().Get("op"); !acc.PasswordChangeRequired {
		t.Error("a reset by an administrator does not require a change")
	}
	if w, _ := ts.do("PATCH", AccountsURI+"/op", "admin", `{"PasswordChangeRequired":false}`); w.Code != http.StatusOK {
		t.Fatalf("clear: status %d %s", w.Code, w.Body)
	}
	if acc, _ := ts.s.Accounts().Get("op"); acc.PasswordChangeRequired {
		t.Error("the administrator could not clear the flag")
	}
	if w, _ := ts.do("PATCH", AccountsURI+"/admin", "admin", `{"Password":"the admin's own new one"}`); w.Code != http.StatusOK {
		t.Fatalf("own: status %d %s", w.Code, w.Body)
	}
	if acc, _ := ts.s.Accounts().Get("admin"); acc.PasswordChangeRequired {
		t.Error("an owner's own password requires a change")
	}
}

func TestPasswordChangeRequiredPersists(t *testing.T) {
	mem := &Memory{}
	a, _ := newAccounts(t, mem)
	a.RequireChange = true
	if err := a.Create("admin", pw, Administrator); err != nil {
		t.Fatal(err)
	}
	yes := true
	if err := a.create(NewAccount{UserName: "u", Password: pw, RoleID: Operator, PasswordChangeRequired: &yes}, nil); err != nil {
		t.Fatal(err)
	}
	b, _ := newAccounts(t, mem)
	if acc, _ := b.Get("u"); !acc.PasswordChangeRequired {
		t.Error("the flag was not kept")
	}
	if acc, _ := b.Get("admin"); acc.PasswordChangeRequired {
		t.Error("the device's own account has the flag")
	}
}

func TestAccountURIEscapes(t *testing.T) {
	s := newTestService(t).s
	tests := []struct{ name, uri string }{
		{"op", AccountsURI + "/op"},
		{"a b", AccountsURI + "/a%20b"},
		{"x/y", AccountsURI + "/x%2Fy"},
		{"100%", AccountsURI + "/100%25"},
	}
	for _, tt := range tests {
		if got := accountURI(tt.name); got != tt.uri {
			t.Errorf("accountURI(%q) = %q, want %q", tt.name, got, tt.uri)
		}
		r := httptest.NewRequest(http.MethodPatch, tt.uri, nil)
		if !s.changingOwnPassword(r, Principal{Account: Account{UserName: tt.name}}) {
			t.Errorf("%q cannot change its own password at %s", tt.name, tt.uri)
		}
		if s.changingOwnPassword(r, Principal{Account: Account{UserName: "other"}}) {
			t.Errorf("another account can change %s", tt.uri)
		}
	}
}

// TestForcedChangeOfAdministrator has an Administrator who must change the
// password: the privileges of the role must not be a way around it.
func TestForcedChangeOfAdministrator(t *testing.T) {
	const given = "set by someone else"
	setup := func(t *testing.T) *testService {
		ts := newTestService(t)
		ts.acc().RequireChange = true
		if w, _ := ts.do("PATCH", AccountsURI+"/admin", "admin", `{"Password":"the admin's own one"}`); w.Code != http.StatusOK {
			t.Fatalf("setup: status %d", w.Code)
		}
		w, _ := ts.do("POST", AccountsURI, "admin:the admin's own one", `{"UserName":"second","Password":"`+given+`","RoleId":"Administrator"}`)
		if w.Code != http.StatusCreated {
			t.Fatalf("setup: status %d %s", w.Code, w.Body)
		}
		return ts
	}
	own := AccountsURI + "/second"
	action := own + "/Actions/ManagerAccount.ChangePassword"
	for _, tt := range []struct {
		name, method, uri, body string
		want                    int
		messageID               string
	}{
		{"clear the flag", "PATCH", own, `{"PasswordChangeRequired":false}`, 403, "Base.1.0.PasswordChangeRequired"},
		{"unlock itself", "PATCH", own, `{"Locked":false}`, 403, "Base.1.0.PasswordChangeRequired"},
		{"clear the flag with a password", "PATCH", own, `{"Password":"a new long password","PasswordChangeRequired":false}`, 403, "Base.1.0.PasswordChangeRequired"},
		{"the same password", "PATCH", own, `{"Password":"` + given + `"}`, 400, "Base.1.0.PropertyValueFormatError"},
		{"the same password by the action", "POST", action, `{"NewPassword":"` + given + `","SessionAccountPassword":"` + given + `"}`, 400, "Base.1.0.PropertyValueFormatError"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ts := setup(t)
			w, m := ts.do(tt.method, tt.uri, "second:"+given, tt.body)
			e, _ := m["error"].(map[string]any)
			if w.Code != tt.want || e["code"] != tt.messageID {
				t.Errorf("status %d, error %v, want %d %s", w.Code, e["code"], tt.want, tt.messageID)
			}
			if acc, _ := ts.s.Accounts().Get("second"); !acc.PasswordChangeRequired {
				t.Error("the flag is gone")
			}
			if w, _ := ts.do("GET", AccountsURI, "second:"+given, ""); w.Code != http.StatusForbidden {
				t.Errorf("GET Accounts with the old password: status %d, want 403", w.Code)
			}
		})
	}
	t.Run("another password", func(t *testing.T) {
		ts := setup(t)
		if w, _ := ts.do("PATCH", own, "second:"+given, `{"Password":"a new long password"}`); w.Code != http.StatusOK {
			t.Fatalf("status %d %s", w.Code, w.Body)
		}
		if w, _ := ts.do("GET", AccountsURI, "second:a new long password", ""); w.Code != http.StatusOK {
			t.Errorf("GET Accounts after the change: status %d", w.Code)
		}
	})
	t.Run("sessions", func(t *testing.T) {
		ts := setup(t)
		other, otherID := ts.login("op", pw)
		token, id := ts.login("second", given)
		if w, _ := ts.do("DELETE", SessionsURI+"/"+otherID, "token:"+token, ""); w.Code != http.StatusForbidden {
			t.Errorf("DELETE of another account's session: status %d, want 403", w.Code)
		}
		if w, _ := ts.do("GET", "/redfish/v1/Chassis", "token:"+other, ""); w.Code != http.StatusOK {
			t.Errorf("the other account's session: status %d, want 200", w.Code)
		}
		if w, _ := ts.do("DELETE", SessionsURI+"/"+id, "token:"+token, ""); w.Code != http.StatusNoContent {
			t.Errorf("DELETE of its own session: status %d, want 204", w.Code)
		}
	})
}

// failingLogin is an AccountStore whose logins fail with err once it is set.
type failingLogin struct {
	*Accounts
	err error
}

func (f *failingLogin) Login(ctx context.Context, name, password string) (Account, error) {
	if f.err != nil {
		return Account{}, f.err
	}
	return f.Accounts.Login(ctx, name, password)
}

// TestLoginErrors checks that only a wrong password is answered as one,
// wherever a request brings a password.
func TestLoginErrors(t *testing.T) {
	throttled := &ThrottledError{RetryAfter: 1500 * time.Millisecond}
	for _, tt := range []struct {
		name          string
		err           error
		login, action int
		retry         string
	}{
		{"wrong password", InvalidLogin(), 401, 400, ""},
		{"throttled", throttled, 401, 503, "2"},
		{"busy", ErrBusy, 503, 503, "1"},
		{"store failure", errors.New("flash read error"), 500, 500, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ts := newTestService(t)
			token, _ := ts.login("op", pw)
			ts.s.accounts = &failingLogin{Accounts: ts.acc(), err: tt.err}
			for _, r := range []struct {
				name, method, uri, auth, body string
				want                          int
			}{
				{"Basic", "GET", "/redfish/v1/Chassis", "op", "", tt.login},
				{"session login", "POST", SessionsURI, "", `{"UserName":"op","Password":"` + pw + `"}`, tt.login},
				{"ChangePassword", "POST", AccountsURI + "/op/Actions/ManagerAccount.ChangePassword", "token:" + token,
					`{"NewPassword":"a new long password","SessionAccountPassword":"` + pw + `"}`, tt.action},
			} {
				w, _ := ts.do(r.method, r.uri, r.auth, r.body)
				if w.Code != r.want || w.Header().Get("Retry-After") != tt.retry {
					t.Errorf("%s: status %d, Retry-After %q, want %d, %q", r.name, w.Code, w.Header().Get("Retry-After"), r.want, tt.retry)
				}
				if strings.Contains(w.Body.String(), "flash") {
					t.Errorf("%s: the answer shows the error of the store: %s", r.name, w.Body)
				}
			}
		})
	}
}

// throttling is an AccountStore that refuses every login as throttled.
type throttling struct{ *Accounts }

func (throttling) Login(context.Context, string, string) (Account, error) {
	return Account{}, &ThrottledError{RetryAfter: 1500 * time.Millisecond}
}

func TestThrottledLogin(t *testing.T) {
	a, _ := newAccounts(t, &Memory{})
	if err := a.Create("admin", pw, Administrator); err != nil {
		t.Fatal(err)
	}
	s := New(throttling{a})
	mux := http.NewServeMux()
	s.Register(mux)
	h := s.Handler(mux)

	r := httptest.NewRequest(http.MethodGet, "/redfish/v1/AccountService", nil)
	r.SetBasicAuth("admin", pw)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized || w.Header().Get("Retry-After") != "2" {
		t.Errorf("status %d, Retry-After %q, want 401 and 2", w.Code, w.Header().Get("Retry-After"))
	}
}
