// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package auth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"src.kyanite.computer/redfish/auth"
	"src.kyanite.computer/redfish/auth/authtest"
	"src.kyanite.computer/redfish/gen"
)

func TestOwnSessions(t *testing.T) {
	authtest.RunSessions(t, func(t *testing.T) *auth.Service { return auth.New(newStore(t)) })
}

// oneSession is a SessionStore with one session, of the web UI.
type oneSession struct {
	auth.Session
	acc  auth.Account
	open error
	log  []string
}

func (o *oneSession) Open(ctx context.Context, acc auth.Account) (auth.Session, string, error) {
	o.log = append(o.log, "open for "+acc.UserName+" from "+auth.SourceFrom(ctx))
	return o.Session, "token", o.open
}

func (o *oneSession) Authenticate(_ context.Context, token string) (auth.Session, auth.Account, bool) {
	return o.Session, o.acc, token == "token"
}
func (o *oneSession) Get(id string) (auth.Session, bool) { return o.Session, id == o.ID }
func (o *oneSession) List() []auth.Session               { return []auth.Session{o.Session} }
func (o *oneSession) End(ctx context.Context, id string) bool {
	p, _ := auth.PrincipalFrom(ctx)
	o.log = append(o.log, "end "+id+" by "+p.Account.UserName+" in "+p.SessionID)
	return true
}

func (o *oneSession) KeepThrough(_ context.Context, p auth.Principal, change func() (before, after auth.Account, err error)) error {
	before, after, err := change()
	if before.Generation == after.Generation {
		o.log = append(o.log, "nothing changed")
	}
	o.log = append(o.log, "keep "+p.SessionID)
	return err
}

func TestSessionsOfOthers(t *testing.T) {
	a := newStore(t)
	if err := a.CreateAccount(context.Background(), auth.NewAccount{UserName: "admin", Password: authtest.PW1, RoleID: auth.Administrator}); err != nil {
		t.Fatal(err)
	}
	if err := a.CreateAccount(context.Background(), auth.NewAccount{UserName: "op", Password: authtest.PW1, RoleID: auth.Operator}); err != nil {
		t.Fatal(err)
	}
	acc, _ := a.Get("admin")
	o := &oneSession{ID: "s1", UserName: "admin", Type: gen.SessionTypesWebUI, Origin: "10.0.0.1", Created: time.Unix(1e9, 0), acc: acc}
	s := auth.New(a)
	s.Sessions = o
	mux := http.NewServeMux()
	s.Register(mux)
	h := s.Handler(mux)
	do := func(method, uri, body string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, uri, strings.NewReader(body))
		r.Header.Set("X-Auth-Token", "token")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s %s: status %d, want %d", method, uri, w.Code, want)
		}
		return w.Body.String()
	}
	uri := auth.SessionsURI + "/s1"
	if b := do("GET", uri, "", 200); !strings.Contains(b, `"SessionType":"WebUI"`) || !strings.Contains(b, `"ClientOriginIPAddress":"10.0.0.1"`) {
		t.Errorf("GET %s = %s", uri, b)
	}
	if b := do("GET", auth.SessionsURI, "", 200); !strings.Contains(b, uri) {
		t.Errorf("sessions = %s", b)
	}
	login := `{"UserName":"admin","Password":"` + authtest.PW1 + `"}`
	do("POST", auth.SessionsURI, login, http.StatusCreated)
	o.open = auth.InvalidLogin()
	do("POST", auth.SessionsURI, login, http.StatusUnauthorized)
	do("DELETE", uri, "", http.StatusNoContent)
	do("PATCH", auth.AccountsURI+"/op", `{"Password":"`+authtest.PW2+`"}`, 200)
	do("PATCH", auth.AccountsURI+"/admin", `{"PasswordChangeRequired":false}`, 200)
	do("PATCH", auth.AccountsURI+"/admin", `{"Password":"`+authtest.PW2+`"}`, 200)
	want := "open for admin from 192.0.2.1, open for admin from 192.0.2.1, end s1 by admin in s1, keep s1"
	if got := strings.Join(o.log, ", "); got != want {
		t.Errorf("calls = %s\nwant %s", got, want)
	}
}
