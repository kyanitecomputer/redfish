// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package authtest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"src.kyanite.computer/redfish/auth"
)

// RunSessions runs the tests of what a Service and its auth.SessionStore do
// together, as a client sees it. newService returns a service on an empty
// account store that Run accepts, each test with a new one.
func RunSessions(t *testing.T, newService func(t *testing.T) *auth.Service) {
	for _, c := range []struct {
		name string
		run  func(*client)
	}{
		{"login and logout", testLogout},
		{"end by an administrator", testEndOther},
		{"many logins", testManyLogins},
		{"account changes", testAccountEnds},
		{"own password", testOwnPassword},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newService(t)
			mustCreate(t, s.Accounts(), "admin", PW1, auth.Administrator)
			mustCreate(t, s.Accounts(), "op", PW2, auth.Operator)
			mux := http.NewServeMux()
			s.Register(mux)
			mux.HandleFunc("POST "+operate, func(http.ResponseWriter, *http.Request) {})
			c.run(&client{T: t, h: s.Handler(mux)})
		})
	}
}

// operate is a URI that an Operator may POST to and a ReadOnly account may not.
const operate = "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset"

// client sends requests to a service.
type client struct {
	*testing.T
	h http.Handler
}

func (c *client) do(method, uri, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, uri, strings.NewReader(body))
	if token != "" {
		r.Header.Set("X-Auth-Token", token)
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	return w
}

// must sends a request that has to succeed.
func (c *client) must(method, uri, token, body string) *httptest.ResponseRecorder {
	c.Helper()
	w := c.do(method, uri, token, body)
	if w.Code/100 != 2 {
		c.Fatalf("%s %s: status %d, %s", method, uri, w.Code, w.Body)
	}
	return w
}

// login returns the token and the URI of a new session.
func (c *client) login(user, password string) (token, uri string) {
	c.Helper()
	w := c.must("POST", auth.SessionsURI, "", `{"UserName":"`+user+`","Password":"`+password+`"}`)
	return w.Header().Get("X-Auth-Token"), w.Header().Get("Location")
}

// want checks whether the session with the token is open.
func (c *client) want(what, token string, open bool) {
	c.Helper()
	code := http.StatusUnauthorized
	if open {
		code = http.StatusOK
	}
	if w := c.do("GET", auth.SessionServiceURI, token, ""); w.Code != code {
		c.Errorf("%s: status %d, want %d", what, w.Code, code)
	}
}

// list returns the URIs of the sessions that token may see.
func (c *client) list(token string) []string {
	c.Helper()
	var col struct {
		Members []struct {
			ID string `json:"@odata.id"`
		}
	}
	if err := json.Unmarshal(c.must("GET", auth.SessionsURI, token, "").Body.Bytes(), &col); err != nil {
		c.Fatal(err)
	}
	var out []string
	for _, m := range col.Members {
		out = append(out, m.ID)
	}
	return out
}

func testLogout(c *client) {
	a, uriA := c.login("op", PW2)
	b, uriB := c.login("op", PW2)
	if a == "" || b == "" || a == b || uriA == uriB {
		c.Fatalf("logins gave the tokens %q and %q, and %s and %s", a, b, uriA, uriB)
	}
	var res struct {
		ID                                           string `json:"Id"`
		UserName, SessionType, ClientOriginIPAddress string
	}
	if err := json.Unmarshal(c.must("GET", uriA, a, "").Body.Bytes(), &res); err != nil {
		c.Fatal(err)
	}
	if !strings.HasSuffix(uriA, "/"+res.ID) || res.UserName != "op" || res.SessionType != "Redfish" || res.ClientOriginIPAddress != "192.0.2.1" {
		c.Errorf("GET %s = %+v", uriA, res)
	}
	if got := c.list(a); !slices.Equal(got, []string{uriA, uriB}) {
		c.Errorf("sessions = %v, want the two, the oldest first", got)
	}
	for _, bad := range []string{a[1:], a + "0", res.ID, strings.Repeat("0", len(a))} {
		c.want("token "+bad, bad, false)
	}
	c.must("DELETE", uriA, a, "")
	c.want("after the logout", a, false)
	c.want("the other session", b, true)
	if w := c.do("DELETE", uriA, b, ""); w.Code/100 == 2 {
		c.Error("a session ended twice")
	}
}

func testEndOther(c *client) {
	admin, uriAdmin := c.login("admin", PW1)
	op, uriOp := c.login("op", PW2)
	if w := c.do("DELETE", uriAdmin, op, ""); w.Code != http.StatusForbidden {
		c.Errorf("an operator ends the session of the administrator: status %d", w.Code)
	}
	if got := c.list(op); !slices.Equal(got, []string{uriOp}) {
		c.Errorf("the operator sees the sessions %v", got)
	}
	c.must("DELETE", uriOp, admin, "")
	c.want("ended by the administrator", op, false)
	c.want("the administrator", admin, true)
}

// testManyLogins logs one account in without end: it does not lock out
// itself or others.
func testManyLogins(c *client) {
	admin, _ := c.login("admin", PW1)
	var last string
	for range 40 {
		last, _ = c.login("op", PW2)
	}
	c.want("the last session", last, true)
	c.want("the session of another account", admin, true)
}

func testAccountEnds(c *client) {
	admin, _ := c.login("admin", PW1)
	uri := auth.AccountsURI + "/op"
	for _, body := range []string{`{"Password":"` + PW3 + `"}`, `{"Enabled":false}`} {
		c.must("PATCH", uri, admin, `{"Password":"`+PW2+`","RoleId":"Operator","Enabled":true,"PasswordChangeRequired":false}`)
		a, _ := c.login("op", PW2)
		b, uriB := c.login("op", PW2)
		c.must("PATCH", uri, admin, body)
		if slices.Contains(c.list(admin), uriB) || c.do("GET", uriB, admin, "").Code != http.StatusNotFound {
			c.Errorf("after %s an ended session is listed", body)
		}
		c.want("after "+body, a, false)
		c.want("after "+body, b, false)
		c.must("PATCH", uri, admin, `{"Enabled":true}`)
		c.want("enabled after "+body, a, false)
	}
	c.must("PATCH", uri, admin, `{"Password":"`+PW2+`","PasswordChangeRequired":false}`)
	// A store may end the sessions with the role, or let them go on with the
	// new one.
	op, _ := c.login("op", PW2)
	c.must("POST", operate, op, "{}")
	c.must("PATCH", uri, admin, `{"RoleId":"ReadOnly"}`)
	if w := c.do("POST", operate, op, "{}"); w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
		c.Errorf("a session of a former operator acts as one: status %d", w.Code)
	}
	op, uriOp := c.login("op", PW2)
	c.must("DELETE", uri, admin, "")
	c.want("the account was deleted", op, false)
	if slices.Contains(c.list(admin), uriOp) {
		c.Error("a session of a deleted account is listed")
	}
	c.want("the administrator", admin, true)
}

func testOwnPassword(c *client) {
	uri := auth.AccountsURI + "/op"
	own, _ := c.login("op", PW2)
	for _, req := range []struct{ method, uri, body, password string }{
		{"PATCH", uri, `{"Password":"` + PW3 + `"}`, PW2},
		{"POST", uri + "/Actions/ManagerAccount.ChangePassword", `{"NewPassword":"` + PW2 + `","SessionAccountPassword":"` + PW3 + `"}`, PW3},
	} {
		other, _ := c.login("op", req.password)
		if w := c.do(req.method, req.uri, own, `{"Password":"short","NewPassword":"short","SessionAccountPassword":"`+req.password+`"}`); w.Code != http.StatusBadRequest {
			c.Errorf("%s of a bad password: status %d", req.method, w.Code)
		}
		c.want("own session after a refused "+req.method, own, true)
		c.want("other session after a refused "+req.method, other, true)
		c.must(req.method, req.uri, own, req.body)
		c.want("own session after "+req.method, own, true)
		c.want("other session after "+req.method, other, false)
	}
}
