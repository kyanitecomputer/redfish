// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package auth

import (
	"context"
	"net/http"
	"time"

	"src.kyanite.computer/redfish/gen"
	"src.kyanite.computer/redfish/odata"
	"src.kyanite.computer/redfish/server"
)

// Session is an open session as a SessionStore returns it.
type Session struct {
	// ID is the last segment of the URI of the session: letters, digits, '-'
	// and '_' only, and never used again for another session.
	ID       string
	UserName string
	// Type is the surface the session was opened on, Redfish when empty.
	Type gen.SessionTypes
	// Origin is the address the login came from.
	Origin  string
	Created time.Time
}

// SessionStore keeps the open sessions of a Service. The service brings one
// of its own; a device where other surfaces have sessions too implements it
// on the store they share, and sets Service.Sessions.
//
// A session ends when it was not used for the SessionTimeout of the policy,
// and when its account is deleted, disabled or gets another Generation: the
// store has to see to both, as the Service does not tell it.
type SessionStore interface {
	// Open opens a session for acc, as AccountStore.Login just returned it,
	// and returns it with its token for X-Auth-Token. The address of the
	// client is in ctx (see SourceFrom). An error is answered as one of a
	// login: InvalidLogin if the account changed since.
	Open(ctx context.Context, acc Account) (Session, string, error)
	// Authenticate returns the open session with the token and its account as
	// it is now, and counts as a use of the session. A token that another
	// surface gave out must not work.
	Authenticate(ctx context.Context, token string) (Session, Account, bool)
	// Get returns the open session with the ID, and List all of them, the
	// oldest first. Neither is a use of a session.
	Get(id string) (Session, bool)
	List() []Session
	// End ends the session with the ID for the Principal of ctx, whom the
	// Service has authorized, and reports whether it was open.
	End(ctx context.Context, id string) bool
	// KeepThrough runs change, which gives the account of p a new password in
	// a request of the session of p, and returns its error. The session of p
	// outlasts the change; the others of the account end. change returns the
	// account before and after it. A store that learns from its accounts which
	// session made a change has only to run change.
	KeepThrough(ctx context.Context, p Principal, change func() (before, after Account, err error)) error
}

// store returns the sessions of the service.
func (s *Service) store() SessionStore {
	if s.Sessions != nil {
		return s.Sessions
	}
	return ownStore{s}
}

// ownStore is the SessionStore a Service has when none is set.
type ownStore struct{ s *Service }

func (sess session) export() Session {
	return Session{ID: sess.id, UserName: sess.user, Type: gen.SessionTypesRedfish, Origin: sess.origin, Created: sess.created}
}

func (o ownStore) timeout() time.Duration { return o.s.accounts.Policy().SessionTimeout }

func (o ownStore) Open(ctx context.Context, acc Account) (Session, string, error) {
	limit := o.s.MaxSessions
	if limit == 0 {
		limit = DefaultMaxSessions
	}
	sess, token, ok := o.s.sessions.create(acc, SourceFrom(ctx), o.s.now(), o.timeout(), limit, o.s.current)
	if !ok {
		return Session{}, "", &server.Error{
			Status:    http.StatusServiceUnavailable,
			MessageID: odata.MsgCreateLimitReachedForResource,
			Message:   "The create operation failed because the resource has reached the limit of possible resources.",
		}
	}
	return sess.export(), token, nil
}

// Authenticate refuses a session that does not match its account but leaves
// it to expire: the session that changed its own password moves to the new
// generation only just after the change.
func (o ownStore) Authenticate(_ context.Context, token string) (Session, Account, bool) {
	now := o.s.now()
	sess, ok := o.s.sessions.lookup(token, now, o.timeout())
	if !ok {
		return Session{}, Account{}, false
	}
	// A session ends with its account, password and enabled state, not with
	// a lockout: failed logins of someone else must not end it.
	acc, ok := o.s.accounts.Get(sess.user)
	if !ok || !acc.Enabled || acc.Generation != sess.gen {
		return Session{}, Account{}, false
	}
	o.s.sessions.touch(sess.id, now)
	return sess.export(), acc, true
}

func (o ownStore) Get(id string) (Session, bool) {
	sess, ok := o.s.sessions.get(id, o.s.now(), o.timeout())
	return sess.export(), ok && o.s.current(sess.user, sess.gen)
}

func (o ownStore) List() []Session {
	list := o.s.sessions.list(o.s.now(), o.timeout())
	out := make([]Session, 0, len(list))
	for _, sess := range list {
		if o.s.current(sess.user, sess.gen) {
			out = append(out, sess.export())
		}
	}
	return out
}

func (o ownStore) End(_ context.Context, id string) bool { return o.s.sessions.remove(id) }

// KeepThrough keeps the session from being dropped as ended until it has the
// new generation of the account.
func (o ownStore) KeepThrough(_ context.Context, p Principal, change func() (before, after Account, err error)) error {
	defer o.s.sessions.hold(p.SessionID)()
	before, after, err := change()
	if err != nil {
		return err
	}
	o.s.keepOwnSession(before.Generation, after, p)
	return nil
}
