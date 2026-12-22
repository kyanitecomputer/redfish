// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package auth

import (
	"context"
	"net/http"
	"time"

	"src.kyanite.computer/redfish/odata"
	"src.kyanite.computer/redfish/server"
)

// AccountStore is the account database a Service works on. Accounts, in
// memory or in a file, is the one the package brings. A device that has other
// surfaces with users, such as a web UI or SSH, keeps its accounts in a store
// of its own that they all share, and implements AccountStore on it.
//
// The Service has done the authorization of a request when it calls a
// store, but a store may check again: the request that makes a change is
// the Principal of its context (see PrincipalFrom), which holds the account
// as it was when the request was authenticated, and SourceFrom tells where it
// came from. A call with no Principal is the device itself, not a request.
//
// Errors that stand for a failed request are *server.Error with the status
// and message id of the Redfish error; the constructors InvalidValue,
// SamePassword, InvalidRole, NoSuchAccount, AccountExists, LastAdministrator,
// AccountLimit, Forbidden and Superseded make them. Only InvalidLogin and a
// *ThrottledError say that a login failed. Any other error is a failure of the
// store, which the Service answers with 500: a store that cannot be read must
// not look like a wrong password.
type AccountStore interface {
	// Policy returns the settings of the account and session services.
	Policy() Policy
	// ChangePolicy changes the policy with fn, which gets the current one, all
	// in one step so that concurrent changes of different settings do not
	// undo each other. fn runs with the store locked and must not call it.
	// Turning lockout off unlocks every user name.
	ChangePolicy(ctx context.Context, fn func(*Policy)) error
	// List returns the accounts in the order they were created.
	List() []Account
	// Get returns the account named name.
	Get(name string) (Account, bool)
	// Locked reports whether failed logins have locked the user name.
	Locked(name string) bool
	// Login checks the password of the account named name and returns the
	// account. It fails with an error that does not tell whether the name
	// exists, with a *ThrottledError while failed logins make it wait, and with
	// ErrBusy when too many logins wait. The source of the request is in ctx.
	Login(ctx context.Context, name, password string) (Account, error)
	// CreateAccount adds an account.
	CreateAccount(ctx context.Context, req NewAccount) error
	// ChangeAccount changes the account named name, all of what is set in
	// req or none. It returns the account as it was and as it is. The last
	// enabled Administrator stays one.
	//
	// While PasswordChangeRequired is set, only another password ends it for
	// the account itself, that is when it is the Principal: SamePassword
	// refuses the one it has, and the flag alone cannot be cleared. No other
	// change compares the passwords.
	ChangeAccount(ctx context.Context, name string, req AccountChange) (before, after Account, err error)
	// DeleteAccount removes the account named name, unless it is the last
	// enabled Administrator.
	DeleteAccount(ctx context.Context, name string) error
}

// NewAccount describes an account to create.
type NewAccount struct {
	UserName string
	Password string
	RoleID   string
	// Disabled creates the account disabled.
	Disabled bool
	// PasswordChangeRequired sets the flag of the account; when nil a store
	// sets it as its own rule says, such as for a password that someone other
	// than the owner chose.
	PasswordChangeRequired *bool
}

// AccountChange describes a change of an account: what is not nil or false.
type AccountChange struct {
	RoleID  *string
	Enabled *bool
	// Password is the new password of the account, which the service has
	// checked as far as it can: the store checks it against its policy.
	Password *string
	// PasswordChangeRequired sets the flag; when nil, a new Password sets it
	// as the rule of the store says.
	PasswordChangeRequired *bool
	// Unlock forgets the failed logins with the user name, and ends its
	// lockout.
	Unlock bool
}

// ThrottledError is the error of a login refused without being checked, as
// failed ones came before: the service answers it as any failed login, with a
// Retry-After header.
type ThrottledError struct {
	// RetryAfter is how long to wait before the next try is checked.
	RetryAfter time.Duration
}

// Error implements error.
func (e *ThrottledError) Error() string {
	return "auth: too many failed logins, retry later"
}

type sourceKey struct{}

// WithSource returns a context that SourceFrom gives source for, the address
// a request came from. Service.Handler adds it to every request.
func WithSource(ctx context.Context, source string) context.Context {
	return context.WithValue(ctx, sourceKey{}, source)
}

// SourceFrom returns the address that the request of ctx came from, "" if
// there is none.
func SourceFrom(ctx context.Context) string {
	s, _ := ctx.Value(sourceKey{}).(string)
	return s
}

// InvalidValue returns the error of a value that is not acceptable: 400
// PropertyValueFormatError with msg.
func InvalidValue(msg string) error { return badProperty(msg) }

// SamePassword returns the error of an owner who must change the password and
// sent the one the account has.
func SamePassword() error {
	return badProperty("The password must be changed: the new one is the one the account has.")
}

// InvalidRole returns the error of a role that is not one of the three.
func InvalidRole(role string) error { return badRole(role) }

// NoSuchAccount returns the error of an account that does not exist.
func NoSuchAccount(name string) error { return errNoAccount(name) }

// AccountExists returns the error of an account created twice.
func AccountExists(name string) error { return errExists(name) }

// LastAdministrator returns the error of deleting, or of disabling or
// demoting, the last enabled Administrator.
func LastAdministrator(deleting bool) error {
	if deleting {
		return &server.Error{
			Status:    http.StatusBadRequest,
			MessageID: odata.MsgResourceCannotBeDeleted,
			Message:   "The last enabled Administrator account cannot be deleted.",
		}
	}
	return &server.Error{
		Status:    http.StatusBadRequest,
		MessageID: odata.MsgGeneralError,
		Message:   "The last enabled Administrator account cannot be disabled or given another role.",
	}
}

// AccountLimit returns the error of creating more accounts than the store
// holds, with msg.
func AccountLimit(msg string) error {
	return &server.Error{Status: http.StatusBadRequest, MessageID: odata.MsgCreateLimitReachedForResource, Message: msg}
}

// Forbidden returns the error of a change that the account that asks for it
// may not make: 403.
func Forbidden(msg string) error {
	return &server.Error{Status: http.StatusForbidden, MessageID: odata.MsgInsufficientPrivilege, Message: msg}
}

// Superseded returns the error of a change made with an account that no
// longer holds as it was authenticated: it was deleted, or got another
// generation. Nothing was changed.
func Superseded() error { return errSuperseded }

// InvalidLogin returns the error of a failed login that is not to say why.
func InvalidLogin() error { return errLogin }
