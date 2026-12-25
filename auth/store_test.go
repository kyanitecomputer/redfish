// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package auth_test

import (
	"errors"
	"testing"

	"src.kyanite.computer/redfish/auth"
	"src.kyanite.computer/redfish/auth/authtest"
)

// newStore returns an empty Accounts that hashes fast.
func newStore(t *testing.T) *auth.Accounts {
	t.Helper()
	a, err := auth.NewAccounts(&auth.Memory{})
	if err != nil {
		t.Fatal(err)
	}
	a.Iterations = 1000
	return a
}

func TestAccountsAreAnAccountStore(t *testing.T) {
	authtest.Run(t, func(t *testing.T) auth.AccountStore { return newStore(t) })
}

// brokenStorage is a Storage that stops saving once it is broken.
type brokenStorage struct {
	auth.Memory
	broken bool
}

func (b *brokenStorage) Save(data []byte) error {
	if b.broken {
		return errors.New("flash write error")
	}
	return b.Memory.Save(data)
}

func TestAccountsStorageFailure(t *testing.T) {
	authtest.RunFailure(t, func(t *testing.T) (auth.AccountStore, func()) {
		st := &brokenStorage{}
		a, err := auth.NewAccounts(st)
		if err != nil {
			t.Fatal(err)
		}
		a.Iterations = 1000
		return a, func() { st.broken = true }
	})
}
