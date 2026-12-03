package steranko

import (
	"strings"
	"testing"

	"github.com/benpate/derp"
	"github.com/benpate/steranko/plugin/hash"
	"github.com/stretchr/testify/require"
)

// FuzzAuthenticate confirms that authenticate admits a signin only when the account exists and
// its stored value matches a non-empty password, and that it refuses "" before any lookup.
func FuzzAuthenticate(f *testing.F) {

	f.Add("michael@jackson.com", "hee-hee", "hee-hee", true)
	f.Add("michael@jackson.com", "hee-hee", "hoo-hoo", true)
	f.Add("michael@jackson.com", "hee-hee", "", true)
	f.Add("blank@example.com", "", "", true)
	f.Add("blank@example.com", "", " ", true)
	f.Add("nobody@nowhere.com", "", "", false)
	f.Add("nobody@nowhere.com", "", "steranko-decoy-password", false)
	f.Add("", "", "", true)
	f.Add("", "", "x", false)
	f.Add(" ", " ", " ", true)
	f.Add("\x00", "\x00", "\x00", true)
	f.Add("\xff\xfe", "\xff", "\xff", true)

	f.Fuzz(func(t *testing.T, username string, storedHash string, password string, exists bool) {

		// Plaintext is the chain where an empty stored value matches an empty password
		accounts := map[string]string{}
		if exists {
			accounts[username] = storedHash
		}

		s, spy := newAccountsSteranko(accounts, hash.Plaintext{})
		user := s.userService.New()

		err := s.authenticate(username, password, user)

		// RULE: An empty password is refused before the user store is consulted
		if password == "" {
			require.True(t, derp.IsUnauthorized(err), "empty password: got code %d", derp.ErrorCode(err))
			require.Equal(t, "Password is required", derp.Message(err))
			require.Zero(t, spy.loads, "empty password must not load the account")
			require.Zero(t, spy.saves, "empty password must not save the account")
			require.Empty(t, user.GetUsername(), "empty password must not populate the User")
			return
		}

		// A non-empty password is judged by the store and the hashers, never by the guard
		require.NotEqual(t, "Password is required", derp.Message(err), "non-empty password %q tripped the guard", password)
		require.Equal(t, 1, spy.loads, "a non-empty password loads the account exactly once")

		// Admit exactly when the account exists and stores this password
		if exists && (storedHash == password) {
			require.NoError(t, err)
			require.Equal(t, username, user.GetUsername())
		} else {
			require.True(t, derp.IsUnauthorized(err), "rejected signin: got code %d", derp.ErrorCode(err))
		}

		// Plaintext re-hashes a password to itself, so no stored value ever changes
		if exists {
			require.Equal(t, map[string]string{username: storedHash}, accounts)
		} else {
			require.Empty(t, accounts, "a missing account must never be created")
		}
	})
}

// FuzzAuthenticate_StoredHashIsNotAPassword confirms, for any password, that signing in with its
// stored bcrypt hash is refused and saves nothing, while the password itself still signs in.
func FuzzAuthenticate_StoredHashIsNotAPassword(f *testing.F) {

	f.Add("correct horse")
	f.Add("x")
	f.Add(" ")
	f.Add("\x00")
	f.Add("\xff\xfe")
	f.Add("pässwörd-ünïcödé")
	f.Add(strings.Repeat("a", 72))
	f.Add(strings.Repeat("a", 100))
	f.Add("$2a$04$")

	f.Fuzz(func(t *testing.T, password string) {

		// An empty password never reaches the hashers, which FuzzAuthenticate covers
		if password == "" {
			t.Skip()
		}

		stored, err := hash.BCrypt(4).HashPassword(password)
		require.NoError(t, err)

		accounts := map[string]string{"alice@example.com": stored}
		s, spy := newAccountsSteranko(accounts, hash.BCrypt(4), hash.Plaintext{})

		// RULE: The stored hash is not the password
		err = s.authenticate("alice@example.com", stored, s.userService.New())
		require.True(t, derp.IsUnauthorized(err), "the stored hash of %q signed in: got code %d", password, derp.ErrorCode(err))
		require.Zero(t, spy.saves, "a refused signin must not replace the password")
		require.Equal(t, stored, accounts["alice@example.com"])

		// The owner still signs in, and a hash at the configured cost is not re-saved
		require.NoError(t, s.authenticate("alice@example.com", password, s.userService.New()))
		require.Zero(t, spy.saves)
	})
}
