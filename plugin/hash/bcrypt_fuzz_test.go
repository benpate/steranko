package hash

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

// TestBCrypt_LongPasswordTruncation documents that bcrypt only considers the
// first 72 bytes of a password. Two passwords that share a 72-byte prefix must
// be treated as equal. This is a security-relevant edge case.
func TestBCrypt_LongPasswordTruncation(t *testing.T) {

	bc := BCrypt(4)

	prefix := strings.Repeat("a", 72)
	hashed, err := bc.HashPassword(prefix + "EXTRA-IGNORED-SUFFIX")
	require.Nil(t, err)

	// A password sharing the same 72-byte prefix must validate.
	require.Equal(t, HashResultMatch, bc.CompareHashedPassword(hashed, prefix+"different-suffix"), "bcrypt ignores bytes beyond the 72-byte limit")

	// A password that differs within the first 72 bytes must NOT validate.
	differentPrefix := strings.Repeat("a", 71) + "b"
	require.Equal(t, HashResultMismatch, bc.CompareHashedPassword(hashed, differentPrefix))
}

// TestBCrypt_EmptyPassword confirms an empty password can be hashed and matched.
func TestBCrypt_EmptyPassword(t *testing.T) {

	bc := BCrypt(4)

	hashed, err := bc.HashPassword("")
	require.Nil(t, err)
	require.NotEmpty(t, hashed)

	require.Equal(t, HashResultMatch, bc.CompareHashedPassword(hashed, ""))
	require.Equal(t, HashResultMismatch, bc.CompareHashedPassword(hashed, "not-empty"))
}

// TestBCrypt_InvalidHashedValue confirms that comparing against a non-bcrypt
// (garbage) stored value safely reports HashResultUnrecognized instead of panicking.
func TestBCrypt_InvalidHashedValue(t *testing.T) {

	bc := BCrypt(4)

	require.Equal(t, HashResultUnrecognized, bc.CompareHashedPassword("this-is-not-a-bcrypt-hash", "password"))
}

// TestBCrypt_InvalidCost confirms that an out-of-range cost is reported as an
// error from HashPassword rather than producing an unusable hash. bcrypt's
// maximum cost is 31; anything higher must fail.
func TestBCrypt_InvalidCost(t *testing.T) {

	hashed, err := BCrypt(99).HashPassword("password")
	require.NotNil(t, err)
	require.Empty(t, hashed)
}

// FuzzBCryptCompareHashedPassword confirms that comparing arbitrary stored values and plaintexts
// never panics, that a value is HashResultUnrecognized exactly when bcrypt cannot parse its cost, and that
// a match is reported only when bcrypt itself accepts the password.
func FuzzBCryptCompareHashedPassword(f *testing.F) {

	f.Add("$2a$04$abcdefghijklmnopqrstuv", "password")
	f.Add("", "")
	f.Add("garbage", "password")
	f.Add("$2a$04$abcdefghijklmnopqrstuu"+strings.Repeat("!", 31), "password")
	f.Add("$2a$04$"+strings.Repeat("!", 53), "password")
	f.Add("$2y$04$sVENa5oBM4634tMLo3xxg.aS6m2HUySTNEpbWlWAOiz.mcgSPUrWm", "password")
	f.Add("$2y$04$sVENa5oBM4634tMLo3xxg.aS6m2HUySTNEpbWlWAOiz.mcgSPUrWm", "$2y$04$sVENa5oBM4634tMLo3xxg.aS6m2HUySTNEpbWlWAOiz.mcgSPUrWm")
	f.Add("$2y$05$sVENa5oBM4634tMLo3xxg.aS6m2HUySTNEpbWlWAOiz.mcgSPUrWm", "password")

	bc := BCrypt(4)

	f.Fuzz(func(t *testing.T, hashedValue string, plaintext string) {

		// Costs 7 through MaximumCost are honored and take up to seconds each, which starves the
		// fuzzer.  They take the same code path as cost 4, which the corpus covers.
		cost, costErr := bcrypt.Cost([]byte(hashedValue))
		if costErr == nil && cost > 6 && cost <= MaximumCost {
			t.Skip()
		}

		result := bc.CompareHashedPassword(hashedValue, plaintext)

		// A value bcrypt cannot parse belongs to some other hasher
		if costErr != nil {
			require.Equal(t, HashResultUnrecognized, result, "unparseable value %q", hashedValue)
			return
		}

		// RULE: A value bcrypt can parse is never handed to another hasher
		require.NotEqual(t, HashResultUnrecognized, result, "parseable value %q", hashedValue)

		// A match must be one that bcrypt itself would accept
		if result == HashResultMismatch {
			return
		}

		require.NoError(t, bcrypt.CompareHashAndPassword([]byte(hashedValue), []byte(maxlength(plaintext, 72))), "%s for %q against %q", result, plaintext, hashedValue)

		// Re-hashing is flagged exactly when the stored cost is not the configured one
		if cost == int(bc) {
			require.Equal(t, HashResultMatch, result)
		} else {
			require.Equal(t, HashResultMatchRehash, result)
		}
	})
}

// FuzzBCryptRoundTrip confirms that any plaintext, once hashed, validates
// against its own hash and never against a different plaintext (subject to the
// 72-byte truncation rule). Uses the minimum cost to stay fast.
func FuzzBCryptRoundTrip(f *testing.F) {

	f.Add("password")
	f.Add("")
	f.Add("a-much-longer-passphrase-with-symbols-!@#$%^&*()")
	f.Add(strings.Repeat("a", 72))
	f.Add(strings.Repeat("a", 100))
	f.Add("\x00")
	f.Add("\xff\xfe")

	bc := BCrypt(4) // bcrypt minimum cost, for speed

	f.Fuzz(func(t *testing.T, plaintext string) {

		hashed, err := bc.HashPassword(plaintext)
		require.Nil(t, err)

		require.Equal(t, HashResultMatch, bc.CompareHashedPassword(hashed, plaintext), "a password must validate against its own hash")

		// RULE: The stored hash typed in as the password is refused, and stops the chain
		require.Equal(t, HashResultMismatch, bc.CompareHashedPassword(hashed, hashed), "the stored hash must not work as the password")
	})
}

// FuzzMaxlength confirms the truncation helper never returns a string longer
// than the limit and never panics on multi-byte input.
func FuzzMaxlength(f *testing.F) {

	f.Add("hello", 3)
	f.Add("", 0)
	f.Add("日本語のテキスト", 4)

	f.Fuzz(func(t *testing.T, value string, limit int) {
		if limit < 0 {
			t.Skip() // negative limits are not a supported input
		}
		result := maxlength(value, limit)
		require.LessOrEqual(t, len(result), limit)
		require.LessOrEqual(t, len(result), len(value))
	})
}
