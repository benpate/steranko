package hash

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestPlaintext_ID pins the plugin's identifier
func TestPlaintext_ID(t *testing.T) {
	require.Equal(t, "Plaintext", Plaintext{}.ID())
}

// TestPlaintext_HashPassword pins that Plaintext stores every password exactly as given
func TestPlaintext_HashPassword(t *testing.T) {

	// check confirms that one password is returned unchanged
	check := func(password string) {
		t.Helper()
		hashedValue, err := Plaintext{}.HashPassword(password)
		require.NoError(t, err)
		require.Equal(t, password, hashedValue)
	}

	// https://www.xkcd.com/936/
	check("trombone")
	check("Tr0ub4dor&3")
	check("correcthorsebatterystaple")
	check("")
	check(" ")
	check("\x00")
	check("\xff\xfe")
	check("日本語のテキスト")
	check(strings.Repeat("a", 1<<16))
}

// TestPlaintext_CompareHashedPassword pins the HashResult for every class of stored value and password
func TestPlaintext_CompareHashedPassword(t *testing.T) {

	// check confirms the HashResult of one comparison
	check := func(name string, ciphertext string, plaintext string, expected HashResult) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			require.Equal(t, expected, Plaintext{}.CompareHashedPassword(ciphertext, plaintext))
		})
	}

	// Equal values match, and are always flagged for re-hashing
	check("equal", "trombone", "trombone", HashResultMatchRehash)
	check("equal with spaces", "we hold these truths", "we hold these truths", HashResultMatchRehash)
	check("equal single space", " ", " ", HashResultMatchRehash)
	check("equal NUL byte", "\x00", "\x00", HashResultMatchRehash)
	check("equal invalid UTF-8", "\xff\xfe", "\xff\xfe", HashResultMatchRehash)
	check("equal multi-byte", "日本語", "日本語", HashResultMatchRehash)
	check("equal and very long", strings.Repeat("a", 1<<16), strings.Repeat("a", 1<<16), HashResultMatchRehash)

	// A value Plaintext cannot match is one it does not recognize, so later hashers still get a turn
	check("different", "trombone", "literally anything else", HashResultUnrecognized)
	check("prefix of the stored value", "trombone", "trom", HashResultUnrecognized)
	check("stored value is a prefix", "trom", "trombone", HashResultUnrecognized)
	check("case differs", "Trombone", "trombone", HashResultUnrecognized)
	check("trailing space", "trombone", "trombone ", HashResultUnrecognized)
	check("trailing NUL", "trombone", "trombone\x00", HashResultUnrecognized)
	check("long values differ in the last byte", strings.Repeat("a", 1<<16), strings.Repeat("a", 1<<16-1)+"b", HashResultUnrecognized)

	// RULE: An empty value on either side matches nothing, and stops the chain
	check("nothing stored", "", "trombone", HashResultMismatch)
	check("empty password", "trombone", "", HashResultMismatch)
	check("both empty", "", "", HashResultMismatch)
	check("nothing stored, password is a space", "", " ", HashResultMismatch)
	check("nothing stored, password is NUL", "", "\x00", HashResultMismatch)
}

// TestPlaintext_MatchesABCryptValueTypedAsItself pins why Plaintext must come after BCrypt in a
// chain: on its own, it cannot tell a stored bcrypt hash from a stored password.
func TestPlaintext_MatchesABCryptValueTypedAsItself(t *testing.T) {

	stored, err := BCrypt(4).HashPassword("correct horse")
	require.NoError(t, err)

	require.Equal(t, HashResultMatchRehash, Plaintext{}.CompareHashedPassword(stored, stored))
	require.Equal(t, HashResultUnrecognized, Plaintext{}.CompareHashedPassword(stored, "correct horse"))
}
