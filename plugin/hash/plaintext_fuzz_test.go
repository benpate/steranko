package hash

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// FuzzPlaintextCompareHashedPassword confirms that Plaintext refuses an empty value on either side,
// matches only equal values, reports every other value as HashResultUnrecognized, and never skips a re-hash.
func FuzzPlaintextCompareHashedPassword(f *testing.F) {

	f.Add("trombone", "trombone")
	f.Add("trombone", "Trombone")
	f.Add("trombone", "trom")
	f.Add("", "")
	f.Add("", "trombone")
	f.Add("trombone", "")
	f.Add(" ", " ")
	f.Add("\x00", "\x00")
	f.Add("\xff\xfe", "\xff\xfe")
	f.Add("$2a$04$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234", "$2a$04$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234")
	f.Add(strings.Repeat("a", 100), strings.Repeat("a", 99)+"b")

	f.Fuzz(func(t *testing.T, ciphertext string, plaintext string) {

		result := Plaintext{}.CompareHashedPassword(ciphertext, plaintext)

		// RULE: An empty value on either side is a HashResultMismatch
		if ciphertext == "" {
			require.Equal(t, HashResultMismatch, result, "nothing stored")
			return
		}

		if plaintext == "" {
			require.Equal(t, HashResultMismatch, result, "empty password against %q", ciphertext)
			return
		}

		// Equal values match, and are always flagged for re-hashing
		if ciphertext == plaintext {
			require.Equal(t, HashResultMatchRehash, result, "equal values %q", ciphertext)
			return
		}

		// Every other value is one Plaintext cannot judge
		require.Equal(t, HashResultUnrecognized, result, "%q against %q", plaintext, ciphertext)
	})
}
