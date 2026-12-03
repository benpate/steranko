package hash

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestHashResult_ZeroValueIsMismatch pins that a HashResult nobody set refuses the password
func TestHashResult_ZeroValueIsMismatch(t *testing.T) {

	var result HashResult
	require.Equal(t, HashResultMismatch, result)
}

// TestHashResult_ValuesAreDistinct pins that no two HashResults share a value, so a switch can tell them apart
func TestHashResult_ValuesAreDistinct(t *testing.T) {

	seen := map[HashResult]string{}

	for _, result := range []HashResult{HashResultMismatch, HashResultMatch, HashResultMatchRehash, HashResultUnrecognized} {
		previous, exists := seen[result]
		require.False(t, exists, "%s shares its value with %s", result, previous)
		seen[result] = result.String()
	}
}

// TestHashResult_String pins the name of every HashResult, and of values that are not HashResults
func TestHashResult_String(t *testing.T) {

	// check confirms that one HashResult prints as expected
	check := func(result HashResult, expected string) {
		t.Helper()
		require.Equal(t, expected, result.String(), "HashResult(%d)", int(result))
	}

	check(HashResultMismatch, "HashResultMismatch")
	check(HashResultMatch, "HashResultMatch")
	check(HashResultMatchRehash, "HashResultMatchRehash")
	check(HashResultUnrecognized, "HashResultUnrecognized")

	// Values outside the declared set never borrow a real name
	check(HashResult(4), "HashResult(4)")
	check(HashResult(99), "HashResult(99)")
	check(HashResult(-1), "HashResult(-1)")
	check(HashResult(math.MaxInt), "HashResult(9223372036854775807)")
	check(HashResult(math.MinInt), "HashResult(-9223372036854775808)")
}
