package hash

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

func TestBCrypt(t *testing.T) {

	p := BCrypt(10)

	require.Equal(t, "BCrypt", p.ID())

	// https://www.xkcd.com/936/
	testValues := []string{"trombone", "Tr0ub4dor&3", "correcthorsebatterystaple", "we hold these truths to be self evident, that all men are created equal, and are endowed by their creator with certain inalienable rights.  That among these rights are Life, Liberty, and the Pursuit of Happiness."}

	for _, plaintext := range testValues {

		hashedValue, err := p.HashPassword(plaintext)
		require.NotEqual(t, plaintext, hashedValue)
		require.Nil(t, err)

		// Test incorrect password
		require.Equal(t, 60, len(hashedValue))
		require.Equal(t, HashResultMismatch, p.CompareHashedPassword(hashedValue, "not-the-password"))

		// Test matching password
		require.Equal(t, HashResultMatch, p.CompareHashedPassword(hashedValue, plaintext))

		// Test out-of-date cipher (stored cost LOWER than configured => upgrade)
		require.Equal(t, HashResultMatchRehash, BCrypt(11).CompareHashedPassword(hashedValue, plaintext))

		// Test over-cost cipher (stored cost HIGHER than configured => downgrade,
		// retiring the slower comparison)
		require.Equal(t, HashResultMatchRehash, BCrypt(9).CompareHashedPassword(hashedValue, plaintext))

		// A wrong password is a HashResultMismatch at any configured cost
		require.Equal(t, HashResultMismatch, BCrypt(11).CompareHashedPassword(hashedValue, "not-the-password"))
		require.Equal(t, HashResultMismatch, BCrypt(9).CompareHashedPassword(hashedValue, "not-the-password"))
	}
}

// TestBCrypt_StoredHashIsNotItsOwnPassword pins that a stored hash typed in as the password is
// refused as a HashResultMismatch, so no later hasher in a chain gets to compare it with itself.
func TestBCrypt_StoredHashIsNotItsOwnPassword(t *testing.T) {

	// check hashes one password at one cost, and verifies its hash at another
	check := func(name string, password string, storedCost BCrypt, configuredCost BCrypt) {
		t.Helper()
		t.Run(name, func(t *testing.T) {

			stored, err := storedCost.HashPassword(password)
			require.NoError(t, err)

			require.Equal(t, HashResultMismatch, configuredCost.CompareHashedPassword(stored, stored))
			require.NotEqual(t, HashResultMismatch, configuredCost.CompareHashedPassword(stored, password), "precondition: the real password still matches")
		})
	}

	check("configured cost", "correct horse", 4, 4)
	check("lower stored cost", "correct horse", 4, 5)
	check("higher stored cost", "correct horse", 5, 4)
	check("empty password", "", 4, 4)
	check("72-byte password", strings.Repeat("a", 72), 4, 4)
}

// TestBCrypt_Unrecognized pins that every value bcrypt.Cost cannot parse is HashResultUnrecognized, so that
// a later hasher in a chain may judge it.
func TestBCrypt_Unrecognized(t *testing.T) {

	genuine, err := BCrypt(4).HashPassword("password")
	require.NoError(t, err)

	// check confirms that bcrypt cannot parse the value, and that the hasher says so
	check := func(name string, hashedValue string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			_, costErr := bcrypt.Cost([]byte(hashedValue))
			require.Error(t, costErr, "precondition: bcrypt.Cost must refuse %q", hashedValue)
			require.Equal(t, HashResultUnrecognized, BCrypt(4).CompareHashedPassword(hashedValue, "password"))
			require.Equal(t, HashResultUnrecognized, BCrypt(4).CompareHashedPassword(hashedValue, hashedValue))
		})
	}

	check("empty", "")
	check("garbage", "garbage")
	check("legacy plaintext password", "legacy-password")
	check("58 bytes of a real hash", genuine[:58])
	check("wrong prefix", "x"+genuine[1:])
	check("version too new", "$3"+genuine[2:])
	check("cost below the minimum", genuine[:4]+"03"+genuine[6:])
	check("cost above the maximum", genuine[:4]+"32"+genuine[6:])
	check("cost not a number", genuine[:4]+"ab"+genuine[6:])
	check("all dollar signs", strings.Repeat("$", 60))
	check("long plaintext password", strings.Repeat("a", 100))
}

// TestBCrypt_RecognizedButMalformed pins that a value bcrypt.Cost accepts is a HashResultMismatch even when
// it cannot be compared, so a malformed bcrypt value is never handed to a later hasher.
func TestBCrypt_RecognizedButMalformed(t *testing.T) {

	genuine, err := BCrypt(4).HashPassword("password")
	require.NoError(t, err)

	// check confirms that bcrypt can parse the value's cost, and that the hasher refuses it
	check := func(name string, hashedValue string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			_, costErr := bcrypt.Cost([]byte(hashedValue))
			require.NoError(t, costErr, "precondition: bcrypt.Cost must accept %q", hashedValue)
			require.Equal(t, HashResultMismatch, BCrypt(4).CompareHashedPassword(hashedValue, "password"))
			require.Equal(t, HashResultMismatch, BCrypt(4).CompareHashedPassword(hashedValue, hashedValue))
		})
	}

	check("59 bytes of a real hash", genuine[:59])
	check("salt is not base64", genuine[:7]+strings.Repeat("!", 53))
	check("hash is not base64", genuine[:29]+strings.Repeat("!", 31))
	check("unaffordable cost", "$2a$31$"+genuine[7:])
}

func TestMaxlength(t *testing.T) {
	require.Equal(t, "hello", maxlength("hello", 10))
	require.Equal(t, "hell", maxlength("hello", 4))
}

// TestBCrypt_RejectsUnaffordableCost is the regression test for a hang found by
// FuzzBCryptCompareHashedPassword. bcrypt reads its work factor out of the stored
// hash, so a value claiming a high cost makes a single comparison run for minutes
// (cost 24) or days (cost 31) -- on an unauthenticated signin attempt. The cost is
// parsed in microseconds, so the check must happen BEFORE the comparison.
func TestBCrypt_RejectsUnaffordableCost(t *testing.T) {

	bc := BCrypt(4)

	require.Equal(t, 15, MaximumCost, "the ceiling is part of the contract; changing it changes who can sign in")

	// Both crashers the fuzzer produced. bcrypt tolerates a zero-padded cost field and a
	// junk version field, so neither needs to be a well-formed hash to demand 2^20 or 2^24
	// rounds of work.
	for _, crafted := range []string{
		"$00024$abcdefghijkxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxlmnopqrst",
		"$0$20000000000000000000000000000000000000000000000000000000",
	} {
		// Confirm the input really does declare a cost this package must refuse.
		cost, err := bcrypt.Cost([]byte(crafted))
		require.Nil(t, err)
		require.Greater(t, cost, MaximumCost, "input %q", crafted)

		// The rejection must be immediate. Without the guard these run for a minute (cost 20)
		// to a quarter hour (cost 24), so the deadline IS the assertion -- generous enough to
		// stay stable under -race on a loaded machine, and still orders of magnitude faster
		// than honoring the declared cost.
		start := time.Now()
		result := bc.CompareHashedPassword(crafted, "password")
		elapsed := time.Since(start)

		// HashResultMismatch, not HashResultUnrecognized: the value is bcrypt's, so no later hasher may judge it
		require.Equal(t, HashResultMismatch, result, "input %q", crafted)
		require.Less(t, elapsed, 5*time.Second, "an unaffordable cost must be refused, not honored")
	}
}

// TestBCrypt_ConfiguredCostRaisesTheCeiling confirms the ceiling never locks an application
// out of its OWN hashes. An app that deliberately configures an expensive cost has accepted
// what that costs; a fixed ceiling below it would reject every password it ever stored.
func TestBCrypt_ConfiguredCostRaisesTheCeiling(t *testing.T) {

	expensive := BCrypt(MaximumCost + 2)
	require.Equal(t, MaximumCost+2, expensive.maximumCost())

	// And the default hasher does NOT have its ceiling lowered by a small configured cost.
	require.Equal(t, MaximumCost, BCrypt(4).maximumCost())
}

// TestBCrypt_HonorsAffordableCost confirms the ceiling did not break the legacy-hash
// upgrade path: a hash stored at a DIFFERENT but affordable cost must still verify,
// and must still be flagged for re-hashing.
func TestBCrypt_HonorsAffordableCost(t *testing.T) {

	// Stored at cost 5, verified by a service now configured for cost 4.
	hashed, err := BCrypt(5).HashPassword("password")
	require.Nil(t, err)

	result := BCrypt(4).CompareHashedPassword(hashed, "password")
	require.Equal(t, HashResultMatchRehash, result, "an affordable legacy cost must verify, and be flagged for re-hashing")
}
