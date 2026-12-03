package steranko

import (
	"strings"
	"testing"

	"github.com/benpate/steranko/plugin/hash"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

// Tests in this file use hash.BCrypt(bcrypt.MinCost) so that the chain mechanics
// can be exercised quickly; the cost setting itself is application policy.

// TestNewPasswordService_Default confirms that an empty constructor installs the
// default hasher — which must NOT be plaintext, because this is a security package.
func TestNewPasswordService_Default(t *testing.T) {

	service := NewPasswordService()

	require.Len(t, service.hashers, 1)
	require.Equal(t, "BCrypt", service.primary().ID())
}

// TestPasswordService_PrimaryIsFirst pins the one rule the type exists to own:
// the first hasher in the chain creates all new password hashes.
func TestPasswordService_PrimaryIsFirst(t *testing.T) {

	service := NewPasswordService(hash.Plaintext{}, hash.BCrypt(bcrypt.MinCost))
	require.Equal(t, "Plaintext", service.primary().ID())
}

// TestPasswordService_ZeroValue confirms that a zero-value PasswordService still
// hashes with the default hasher instead of panicking.  ComparePassword on a
// zero value matches nothing, which is the safe failure mode.
func TestPasswordService_ZeroValue(t *testing.T) {

	service := PasswordService{}

	hashedValue, err := service.HashPassword("hunter2")
	require.Nil(t, err)
	require.NotEqual(t, "hunter2", hashedValue)

	ok, _ := service.ComparePassword("hunter2", hashedValue)
	require.False(t, ok, "zero-value chain has no verifiers; compare must fail closed")
}

// TestPasswordService_SetPassword confirms that SetPassword stores a hash of the
// plaintext — never the plaintext itself — and that the hash round-trips.
func TestPasswordService_SetPassword(t *testing.T) {

	service := NewPasswordService(hash.BCrypt(bcrypt.MinCost))

	user := &testUser{}
	require.Nil(t, service.SetPassword(user, "TestPass123!"))

	require.NotEqual(t, "TestPass123!", user.Password)
	require.True(t, strings.HasPrefix(user.Password, "$2"))

	ok, rehash := service.ComparePassword("TestPass123!", user.Password)
	require.True(t, ok)
	require.False(t, rehash)

	ok, _ = service.ComparePassword("WrongPass123!", user.Password)
	require.False(t, ok)
}

// TestPasswordService_UniqueSalts confirms that hashing the same plaintext twice
// yields different stored values.  Identical values would mean the salt is broken.
func TestPasswordService_UniqueSalts(t *testing.T) {

	service := NewPasswordService(hash.BCrypt(bcrypt.MinCost))

	first, err := service.HashPassword("TestPass123!")
	require.Nil(t, err)

	second, err := service.HashPassword("TestPass123!")
	require.Nil(t, err)

	require.NotEqual(t, first, second)
}

// TestPasswordService_FallbackFlagsRehash pins the upgrade contract: a value that
// only matches a non-primary hasher verifies successfully, but is flagged for
// re-hashing with the primary.
func TestPasswordService_FallbackFlagsRehash(t *testing.T) {

	service := NewPasswordService(hash.BCrypt(bcrypt.MinCost), hash.Plaintext{})

	// A legacy plaintext-stored value matches the Plaintext fallback => ok + rehash
	ok, rehash := service.ComparePassword("legacy-password", "legacy-password")
	require.True(t, ok)
	require.True(t, rehash)

	// A primary-hashed value matches the primary => ok, no rehash
	hashedValue, err := service.HashPassword("current-password")
	require.Nil(t, err)

	ok, rehash = service.ComparePassword("current-password", hashedValue)
	require.True(t, ok)
	require.False(t, rehash)
}

// TestPasswordService_FirstRecognizingHasherDecides pins how ComparePassword reads each HashResult:
// the first hasher that recognizes the stored value decides, and no later hasher is asked.
func TestPasswordService_FirstRecognizingHasherDecides(t *testing.T) {

	// check runs a two-hasher chain, and confirms the answer and whether the second was asked
	check := func(first hash.HashResult, second hash.HashResult, expectedOK bool, expectedRehash bool, expectSecondAsked bool) {
		t.Helper()
		t.Run(first.String()+"_then_"+second.String(), func(t *testing.T) {

			var firstCompares, secondCompares int
			service := NewPasswordService(
				resultHasher{result: first, compares: &firstCompares},
				resultHasher{result: second, compares: &secondCompares},
			)

			ok, rehash := service.ComparePassword("password", "stored")

			require.Equal(t, expectedOK, ok, "match")
			require.Equal(t, expectedRehash, rehash, "rehash")
			require.Equal(t, 1, firstCompares, "the primary is always asked")

			if expectSecondAsked {
				require.Equal(t, 1, secondCompares, "an HashResultUnrecognized value passes to the next hasher")
			} else {
				require.Zero(t, secondCompares, "a recognized value never reaches the next hasher")
			}
		})
	}

	// The primary recognizes the value, and its answer stands
	check(hash.HashResultMatch, hash.HashResultMatch, true, false, false)
	check(hash.HashResultMatchRehash, hash.HashResultMatch, true, true, false)
	check(hash.HashResultMismatch, hash.HashResultMatch, false, false, false)
	check(hash.HashResultMismatch, hash.HashResultMatchRehash, false, false, false)

	// RULE: A HashResult the switch does not know refuses, and stops the chain
	check(hash.HashResult(4), hash.HashResultMatch, false, false, false)
	check(hash.HashResult(99), hash.HashResultMatch, false, false, false)
	check(hash.HashResult(-1), hash.HashResultMatch, false, false, false)

	// The primary does not recognize the value, so the fallback decides, and any match is re-hashed
	check(hash.HashResultUnrecognized, hash.HashResultMatch, true, true, true)
	check(hash.HashResultUnrecognized, hash.HashResultMatchRehash, true, true, true)
	check(hash.HashResultUnrecognized, hash.HashResultMismatch, false, false, true)
	check(hash.HashResultUnrecognized, hash.HashResultUnrecognized, false, false, true)
	check(hash.HashResultUnrecognized, hash.HashResult(99), false, false, true)
}

// TestPasswordService_ThirdHasherDecides confirms that the chain keeps going past every hasher
// that does not recognize the value, and that a match deep in the chain is re-hashed.
func TestPasswordService_ThirdHasherDecides(t *testing.T) {

	var first, second, third int
	service := NewPasswordService(
		resultHasher{result: hash.HashResultUnrecognized, compares: &first},
		resultHasher{result: hash.HashResultUnrecognized, compares: &second},
		resultHasher{result: hash.HashResultMatch, compares: &third},
	)

	ok, rehash := service.ComparePassword("password", "stored")

	require.True(t, ok)
	require.True(t, rehash)
	require.Equal(t, []int{1, 1, 1}, []int{first, second, third})
}

// TestPasswordService_StoredHashIsNotAPassword confirms that a stored bcrypt hash typed in as the
// password never signs in, whichever bcrypt costs are in the chain ahead of Plaintext.
func TestPasswordService_StoredHashIsNotAPassword(t *testing.T) {

	// check stores a hash at storedCost, then types the hash itself in as the password
	check := func(name string, storedCost hash.BCrypt, hashers ...PasswordHasher) {
		t.Helper()
		t.Run(name, func(t *testing.T) {

			stored, err := storedCost.HashPassword("correct horse")
			require.NoError(t, err)

			service := NewPasswordService(hashers...)

			ok, rehash := service.ComparePassword(stored, stored)
			require.False(t, ok)
			require.False(t, rehash)

			ok, _ = service.ComparePassword("correct horse", stored)
			require.True(t, ok, "precondition: the real password still matches")
		})
	}

	check("BCrypt alone", 4, hash.BCrypt(4))
	check("BCrypt with Plaintext fallback", 4, hash.BCrypt(4), hash.Plaintext{})
	check("stored below the configured cost", 4, hash.BCrypt(5), hash.Plaintext{})
	check("stored above the configured cost", 5, hash.BCrypt(4), hash.Plaintext{})
	check("old BCrypt cost kept as a fallback", 5, hash.BCrypt(4), hash.BCrypt(5), hash.Plaintext{})
}

// TestPasswordService_RecognizedValuesNeverReachPlaintext confirms that a stored value bcrypt can
// parse is never compared by Plaintext, even when bcrypt cannot verify it.
func TestPasswordService_RecognizedValuesNeverReachPlaintext(t *testing.T) {

	genuine, err := hash.BCrypt(bcrypt.MinCost).HashPassword("password")
	require.NoError(t, err)

	service := NewPasswordService(hash.BCrypt(bcrypt.MinCost), hash.Plaintext{})

	// check types the stored value in as the password, which Plaintext alone would accept
	check := func(name string, stored string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			require.Equal(t, hash.HashResultMatchRehash, hash.Plaintext{}.CompareHashedPassword(stored, stored), "precondition: Plaintext alone would accept it")

			ok, rehash := service.ComparePassword(stored, stored)
			require.False(t, ok)
			require.False(t, rehash)
		})
	}

	check("genuine hash", genuine)
	check("unaffordable cost", "$00024$abcdefghijkxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxlmnopqrst")
	check("junk version, unaffordable cost", "$0$20000000000000000000000000000000000000000000000000000000")
	check("truncated to 59 bytes", genuine[:59])
	check("salt is not base64", genuine[:7]+strings.Repeat("!", 53))
}

// TestPasswordService_LegacyPlaintextStillSignsIn confirms that a stored value bcrypt cannot parse
// still reaches Plaintext, so a password stored raw can sign in once and be re-hashed.
func TestPasswordService_LegacyPlaintextStillSignsIn(t *testing.T) {

	service := NewPasswordService(hash.BCrypt(bcrypt.MinCost), hash.Plaintext{})

	// check confirms one legacy value signs in with itself, and with nothing else
	check := func(name string, stored string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			ok, rehash := service.ComparePassword(stored, stored)
			require.True(t, ok)
			require.True(t, rehash)

			ok, _ = service.ComparePassword(stored+"x", stored)
			require.False(t, ok)
		})
	}

	check("short", "legacy-password")
	check("58 bytes that look like bcrypt", "$2a$04$"+strings.Repeat("a", 51))
	check("long", strings.Repeat("a", 100))
	check("starts with a dollar sign", "$ecret")
	check("NUL byte", "\x00")
	check("invalid UTF-8", "\xff\xfe")
}

// TestPasswordService_PlaintextFirstJudgesEveryValue pins why Plaintext must come last: placed
// first, it accepts a stored bcrypt hash typed in as the password before bcrypt is asked.
func TestPasswordService_PlaintextFirstJudgesEveryValue(t *testing.T) {

	stored, err := hash.BCrypt(bcrypt.MinCost).HashPassword("correct horse")
	require.NoError(t, err)

	service := NewPasswordService(hash.Plaintext{}, hash.BCrypt(bcrypt.MinCost))

	// The hazard: Plaintext matches the stored hash before bcrypt ever sees it
	ok, rehash := service.ComparePassword(stored, stored)
	require.True(t, ok)
	require.True(t, rehash)

	// The real password still passes through Plaintext to bcrypt, and is flagged for re-hashing
	ok, rehash = service.ComparePassword("correct horse", stored)
	require.True(t, ok)
	require.True(t, rehash)
}

// TestPasswordService_EmptyPasswordAsksNoHasher confirms that an empty password is refused before
// any hasher is asked, even one that would match it.
func TestPasswordService_EmptyPasswordAsksNoHasher(t *testing.T) {

	// check runs one stored value against a hasher that matches everything
	check := func(name string, stored string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {

			var compares int
			service := NewPasswordService(resultHasher{result: hash.HashResultMatch, compares: &compares})

			ok, rehash := service.ComparePassword("", stored)

			require.False(t, ok)
			require.False(t, rehash)
			require.Zero(t, compares, "an empty password must never reach a hasher")
		})
	}

	check("nothing stored", "")
	check("something stored", "stored")
}

// TestPasswordService_EmptyValues pins what the chain does with empty values, including a stored
// hash of the empty string, which bcrypt alone would match.
func TestPasswordService_EmptyValues(t *testing.T) {

	blank, err := hash.BCrypt(bcrypt.MinCost).HashPassword("")
	require.NoError(t, err)

	service := NewPasswordService(hash.BCrypt(bcrypt.MinCost), hash.Plaintext{})

	// check confirms the chain's answer for one pair of values
	check := func(name string, plaintext string, stored string, expectedOK bool) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			ok, rehash := service.ComparePassword(plaintext, stored)
			require.Equal(t, expectedOK, ok)
			require.False(t, rehash)
		})
	}

	check("both empty", "", "", false)
	check("nothing stored", "password", "", false)
	check("empty password against plaintext", "", "password", false)
	check("empty password against bcrypt of empty", "", blank, false)
	check("non-empty password against bcrypt of empty", "x", blank, false)

	// The guard is the only thing refusing the bcrypt case
	require.Equal(t, hash.HashResultMatch, hash.BCrypt(bcrypt.MinCost).CompareHashedPassword(blank, ""), "precondition: bcrypt alone matches it")
}

// FuzzPasswordService_StoredHashIsNotAPassword confirms, for any password, that its stored hash
// never works as the password, while the password itself does unless it is empty.
func FuzzPasswordService_StoredHashIsNotAPassword(f *testing.F) {

	f.Add("")
	f.Add("correct horse")
	f.Add("pässwörd-ünïcödé")
	f.Add(strings.Repeat("a", 72))
	f.Add(strings.Repeat("a", 100))
	f.Add("pass\xff\xfe\xfdword")
	f.Add("$2a$04$")

	service := NewPasswordService(hash.BCrypt(bcrypt.MinCost), hash.Plaintext{})

	f.Fuzz(func(t *testing.T, plaintext string) {

		stored, err := service.HashPassword(plaintext)
		require.NoError(t, err)

		ok, _ := service.ComparePassword(stored, stored)
		require.False(t, ok, "the stored hash of %q worked as the password", plaintext)

		// RULE: An empty password matches nothing, not even its own hash
		ok, rehash := service.ComparePassword(plaintext, stored)
		require.Equal(t, plaintext != "", ok, "%q against its own hash", plaintext)
		require.False(t, rehash)
	})
}

// FuzzPasswordService_ComparePassword confirms, for any pair of values, that bcrypt alone judges a
// value it can parse, and that Plaintext matches only equal, non-empty values it cannot.
func FuzzPasswordService_ComparePassword(f *testing.F) {

	f.Add("password", "password")
	f.Add("password", "")
	f.Add("", "password")
	f.Add("", "")
	f.Add("password", "$2y$04$sVENa5oBM4634tMLo3xxg.aS6m2HUySTNEpbWlWAOiz.mcgSPUrWm")
	f.Add("$2y$04$sVENa5oBM4634tMLo3xxg.aS6m2HUySTNEpbWlWAOiz.mcgSPUrWm", "$2y$04$sVENa5oBM4634tMLo3xxg.aS6m2HUySTNEpbWlWAOiz.mcgSPUrWm")
	f.Add("$2y$04$sVENa5oBM4634tMLo3xxg", "$2y$04$sVENa5oBM4634tMLo3xxg")
	f.Add("$00024$abcdefghijkxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxlmnopqrst", "$00024$abcdefghijkxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxlmnopqrst")
	f.Add("\xff\xfe", "\xff\xfe")

	service := NewPasswordService(hash.BCrypt(bcrypt.MinCost), hash.Plaintext{})

	f.Fuzz(func(t *testing.T, plaintext string, stored string) {

		// Costs 7 through MaximumCost are honored and take up to seconds each, which starves the
		// fuzzer.  They take the same code path as cost 4, which the corpus covers.
		cost, costErr := bcrypt.Cost([]byte(stored))
		if costErr == nil && cost > bcrypt.MinCost+2 && cost <= hash.MaximumCost {
			t.Skip()
		}

		ok, rehash := service.ComparePassword(plaintext, stored)

		// RULE: An empty password matches nothing
		if plaintext == "" {
			require.False(t, ok, "empty password against %q", stored)
			require.False(t, rehash)
			return
		}

		// RULE: A value bcrypt can parse is judged by bcrypt alone
		if costErr == nil {
			expected := (cost <= hash.MaximumCost) && (bcrypt.CompareHashAndPassword([]byte(stored), []byte(truncate72(plaintext))) == nil)
			require.Equal(t, expected, ok, "%q against bcrypt value %q", plaintext, stored)
			require.Equal(t, ok && (cost != bcrypt.MinCost), rehash, "rehash for %q against %q", plaintext, stored)
			return
		}

		// Every other value reaches Plaintext, which matches equal, non-empty values and re-hashes them
		expected := (stored != "") && (stored == plaintext)
		require.Equal(t, expected, ok, "%q against plaintext value %q", plaintext, stored)
		require.Equal(t, expected, rehash, "rehash for %q against %q", plaintext, stored)
	})
}

// truncate72 returns the first 72 bytes of a password, which is all that bcrypt reads
func truncate72(value string) string {

	if len(value) > 72 {
		return value[:72]
	}

	return value
}

// TestPasswordService_BCryptTruncation pins the bcrypt input limit as the hasher
// handles it: input beyond 72 bytes is silently ignored, on both the hashing and
// comparison sides.  Generated passwords (e.g. lockout values) must stay under
// this limit to preserve their full entropy.
func TestPasswordService_BCryptTruncation(t *testing.T) {

	service := NewPasswordService(hash.BCrypt(bcrypt.MinCost))
	prefix := strings.Repeat("a", 72)

	hashedValue, err := service.HashPassword(prefix + "tail-1")
	require.Nil(t, err)

	// A different password sharing the first 72 bytes still verifies (the tail is ignored) ...
	ok, _ := service.ComparePassword(prefix+"tail-2", hashedValue)
	require.True(t, ok)

	// ... but a difference within the first 72 bytes does not
	ok, _ = service.ComparePassword("b"+prefix[1:], hashedValue)
	require.False(t, ok)
}

// FuzzPasswordService_SetPassword asserts the core property across arbitrary
// inputs: SetPassword never errors, never panics, never stores the plaintext, and
// produces a hash that verifies against any input but the empty one.
func FuzzPasswordService_SetPassword(f *testing.F) {

	f.Add("")
	f.Add("TestPass123!")
	f.Add("pässwörd-ünïcödé")
	f.Add(strings.Repeat("a", 71))
	f.Add(strings.Repeat("a", 72))
	f.Add(strings.Repeat("a", 100))
	f.Add("pass\xff\xfe\xfdword")

	service := NewPasswordService(hash.BCrypt(bcrypt.MinCost))

	f.Fuzz(func(t *testing.T, plaintext string) {

		user := &testUser{}

		if err := service.SetPassword(user, plaintext); err != nil {
			t.Fatalf("SetPassword must not error, got: %v", err)
		}

		if user.Password == plaintext {
			t.Fatalf("plaintext stored verbatim for input %q", plaintext)
		}

		// RULE: An empty password is stored, and then opens nothing
		if ok, _ := service.ComparePassword(plaintext, user.Password); ok != (plaintext != "") {
			t.Fatalf("ComparePassword returned %t against the hash of input %q", ok, plaintext)
		}
	})
}
