package hash

import "strconv"

// HashResult is what a password hasher found when it compared a password with a stored value.
// The zero value is HashResultMismatch, so a HashResult that was never set refuses the password.
//
//revive:disable-next-line:exported Enum values are named with their type, so the stutter is deliberate
type HashResult int

const (
	// HashResultMismatch means the hasher recognized the stored value, and the password does not match it
	HashResultMismatch HashResult = iota

	// HashResultMatch means the password matches the stored value
	HashResultMatch

	// HashResultMatchRehash means the password matches, and the stored value should be hashed again
	HashResultMatchRehash

	// HashResultUnrecognized means the stored value is not in this hasher's format
	HashResultUnrecognized
)

// String returns the name of the HashResult
func (result HashResult) String() string {

	switch result {

	case HashResultMismatch:
		return "HashResultMismatch"

	case HashResultMatch:
		return "HashResultMatch"

	case HashResultMatchRehash:
		return "HashResultMatchRehash"

	case HashResultUnrecognized:
		return "HashResultUnrecognized"
	}

	// Not one of ours. Say so, without pretending it is.
	return "HashResult(" + strconv.Itoa(int(result)) + ")"
}
