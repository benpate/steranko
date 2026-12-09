package steranko

import (
	"github.com/benpate/derp"
	"github.com/benpate/steranko/plugin/hash"
)

// PasswordService owns an ordered chain of PasswordHashers, and every rule about
// how that chain is used: the first hasher is the "primary", which creates all new
// password hashes; the remaining hashers only verify legacy values, which are
// flagged for transparent re-hashing after a successful comparison.
//
// PasswordService is a pure value type — no database, no user service — so that
// applications can hash and compare passwords without constructing a full
// Steranko instance.
type PasswordService struct {
	hashers []PasswordHasher
}

// NewPasswordService returns a fully initialized PasswordService.  If no hashers
// are provided, the default PasswordHasher (BCrypt) is used.
func NewPasswordService(hashers ...PasswordHasher) PasswordService {

	result := make([]PasswordHasher, 0, len(hashers))

	for index, hasher := range hashers {

		// RULE: A nil primary becomes the default hasher, so that no legacy hasher is promoted
		// into its place.  A nil legacy hasher is left out.
		if hasher == nil {
			if index == 0 {
				result = append(result, defaultPasswordHasher())
			}

			continue
		}

		result = append(result, hasher)
	}

	if len(result) == 0 {
		result = append(result, defaultPasswordHasher())
	}

	return PasswordService{
		hashers: result,
	}
}

// primary returns the hasher that creates new password hashes.  This is the only
// place where "the first hasher in the chain is the primary" is encoded.  A
// zero-value PasswordService falls back to the default hasher so that hashing
// can never silently degrade (or panic) on a misconfigured instance.
func (service PasswordService) primary() PasswordHasher {

	if len(service.hashers) > 0 {
		return service.hashers[0]
	}

	return defaultPasswordHasher()
}

// HashPassword hashes a plaintext password with the primary hasher, returning a
// value that is safe to store.
func (service PasswordService) HashPassword(plaintext string) (string, error) {

	const location = "steranko.PasswordService.HashPassword"

	hashedValue, err := service.primary().HashPassword(plaintext)

	if err != nil {
		return "", derp.Wrap(err, location, "Error hashing password")
	}

	return hashedValue, nil
}

// SetPassword hashes a plaintext password with the primary hasher, then stores the
// result on the User.  This is the only way to set a password from plaintext;
// User.SetHashedPassword must never receive an unhashed value.
func (service PasswordService) SetPassword(user User, plaintext string) error {

	const location = "steranko.PasswordService.SetPassword"

	if user == nil {
		return derp.Internal(location, "User must not be nil")
	}

	hashedValue, err := service.HashPassword(plaintext)

	if err != nil {
		return derp.Wrap(err, location, "Error setting password")
	}

	user.SetHashedPassword(hashedValue)
	return nil
}

// ComparePassword returns (match, rehash) from the first hasher that recognizes the hashedValue,
// and refuses an empty password.  A match from any hasher but the primary is flagged for re-hashing.
func (service PasswordService) ComparePassword(plaintext string, hashedValue string) (bool, bool) {

	// RULE: An empty password matches nothing, not even a stored hash of the empty string
	if plaintext == "" {
		return false, false
	}

	// Try each hashing algorithm in order, until one recognizes the stored value
	for index, passwordHasher := range service.hashers {

		switch passwordHasher.CompareHashedPassword(hashedValue, plaintext) {

		case hash.HashResultMatch:
			// A deprecated hashing algorithm MUST be replaced by the primary
			return true, index > 0

		case hash.HashResultMatchRehash:
			return true, true

		case hash.HashResultUnrecognized:
			continue

		default:
			// RULE: The hasher that recognized the value has judged it, and no later hasher may
			// overrule it.  Any HashResult this switch does not know refuses too.
			return false, false
		}
	}

	// Boo!
	return false, false
}
