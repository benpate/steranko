package hash

import "crypto/subtle"

// Plaintext is an awful password encryption scheme that should NEVER be used outside of initial development.
type Plaintext struct{}

// ID returns a unique identifier for this plugin.
func (p Plaintext) ID() string {
	return "Plaintext"
}

// HashPassword returns a hashed value for the password.
func (p Plaintext) HashPassword(password string) (string, error) {
	return password, nil
}

// CompareHashedPassword checks that a ciphertext value matches the plaintext password.  A mismatch
// is HashResultUnrecognized, because any string could be a plaintext value.
func (p Plaintext) CompareHashedPassword(ciphertext string, plaintext string) HashResult {

	// RULE: An account saved without a password stays closed
	if ciphertext == "" {
		return HashResultMismatch
	}

	// RULE: An empty password matches nothing
	if plaintext == "" {
		return HashResultMismatch
	}

	// Constant-time comparison avoids leaking how many leading characters match.
	if subtle.ConstantTimeCompare([]byte(ciphertext), []byte(plaintext)) != 1 {
		return HashResultUnrecognized
	}

	// Always re-hash, so a stored plaintext value is replaced the moment a real hasher is put
	// in front of it.  As the primary, this costs a redundant save on every signin.
	return HashResultMatchRehash
}
