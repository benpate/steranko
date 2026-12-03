package steranko

import "github.com/benpate/steranko/plugin/hash"

// PasswordHasher handles all encryption functions for passwords.
type PasswordHasher interface {

	// ID returns a string that uniquely identifies this plugin.
	ID() string

	// HashPassword returns a hashed value that can be safely stored in a database.
	HashPassword(plaintext string) (ciphertext string, err error)

	// CompareHashedPassword checks a plaintext password against a stored ciphertext value, and
	// returns HashResultUnrecognized when the stored value is not in this hasher's format.
	CompareHashedPassword(ciphertext string, plaintext string) hash.HashResult
}
