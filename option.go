package steranko

import (
	"time"

	"github.com/benpate/rosetta/schema"
)

// Option is a functional option that configures a Steranko instance at construction time.
type Option func(*Steranko)

// WithPasswordSchema sets the provided schema.Schema as the validation
// function when setting new passwords.  Default is (minimum length: 8 characters)
func WithPasswordSchema(passwordSchema schema.Schema) Option {
	return func(s *Steranko) {
		s.passwordSchema = passwordSchema
	}
}

// WithPasswordRules appends the provided password rules to the
// list used when setting new passwords.
func WithPasswordRules(passwordRules ...PasswordRule) Option {
	return func(s *Steranko) {
		for _, passwordRule := range passwordRules {

			// RULE: A nil rule validates nothing, so it is left out
			if passwordRule == nil {
				continue
			}

			s.passwordRules = append(s.passwordRules, passwordRule)
		}
	}
}

// WithPasswordHasher sets the hashing algorithm(s) to use when
// setting/validating passwords.  The first hasher in the list is
// used to create new passwords.  All subsequent hashers are "deprecated"
// and will be upgraded to the primary algorithm the next time the user
// signs in.
func WithPasswordHasher(hashers ...PasswordHasher) Option {
	return func(s *Steranko) {
		s.passwords = NewPasswordService(hashers...)
	}
}

// WithPasswordService sets the PasswordService that owns the ordered chain of
// hashers used to store and verify passwords.  Use this when the application
// shares one PasswordService between Steranko and its own code.
func WithPasswordService(passwords PasswordService) Option {
	return func(s *Steranko) {
		s.passwords = passwords
	}
}

// WithSigninService sets the SigninService to use when tracking signin
// successes and failures. This related to the "MaxSigninFailures" and
// "SigninLockoutMinutes" options, which lock out users after too many
// failed signin attempts.
func WithSigninService(service SigninService) Option {
	return func(s *Steranko) {

		// RULE: A nil SigninService keeps the one already in place
		if service == nil {
			return
		}

		s.signinService = service
	}
}

// WithRevalidationInterval sets how old a token may be before Steranko
// re-verifies it against the UserService on the next request. A re-verified
// cookie session is re-minted (sliding window); a Bearer/header session is
// re-checked but not re-issued. Default is 10 minutes.
func WithRevalidationInterval(interval time.Duration) Option {
	return func(s *Steranko) {
		s.revalidationInterval = interval
	}
}

// WithConfigFile loads the values from a configuration file into
// this Steranko instance.
func WithConfigFile(config Config) Option {
	return func(s *Steranko) {
		if config.PasswordSchema.Element != nil {
			s.passwordSchema = config.PasswordSchema
		}
	}
}
