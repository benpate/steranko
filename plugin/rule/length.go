package rule

import (
	"fmt"
	"unicode/utf8"
)

// MinLength is a Plugin that validates the minimum length of passwords, counted in characters (runes)
type MinLength int

// ID returns a string that uniquely identifies this plugin.
func (rule MinLength) ID() string {
	return "MinLength"
}

// PasswordRuleDescription returns a human-friendly description of the password rule.
func (rule MinLength) PasswordRuleDescription() string {

	return fmt.Sprintf("Must be at least %d characters long", rule)
}

// ValidatePassword verifies that a password matches a rule, or returns a localized, human-friendly error message explaining the problem.
func (rule MinLength) ValidatePassword(password string) (OK bool, message string) {

	if utf8.RuneCountInString(password) >= int(rule) {
		return true, ""
	}

	return false, fmt.Sprintf("Password must be at least %d characters long", rule)
}
