package steranko

import (
	"fmt"

	"github.com/benpate/rosetta/schema"
	"github.com/benpate/steranko/plugin/rule"
)

// PasswordPolicy publishes the password requirements that ValidatePassword enforces,
// so that a form can describe them and check them before submitting.
type PasswordPolicy struct {
	MinLength    int      // Minimum number of characters (runes); zero means no minimum
	MaxLength    int      // Maximum number of characters (runes); zero means no maximum
	MinUppercase int      // Minimum number of ASCII uppercase letters
	MinLowercase int      // Minimum number of ASCII lowercase letters
	MinDigits    int      // Minimum number of digits
	MinSymbols   int      // Minimum number of ASCII symbols
	Descriptions []string // One human-readable line per requirement, including rules only the server can check
}

// PasswordPolicy returns the requirements that ValidatePassword enforces for new passwords.
// ValidatePassword remains the authoritative check.
func (s *Steranko) PasswordPolicy() PasswordPolicy {

	result := PasswordPolicy{}

	// RULE: A nil Steranko has no policy to publish
	if s == nil {
		return result
	}

	// Collect the limits from the password schema
	if element, ok := passwordSchemaString(s.passwordSchema); ok {
		result.MinLength = element.MinLength
		result.MaxLength = element.MaxLength
	}

	// Collect the limits from each rule; a rule the browser cannot check publishes only its description
	otherDescriptions := make([]string, 0)

	for _, passwordRule := range s.passwordRules {

		if passwordRule == nil {
			continue
		}

		switch typed := passwordRule.(type) {

		case rule.MinLength:
			result.MinLength = max(result.MinLength, int(typed))

		case rule.MinUppercase:
			result.MinUppercase = max(result.MinUppercase, int(typed))

		case rule.MinLowercase:
			result.MinLowercase = max(result.MinLowercase, int(typed))

		case rule.MinDigits:
			result.MinDigits = max(result.MinDigits, int(typed))

		case rule.MinSymbols:
			result.MinSymbols = max(result.MinSymbols, int(typed))

		default:
			if description := passwordRule.PasswordRuleDescription(); description != "" {
				otherDescriptions = append(otherDescriptions, description)
			}
		}
	}

	// Describe the merged limits once each, then the rules only the server can check
	result.Descriptions = result.limitDescriptions()
	result.Descriptions = append(result.Descriptions, otherDescriptions...)

	return result
}

// limitDescriptions returns one line for each limit that is set, worded by the rule that enforces it.
func (policy PasswordPolicy) limitDescriptions() []string {

	result := make([]string, 0, 6)

	if policy.MinLength > 0 {
		result = append(result, rule.MinLength(policy.MinLength).PasswordRuleDescription())
	}

	if policy.MaxLength > 0 {
		result = append(result, fmt.Sprintf("Must be no more than %d characters long", policy.MaxLength))
	}

	if policy.MinUppercase > 0 {
		result = append(result, rule.MinUppercase(policy.MinUppercase).PasswordRuleDescription())
	}

	if policy.MinLowercase > 0 {
		result = append(result, rule.MinLowercase(policy.MinLowercase).PasswordRuleDescription())
	}

	if policy.MinDigits > 0 {
		result = append(result, rule.MinDigits(policy.MinDigits).PasswordRuleDescription())
	}

	if policy.MinSymbols > 0 {
		result = append(result, rule.MinSymbols(policy.MinSymbols).PasswordRuleDescription())
	}

	return result
}

// passwordSchemaString returns the string element of a password schema, if it has one.
func passwordSchemaString(passwordSchema schema.Schema) (schema.String, bool) {

	switch element := passwordSchema.Element.(type) {

	case schema.String:
		return element, true

	case *schema.String:
		if element != nil {
			return *element, true
		}
	}

	return schema.String{}, false
}
