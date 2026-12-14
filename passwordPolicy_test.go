package steranko

import (
	"testing"

	"github.com/benpate/rosetta/schema"
	"github.com/benpate/steranko/plugin/haveibeenpwned"
	"github.com/benpate/steranko/plugin/rule"
	"github.com/stretchr/testify/require"
)

// TestPasswordPolicy_Default publishes the default schema's eight-character minimum.
func TestPasswordPolicy_Default(t *testing.T) {

	policy := New(nil, nil).PasswordPolicy()

	require.Equal(t, PasswordPolicy{
		MinLength:    8,
		Descriptions: []string{"Must be at least 8 characters long"},
	}, policy)
}

// TestPasswordPolicy_Schema publishes both length limits from a schema read from JSON.
func TestPasswordPolicy_Schema(t *testing.T) {

	policy := getTestSteranko().PasswordPolicy() // test schema requires length 10-20

	require.Equal(t, 10, policy.MinLength)
	require.Equal(t, 20, policy.MaxLength)
	require.Equal(t, []string{
		"Must be at least 10 characters long",
		"Must be no more than 20 characters long",
	}, policy.Descriptions)
}

// TestPasswordPolicy_PointerSchema reads a schema whose element is a *schema.String.
func TestPasswordPolicy_PointerSchema(t *testing.T) {

	s := New(nil, nil, WithPasswordSchema(schema.New(&schema.String{MinLength: 12})))

	require.Equal(t, 12, s.PasswordPolicy().MinLength)
}

// TestPasswordPolicy_Rules merges every bundled rule, keeping the strictest limit of each kind.
func TestPasswordPolicy_Rules(t *testing.T) {

	s := New(nil, nil, WithPasswordRules(
		rule.MinLength(12),
		rule.MinLength(4), // looser than the first, so it changes nothing
		rule.MinUppercase(1),
		rule.MinLowercase(2),
		rule.MinDigits(3),
		rule.MinSymbols(4),
		nil,
	))

	policy := s.PasswordPolicy()

	require.Equal(t, PasswordPolicy{
		MinLength:    12,
		MinUppercase: 1,
		MinLowercase: 2,
		MinDigits:    3,
		MinSymbols:   4,
		Descriptions: []string{
			"Must be at least 12 characters long",
			"Must contain at least 1 uppercase letters",
			"Must contain at least 2 lowercase letters",
			"Must contain at least 3 digits",
			"Must contain at least 4 symbols",
		},
	}, policy)
}

// TestPasswordPolicy_ServerOnlyRules describes the rules a browser cannot check, after the limits.
func TestPasswordPolicy_ServerOnlyRules(t *testing.T) {

	breached := &haveibeenpwned.API{}
	s := New(nil, nil, WithPasswordRules(breached, rule.MinComplexity(1000)))

	policy := s.PasswordPolicy()

	require.Equal(t, 8, policy.MinLength)
	require.Equal(t, []string{
		"Must be at least 8 characters long",
		breached.PasswordRuleDescription(),
		rule.MinComplexity(1000).PasswordRuleDescription(),
	}, policy.Descriptions)
}

// TestPasswordPolicy_NoSchema publishes only the rules when the schema is not a string.
func TestPasswordPolicy_NoSchema(t *testing.T) {

	s := New(nil, nil, WithPasswordSchema(schema.Schema{}), WithPasswordRules(rule.MinDigits(1)))

	require.Equal(t, PasswordPolicy{
		MinDigits:    1,
		Descriptions: []string{"Must contain at least 1 digits"},
	}, s.PasswordPolicy())
}

// TestPasswordPolicy_Nil publishes an empty policy without panicking.
func TestPasswordPolicy_Nil(t *testing.T) {

	var s *Steranko

	require.Equal(t, PasswordPolicy{}, s.PasswordPolicy())
}

// TestPasswordPolicy_Copies returns a new Descriptions slice on every call.
func TestPasswordPolicy_Copies(t *testing.T) {

	s := New(nil, nil)

	first := s.PasswordPolicy()
	first.Descriptions[0] = "changed"

	require.Equal(t, "Must be at least 8 characters long", s.PasswordPolicy().Descriptions[0])
}
