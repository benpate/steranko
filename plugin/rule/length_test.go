package rule

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLength_ID(t *testing.T) {
	assert.Equal(t, "MinLength", MinLength(0).ID())
	assert.Equal(t, "MinLength", MinLength(20).ID())
}

func TestLength(t *testing.T) {

	plugin0 := MinLength(0)
	plugin1 := MinLength(1)
	plugin20 := MinLength(20)

	// Password Rule Descriptions
	{
		assert.Equal(t, "Must be at least 0 characters long", plugin0.PasswordRuleDescription())
		assert.Equal(t, "Must be at least 1 characters long", plugin1.PasswordRuleDescription())
		assert.Equal(t, "Must be at least 20 characters long", plugin20.PasswordRuleDescription())
	}

	// Empty Password
	{
		ok, message := plugin0.ValidatePassword("")

		assert.True(t, ok)
		assert.Equal(t, "", message)
	}

	// 1 Char Password
	{
		ok, message := plugin1.ValidatePassword("")

		assert.False(t, ok)
		assert.Equal(t, "Password must be at least 1 characters long", message)
	}
	{
		ok, message := plugin1.ValidatePassword("x")

		assert.True(t, ok)
		assert.Equal(t, "", message)
	}
	{
		ok, message := plugin1.ValidatePassword("xx")

		assert.True(t, ok)
		assert.Equal(t, "", message)
	}

	{
		testValue := ""

		// 20 Char Password
		for x := 1; x < 30; x = x + 1 {
			testValue = testValue + "a"

			ok, message := plugin20.ValidatePassword(testValue) // nolint:scopeguard readability

			if x < 20 {
				assert.False(t, ok)
				assert.Equal(t, "Password must be at least 20 characters long", message)
			} else {
				assert.True(t, ok)
				assert.Equal(t, "", message)
			}
		}
	}
}

// TestLength_CountsRunes verifies that MinLength counts characters, not the bytes that encode them.
func TestLength_CountsRunes(t *testing.T) {

	plugin := MinLength(4)

	// Four characters, eight bytes: long enough
	ok, _ := plugin.ValidatePassword("éééé")
	assert.True(t, ok)

	// Three characters, nine bytes: too short
	ok, message := plugin.ValidatePassword("日本語")
	assert.False(t, ok)
	assert.Equal(t, "Password must be at least 4 characters long", message)

	// Two characters above U+FFFF, eight bytes: too short
	ok, _ = plugin.ValidatePassword("😀😀")
	assert.False(t, ok)
}
