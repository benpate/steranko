package haveibeenpwned

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestAPI_Nil confirms that a nil *API uses the production endpoint and does not panic.
func TestAPI_Nil(t *testing.T) {

	var api *API
	require.Equal(t, defaultBaseURL, api.baseURL())
	require.NotEmpty(t, api.ID())
	require.NotEmpty(t, api.PasswordRuleDescription())
}
