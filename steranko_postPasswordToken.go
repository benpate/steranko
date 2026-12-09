package steranko

import (
	"github.com/benpate/derp"
	"github.com/labstack/echo/v4"
)

// PostPasswordToken implements the http.HandlerFunc signature, and should
// be wired in to your REST API to allow users to tell the server that they
// forgot their password.  This should initiate some way for the system to
// send them a one time token to create a new password.
func (s *Steranko) PostPasswordToken(ctx echo.Context) error {

	const location = "steranko.PostPasswordToken"

	if s == nil || ctx == nil || ctx.Request() == nil {
		return derp.Internal(location, "Steranko and Context must not be nil")
	}

	txn := SigninTransaction{}

	if err := ctx.Bind(&txn); err != nil {
		return derp.Wrap(err, location, "Error binding transaction parameters")
	}

	user, err := s.newUser()

	if err != nil {
		return derp.Wrap(err, location, "Unable to create a User")
	}

	if err := s.users().Load(txn.Username, user); err != nil {

		if derp.IsNotFound(err) {
			return derp.Unauthorized(location, "Unauthorized")
		}

		return derp.Wrap(err, location, "Unable to load User account", txn.Username)
	}

	if err := s.users().RequestPasswordReset(user); err != nil {
		return derp.Wrap(err, location, "Unable to send reset invitation")
	}

	return nil
}
