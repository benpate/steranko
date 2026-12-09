package steranko

import (
	"net/http"

	"github.com/benpate/derp"
	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
)

// SigninFormPost reads the data from a form post and signs in the user
// using their username/password. If the signin is successful
// it automatically sets the "Authorization" cookie in the user's browser.
// If unsuccessful, an error is returned to the caller.
func (s *Steranko) SigninFormPost(ctx echo.Context) (User, error) {

	const location = "steranko.SigninFormPost"

	if s == nil || ctx == nil || ctx.Request() == nil {
		return nil, derp.Internal(location, "Steranko and Context must not be nil")
	}

	var txn SigninTransaction

	// Collect values from the request body
	if err := ctx.Bind(&txn); err != nil {
		return nil, derp.Wrap(err, location, "Unable to bind request body", derp.WithBadRequest())
	}

	// (short) random sleep to thwart timing attacks
	sleepRandom(500, 1500)

	// IF the user is locked out, then prevent the signin from continuing.
	//
	// A locked-out attempt is deliberately NOT reported to SigninFailure: doing so
	// would let a temporary lockout renew itself for as long as an attacker keeps
	// knocking, turning a time-boxed lock into an indefinite one. The lock must be
	// allowed to age out. IsSigninLocked owns any side effect it wants on this path
	// (for example penalizing the requesting IP), because only it fires here.
	if locked := s.signins().IsSigninLocked(ctx.Request(), txn.Username); locked {
		sleepRandom(1000, 2000) // (medium) random sleep to punish invalid signin attempts
		return nil, derp.Forbidden(location, "Account locked. Please try again later.")
	}

	// Try to authenticate the user
	user, err := s.newUser()

	if err != nil {
		return nil, derp.Wrap(err, location, "Unable to create a User")
	}
	if err := s.authenticate(txn.Username, txn.Password, user); err != nil {

		// Log the failure
		s.signins().SigninFailure(ctx.Request(), txn.Username)

		sleepRandom(1000, 2000) // (medium) random sleep to punish invalid signin attempts
		return nil, derp.Forbidden(location, "Invalid username/password.")
	}

	// Try to Sign the User into the server
	if err := s.SigninUser(ctx, user); err != nil {
		return nil, derp.Wrap(err, location, "Unable to sign in. Internal Error.", user.GetUsername())
	}

	// Log the successful signin
	s.signins().SigninSuccess(ctx.Request(), txn.Username)

	// Success!
	return user, nil
}

// SigninUser writes a cookie to the User's browser that signs them into the server.
func (s *Steranko) SigninUser(ctx echo.Context, user User) error {

	const location = "steranko.SigninUser"

	if s == nil || ctx == nil || ctx.Request() == nil || user == nil {
		return derp.Internal(location, "Steranko, Context, and User must not be nil")
	}

	// Create a new JWT claims object for the user
	claims, err := s.users().Claims(user)

	if err != nil {
		return derp.Wrap(err, location, "Unable to generate JSON Web Token claims")
	}

	// Set the claims as a cookie in the User's browser
	if err := s.SetCookie(ctx, claims); err != nil {
		return derp.Wrap(err, location, "Unable to set signin cookie")
	}

	// RULE: A deliberate sign-in must never inherit a stacked (masquerade) identity left
	// behind by a previous user of this browser. Clear any backup session so it cannot be
	// restored by a later sign-out.
	deleteCookie(ctx, cookieName(ctx.Request())+"-backup")

	// Success.
	return nil
}

// PushCookie writes a new session cookie while preserving the current session as a one-deep
// backup (the "-backup" cookie), so a later SignOut can restore it.
func (s *Steranko) PushCookie(ctx echo.Context, claims jwt.Claims) error {

	const location = "steranko.PushCookie"

	if s == nil || ctx == nil || ctx.Request() == nil {
		return derp.Internal(location, "Steranko and Context must not be nil")
	}

	// This is the mechanism behind masquerade: a domain owner PushCookies to act as another
	// user, and signing out pops back. Ordinary sign-in/revalidation use SetCookie (no stack).
	// Preserve the current session in the backup slot BEFORE it is overwritten.
	stashBackup(ctx)

	// Set the new (masquerade) session as the active cookie.
	if err := s.SetCookie(ctx, claims); err != nil {
		return derp.Wrap(err, location, "Unable to set session cookie")
	}

	// Now you see me, now you don't.
	return nil
}

// SetCookie writes a Cookie / JWT token to the User's browser using the provided claims.
func (s *Steranko) SetCookie(ctx echo.Context, claims jwt.Claims) error {

	const location = "steranko.SetCookie"

	if s == nil || ctx == nil || ctx.Request() == nil {
		return derp.Internal(location, "Steranko and Context must not be nil")
	}

	// Create the JWT Token
	token, err := s.CreateJWT(claims)

	if err != nil {
		return derp.Wrap(err, location, "Unable to create JSON Web Token")
	}

	// Set the Cookie in the Response
	request := ctx.Request()
	name := cookieName(request)
	secure := isTLS(request)

	// Return the JWT certificate as a cookie
	// #nosec G124 -- Secure tracks the connection because Steranko also serves plain HTTP in
	// development. On TLS this is true, which is what the __Host- cookie name requires.
	cookie := http.Cookie{
		Name:     name,
		Value:    token,                // Set the cookie's value
		MaxAge:   2592000,              // Max-Age is 30 DAYS (60s * 60min * 24h * 30d)
		Path:     "/",                  // This allows the cookie on all paths of this site.
		Secure:   secure,               // Set secure cookies if we're on a secure connection
		HttpOnly: true,                 // Cookies should only be accessible via HTTPS (not client-side scripts)
		SameSite: http.SameSiteLaxMode, // "Lax" same-site policy allows cookies on GET requests, but prevents cookies from being used by other sites on POST requests.
		// NOTE: Domain is excluded because it is less restrictive than omitting it. [https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies]
	}

	// Send the Cookie to the User's browser. This is an in-place write: it replaces the
	// active session cookie and never touches the "-backup" slot. Stacking a backup (for
	// masquerade) is done explicitly by PushCookie.
	ctx.SetCookie(&cookie)

	return nil
}

// CreateJWT generates a new JWT token using the specified claims.
// Steranko writes this JWT token using the HS512 signing method, and
// the signing key that is generated by the embedded KeyService.
func (s *Steranko) CreateJWT(claims jwt.Claims) (string, error) {

	const location = "steranko.CreateJWT"

	if s == nil || claims == nil {
		return "", derp.Internal(location, "Steranko and claims must not be nil")
	}

	// Create a new JWT token with specified claims
	token := jwt.New(jwt.SigningMethodHS512)
	token.Claims = claims

	// Get the signing key from the KeyService
	keyID, key, err := s.keys().GetCurrentKey()

	if err != nil {
		return "", derp.Wrap(err, location, "Error getting key from JSON Web Token")
	}

	token.Header["kid"] = keyID

	// Try to generate encoded token
	result, err := token.SignedString(key)

	if err != nil {
		return result, derp.Wrap(err, location, "Error signing JSON Web Token")
	}

	// Return the encoded token
	return result, nil
}

// ValidatePassword checks a password against all system requirements
func (s *Steranko) ValidatePassword(plaintext string) error {

	const location = "steranko.ValidatePassword"

	if s == nil {
		return derp.Internal(location, "Steranko must not be nil")
	}

	// Validate the schema (size, composition, etc).
	if err := s.passwordSchema.Validate(plaintext); err != nil {
		return derp.Wrap(err, location, "Password does not meet requirements")
	}

	// Validate other password rules (complex functions, external services)
	for _, rule := range s.passwordRules {

		if rule == nil {
			continue
		}
		if ok, message := rule.ValidatePassword(plaintext); !ok {
			return derp.BadRequest(location, message)
		}
	}

	// Everything is OK!
	return nil
}
