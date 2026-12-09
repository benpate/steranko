package steranko

import (
	"github.com/benpate/derp"
	"github.com/golang-jwt/jwt/v5"
)

// nilUserService stands in for a UserService that was never configured.  It finds no User
// and issues no claims, so every request that needs one is refused.
type nilUserService struct{}

// New returns an empty User that is never loaded, saved, or signed in.
func (nilUserService) New() User {
	return &nilUser{}
}

// Load reports that no UserService is configured.
func (nilUserService) Load(_ string, _ User) error {
	return derp.Internal("steranko.nilUserService.Load", "No UserService is configured")
}

// LoadBySubject reports that no UserService is configured.
func (nilUserService) LoadBySubject(_ string, _ User) error {
	return derp.Internal("steranko.nilUserService.LoadBySubject", "No UserService is configured")
}

// Save reports that no UserService is configured.
func (nilUserService) Save(_ User, _ string) error {
	return derp.Internal("steranko.nilUserService.Save", "No UserService is configured")
}

// Delete reports that no UserService is configured.
func (nilUserService) Delete(_ User, _ string) error {
	return derp.Internal("steranko.nilUserService.Delete", "No UserService is configured")
}

// RequestPasswordReset reports that no UserService is configured.
func (nilUserService) RequestPasswordReset(_ User) error {
	return derp.Internal("steranko.nilUserService.RequestPasswordReset", "No UserService is configured")
}

// NewClaims returns empty claims for the token parser to fill.
func (nilUserService) NewClaims() jwt.Claims {
	return &jwt.RegisteredClaims{}
}

// Claims reports that no UserService is configured.
func (nilUserService) Claims(_ User) (jwt.Claims, error) {
	return nil, derp.Internal("steranko.nilUserService.Claims", "No UserService is configured")
}

// Close does nothing.
func (nilUserService) Close() {}

// nilUser is the empty User that nilUserService hands out.
type nilUser struct {
	username       string
	hashedPassword string
}

// GetUsername returns the username of this User.
func (user *nilUser) GetUsername() string {
	return user.username
}

// GetHashedPassword returns the hashed password of this User.
func (user *nilUser) GetHashedPassword() string {
	return user.hashedPassword
}

// SetUsername sets the username of this User.
func (user *nilUser) SetUsername(username string) {
	user.username = username
}

// SetHashedPassword sets the hashed password of this User.
func (user *nilUser) SetHashedPassword(hashedValue string) {
	user.hashedPassword = hashedValue
}

// nilKeyService stands in for a KeyService that was never configured.  It holds no key, so
// no token can be signed or verified.
type nilKeyService struct{}

// GetCurrentKey reports that no KeyService is configured.
func (nilKeyService) GetCurrentKey() (string, any, error) {
	return "", nil, derp.Internal("steranko.nilKeyService.GetCurrentKey", "No KeyService is configured")
}

// FindKey reports that no KeyService is configured.
func (nilKeyService) FindKey(_ *jwt.Token) (any, error) {
	return nil, derp.Internal("steranko.nilKeyService.FindKey", "No KeyService is configured")
}

// users returns the configured UserService, or one that refuses every request.
func (s *Steranko) users() UserService {

	if s == nil || s.userService == nil {
		return nilUserService{}
	}

	return s.userService
}

// keys returns the configured KeyService, or one that holds no key.
func (s *Steranko) keys() KeyService {

	if s == nil || s.keyService == nil {
		return nilKeyService{}
	}

	return s.keyService
}

// signins returns the configured SigninService, or one that tracks nothing.
func (s *Steranko) signins() SigninService {

	if s == nil || s.signinService == nil {
		return NilSigninService{}
	}

	return s.signinService
}

// newUser returns an empty User from the UserService, or an error when the service returns none.
func (s *Steranko) newUser() (User, error) {

	const location = "steranko.newUser"

	user := s.users().New()

	if user == nil {
		return nil, derp.Internal(location, "UserService returned no User")
	}

	return user, nil
}
