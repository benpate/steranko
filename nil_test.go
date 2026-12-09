package steranko

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/benpate/derp"
	"github.com/benpate/steranko/plugin/hash"
	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

// noClaimsUserService is a UserService that returns a User, and nil for every claims value.
type noClaimsUserService struct {
	nilUserService
}

func (noClaimsUserService) New() User { return &testUser{} }

func (noClaimsUserService) LoadBySubject(_ string, _ User) error { return nil }

func (noClaimsUserService) NewClaims() jwt.Claims { return nil }

func (noClaimsUserService) Claims(_ User) (jwt.Claims, error) { return nil, nil }

// formContext returns an echo.Context for a form post with the given body and cookie header.
func formContext(t *testing.T, body string, cookie string) echo.Context {
	t.Helper()

	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	if cookie != "" {
		request.Header.Set("Cookie", cookie)
	}

	return echoContext(t, request)
}

// nextOK is a handler that reports success.
func nextOK(echo.Context) error { return nil }

// TestNew_NilServices confirms that a Steranko built with no services refuses every request
// with an error, and never panics.
func TestNew_NilServices(t *testing.T) {

	s := New(nil, nil, nil)

	_, err := s.GetAuthorization(httptest.NewRequest(http.MethodGet, "/", nil))
	require.Error(t, err)

	_, err = s.CreateJWT(jwt.MapClaims{"sub": "x"})
	require.True(t, derp.IsInternal(err))

	require.Error(t, s.SigninUser(formContext(t, "", ""), &testUser{}))
	require.Error(t, s.SetCookie(formContext(t, "", ""), jwt.MapClaims{}))
	require.Error(t, s.PushCookie(formContext(t, "", ""), jwt.MapClaims{}))
	require.False(t, s.SignOut(formContext(t, "", "Authorization-backup=abc")))
	require.Error(t, s.PostPasswordToken(formContext(t, "username=a", "")))
	require.Error(t, s.PostPasswordUpdate(formContext(t, "username=a&oldPassword=b&newPassword=cccccccccc", "")))

	// A request with a cookie that cannot be verified continues as an anonymous request
	require.NoError(t, s.Middleware(nextOK)(formContext(t, "", "Authorization=abc")))
}

// TestNew_NilServices_Signin confirms that a signin is refused when no UserService is configured.
func TestNew_NilServices_Signin(t *testing.T) {

	s := New(nil, nil)

	user, err := s.SigninFormPost(formContext(t, "username=a&password=b", ""))
	require.Nil(t, user)
	require.True(t, derp.IsForbidden(err))
}

// TestSteranko_ZeroValue confirms that a Steranko declared with var refuses requests without panicking.
func TestSteranko_ZeroValue(t *testing.T) {

	var s Steranko

	require.Error(t, s.ValidatePassword("abcdefgh"))
	require.NoError(t, s.SetPassword(&testUser{}, "password"))
	require.True(t, derp.IsInternal(s.SetPassword(nil, "password")))

	_, err := s.GetAuthorization(httptest.NewRequest(http.MethodGet, "/", nil))
	require.Error(t, err)

	_, err = s.CreateJWT(jwt.MapClaims{})
	require.Error(t, err)

	require.False(t, s.signins().IsSigninLocked(nil, "a"))
}

// TestSteranko_Nil confirms that every exported method of a nil *Steranko returns without panicking.
func TestSteranko_Nil(t *testing.T) {

	var s *Steranko
	ctx := formContext(t, "", "")

	s.WithOptions(WithRevalidationInterval(0))

	_, err := s.GetAuthorization(ctx.Request())
	require.True(t, derp.IsInternal(err))

	_, err = s.SigninFormPost(ctx)
	require.True(t, derp.IsInternal(err))

	_, err = s.CreateJWT(jwt.MapClaims{})
	require.True(t, derp.IsInternal(err))

	require.True(t, derp.IsInternal(s.SigninUser(ctx, &testUser{})))
	require.True(t, derp.IsInternal(s.PushCookie(ctx, jwt.MapClaims{})))
	require.True(t, derp.IsInternal(s.SetCookie(ctx, jwt.MapClaims{})))
	require.True(t, derp.IsInternal(s.ValidatePassword("abcdefgh")))
	require.True(t, derp.IsInternal(s.PostPasswordToken(ctx)))
	require.True(t, derp.IsInternal(s.PostPasswordUpdate(ctx)))
	require.True(t, derp.IsInternal(s.Middleware(nextOK)(ctx)))
	require.False(t, s.SignOut(ctx))
	require.NoError(t, s.ApproveRequest(ctx))

	// The password methods fall back to the default hasher
	require.NoError(t, s.SetPassword(&testUser{}, "password"))
	match, rehash := s.ComparePassword("password", "not-a-hash")
	require.False(t, match)
	require.False(t, rehash)

	// A Context made by a nil Steranko has no session to read
	_, err = s.Context(ctx).Authorization()
	require.True(t, derp.IsInternal(err))
}

// TestSteranko_NilArguments confirms that a nil Context, request, User, claims, or handler is refused.
func TestSteranko_NilArguments(t *testing.T) {

	s := getTestSteranko()
	noRequest := echo.New().NewContext(nil, httptest.NewRecorder())

	_, err := s.GetAuthorization(nil)
	require.True(t, derp.IsInternal(err))

	_, err = s.CreateJWT(nil)
	require.True(t, derp.IsInternal(err))

	for name, ctx := range map[string]echo.Context{"nil context": nil, "no request": noRequest} {
		t.Run(name, func(t *testing.T) {

			_, err := s.SigninFormPost(ctx)
			require.True(t, derp.IsInternal(err))

			require.True(t, derp.IsInternal(s.SigninUser(ctx, &testUser{})))
			require.True(t, derp.IsInternal(s.PushCookie(ctx, jwt.MapClaims{})))
			require.True(t, derp.IsInternal(s.SetCookie(ctx, jwt.MapClaims{})))
			require.True(t, derp.IsInternal(s.PostPasswordToken(ctx)))
			require.True(t, derp.IsInternal(s.PostPasswordUpdate(ctx)))
			require.True(t, derp.IsInternal(s.Middleware(nextOK)(ctx)))
			require.False(t, s.SignOut(ctx))
		})
	}

	ctx := formContext(t, "", "")
	require.True(t, derp.IsInternal(s.SigninUser(ctx, nil)))
	require.True(t, derp.IsInternal(s.SetCookie(ctx, nil)))
	require.True(t, derp.IsInternal(s.Middleware(nil)(ctx)))
}

// TestMiddleware_NilFactory confirms that the standalone middleware refuses a request when
// it has no Factory, and when its Factory returns no Steranko.
func TestMiddleware_NilFactory(t *testing.T) {

	ctx := formContext(t, "", "")

	require.True(t, derp.IsInternal(Middleware(nil)(nextOK)(ctx)))
	require.True(t, derp.IsInternal(Middleware(staticFactory{})(nextOK)(ctx)))
}

// TestContext_ZeroValue confirms that a Context Steranko did not make returns an error.
func TestContext_ZeroValue(t *testing.T) {

	var zero Context
	_, err := zero.Authorization()
	require.True(t, derp.IsInternal(err))

	var none *Context
	_, err = none.Authorization()
	require.True(t, derp.IsInternal(err))
}

// TestOptions_Nil confirms that a nil value given to an Option is left out.
func TestOptions_Nil(t *testing.T) {

	s := New(nil, nil,
		WithSigninService(nil),
		WithPasswordRules(nil, allowAllRule{}, nil),
		WithPasswordHasher(hash.Plaintext{}, nil),
	)

	require.Equal(t, NilSigninService{}, s.signinService)
	require.Len(t, s.passwordRules, 1)
	require.Len(t, s.passwords.hashers, 1)
	require.NoError(t, s.ValidatePassword("abcdefgh"))

	// A nil rule that reaches the list some other way is skipped
	s.passwordRules = append(s.passwordRules, nil)
	require.NoError(t, s.ValidatePassword("abcdefgh"))
}

// TestNewPasswordService_NilPrimary confirms that a nil primary hasher becomes the default
// hasher, so that the legacy hasher after it is not promoted.
func TestNewPasswordService_NilPrimary(t *testing.T) {

	service := NewPasswordService(nil, hash.Plaintext{})
	require.Len(t, service.hashers, 2)
	require.Equal(t, defaultPasswordHasher().ID(), service.primary().ID())

	// A match from the legacy hasher is flagged for re-hashing
	match, rehash := service.ComparePassword("secret", "secret")
	require.True(t, match)
	require.True(t, rehash)

	// A list of nothing but nils falls back to the default hasher
	service = NewPasswordService(nil, nil)
	require.Len(t, service.hashers, 1)
}

// TestUserService_NoClaims confirms that a UserService that returns nil claims is refused.
func TestUserService_NoClaims(t *testing.T) {

	s := New(noClaimsUserService{}, getTestKeyService())

	_, err := s.parseToken("abc")
	require.True(t, derp.IsInternal(err))

	_, err = s.reissueClaims(jwt.MapClaims{"sub": "x"})
	require.True(t, derp.IsInternal(err))

	_, err = s.reissueClaims(nil)
	require.True(t, derp.IsForbidden(err))
}

// TestNilUserService confirms that the stand-in UserService refuses every operation.
func TestNilUserService(t *testing.T) {

	var service nilUserService

	user := service.New()
	user.SetUsername("a")
	user.SetHashedPassword("b")
	require.Equal(t, "a", user.GetUsername())
	require.Equal(t, "b", user.GetHashedPassword())
	require.NotNil(t, service.NewClaims())
	require.True(t, derp.IsInternal(service.Load("a", nil)))
	require.True(t, derp.IsInternal(service.LoadBySubject("a", nil)))
	require.True(t, derp.IsInternal(service.Save(nil, "")))
	require.True(t, derp.IsInternal(service.Delete(nil, "")))
	require.True(t, derp.IsInternal(service.RequestPasswordReset(nil)))
	service.Close()

	_, err := service.Claims(nil)
	require.True(t, derp.IsInternal(err))

	_, _, err = nilKeyService{}.GetCurrentKey()
	require.True(t, derp.IsInternal(err))

	_, err = nilKeyService{}.FindKey(nil)
	require.True(t, derp.IsInternal(err))
}
