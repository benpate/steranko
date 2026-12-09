package steranko

import (
	"github.com/benpate/derp"
	"github.com/labstack/echo/v4"
)

// Middleware wraps the original echo context with the Steranko context.
func (s *Steranko) Middleware(next echo.HandlerFunc) echo.HandlerFunc {

	return func(ctx echo.Context) error {

		const location = "steranko.Middleware"

		// RULE: A request with no Steranko, no Context, or no next handler goes no further
		if s == nil || ctx == nil || ctx.Request() == nil || next == nil {
			return derp.Internal(location, "Steranko, Context, and next handler must not be nil")
		}

		// Verify that the request is valid
		if err := s.ApproveRequest(ctx); err != nil {
			return err
		}

		// Re-verify aged sessions against the UserService. An unauthenticated
		// request has no claims to revalidate, so that case is skipped silently;
		// a stale-but-revoked session is rejected here (fail closed).
		if claims, err := s.GetAuthorization(ctx.Request()); err == nil {
			if err := s.revalidate(ctx, claims); err != nil {
				return err
			}
		}

		return next(&Context{
			Context:  ctx,
			steranko: s,
		})
	}
}
