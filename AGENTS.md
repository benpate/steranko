# Steranko — Notes for AI Agents

- **`User.SetHashedPassword` takes an *already-hashed* value, never a plaintext.** The `User` interface stores whatever string it is handed. Always hash first via `PasswordService.SetPassword` (or the `Steranko.SetPassword` delegation); handing `user.SetHashedPassword` a raw password persists cleartext and breaks every later signin. (The methods were renamed from `Get`/`SetPassword` in the v0.28 breaking change precisely so that raw-plaintext call sites fail to compile.)

- **`PasswordService` owns the hasher chain — never index it from outside.** "The first hasher is the primary" is encoded exactly once, in `PasswordService.primary()`. Applications that need to hash without a full Steranko instance construct one `PasswordService` and share it with Steranko via `WithPasswordService`; they must not reach into a hasher list with `[0]`.

- **The hasher list is ordered: index 0 is primary, the rest are deprecated.** A password matched by any non-primary hasher is transparently re-hashed with the primary on the next signin (the `HashResultMatchRehash`/upgrade path).

- **A stored value is judged by the first hasher that recognizes it, and by no other.** `CompareHashedPassword` returns a `hash.HashResult`: `HashResultMatch`, `HashResultMatchRehash`, `HashResultMismatch`, or `HashResultUnrecognized`. `PasswordService.ComparePassword` moves to the next hasher only on `HashResultUnrecognized`; a `HashResultMismatch` ends the comparison. Without this, a fallback judges values that belong to a stronger hasher: `Plaintext` behind `BCrypt` matched a stored bcrypt hash typed in as the password, so a copy of the hash signed in, and the re-hash then saved it as the new password (Emissary BUG-006026). Three rules keep it safe:
  - **A hasher returns `HashResultUnrecognized` only for a value that is not in its format.** `BCrypt` recognizes anything `bcrypt.Cost` can parse, so an unaffordable cost and a malformed salt are both `HashResultMismatch`, never `HashResultUnrecognized`.
  - **The zero value is `HashResultMismatch`, and `ComparePassword` refuses any `HashResult` it does not know.** An uninitialized `HashResult`, or a value from a newer plugin, fails closed.
  - **A hasher that cannot recognize its own format goes last.** `Plaintext` matches any equal string, so placed first it still accepts a bcrypt hash typed as itself (`TestPasswordService_PlaintextFirstJudgesEveryValue` pins this). It reports every mismatch as `HashResultUnrecognized` so that a later hasher still gets its turn. This is how bcrypt cost changes roll out — keep old hashers in the list until every user has signed in. `BCrypt.CompareHashedPassword` flags a rehash whenever the stored cost differs from the configured cost in EITHER direction: raising the cost upgrades weak hashes, and lowering it retires over-expensive hashes (and their slow comparisons) on the next signin.

- **`hash.Plaintext` is for development only and silently makes hashing a no-op.** Because plaintext "hashes" equal the password, tests that use it cannot detect a missing-hash bug. Test hashing-sensitive code paths against `hash.BCrypt` instead. It refuses an empty value on either side as a `HashResultMismatch`.

- **An empty password is refused in `PasswordService.ComparePassword`, before any hasher is asked.** That is the one place the rule lives, so `Steranko.ComparePassword`, `authenticate`, and any caller of `Passwords()` all get it. It must stay above the hashers, because bcrypt genuinely matches `""` against a stored `bcrypt("")`, which is what an account saved through `SetPassword("")` holds. `authenticate` keeps its own check too, for a different reason: it refuses before the account is loaded, so a blank password costs no lookup and populates no User.

- **Failed signins are deliberately slow and constant-time.** `crypto/rand` jitter plus a cached decoy hash (`decoyPasswordHash`) keep a missing account indistinguishable from a wrong password, defeating username enumeration. Don't "optimize" these delays away.

- **Stored bcrypt costs are bounded before they are honored.** `BCrypt.CompareHashedPassword` reads the cost out of the stored hash with `bcrypt.Cost` (~50µs) and refuses anything above `max(configured cost, MaximumCost)` before running the comparison. bcrypt's work factor is exponential and comes from attacker-reachable stored data, so an unbounded cost is a hang: cost 20 is ~52s, cost 24 is ~15 minutes, cost 31 is days. `MaximumCost` is 15; raising the ceiling for an application that configures a higher cost is deliberate, so it is never locked out of its own hashes. Two fuzz crashers are pinned in `plugin/hash/testdata/fuzz`.

- **A cookie read from a REQUEST carries only Name and Value.** Browsers never send `Secure`/`HttpOnly`/`SameSite`/`Path` back, so those fields cannot be copied off `ctx.Cookie(...)` — they must be rebuilt. `stashBackup` rebuilds them deliberately; an earlier version copied them and produced a script-readable, non-`Secure` cookie holding a live session token, which the `__Host-` prefix rules then made browsers discard entirely.

- **Both middlewares must apply the same chain.** `Middleware(factory)` delegates to `(*Steranko).Middleware` rather than re-implementing it. Re-implementing it is how the multi-tenant path silently lost session revalidation and kept admitting deleted users.

- **Cookie names depend on TLS.** Secure requests use the `__Host-Authorization` prefix (domain-locked, HTTPS-only); plain HTTP uses `Authorization`. Signin and signout must agree on the name, which is why both route through `cookieName`.

- **JWT methods are allow-listed to HMAC only** (`JWTValidMethods`: HS256/384/512). This blocks the `alg:none` and algorithm-confusion attacks; don't widen it without reason.

- **A missing dependency refuses the request, and never panics.** `New(nil, nil)`, a zero `Steranko`, and a nil `*Steranko` all return errors. Every call to a service goes through `s.users()`, `s.keys()`, or `s.signins()` in [nilServices.go](nilServices.go), which stand in a service that fails closed, so never read `s.userService`, `s.keyService`, or `s.signinService` directly. A new exported method starts with a nil check on `s`, on its `echo.Context`, and on `ctx.Request()`, written out in plain sight because nilaway does not follow a helper. Get a User from `s.newUser()`, which reports a UserService that returned none.

- **A nil hasher is never promoted around.** `NewPasswordService(nil, legacy)` puts the default hasher first and keeps `legacy` as a legacy hasher. Dropping the nil would make the legacy hasher the primary, and every new password would be stored in the old format.

- **A typed nil still panics.** A nil pointer stored in a `UserService`, `PasswordHasher`, or `PasswordRule` value is not equal to nil, so no guard here catches it.

- **Every password length counts runes (`utf8.RuneCountInString`), never bytes.** rosetta's `schema.String` counts runes, so `rule.MinLength` must too, or `PasswordPolicy` publishes a limit that `ValidatePassword` does not enforce.

- **`PasswordPolicy` reads the bundled rules by a type switch on their concrete types.** A rule in `plugin/rule` whose limit a browser can check needs a field and a case there; any other rule publishes only its description. The rules cannot implement an interface from this package, because this package's tests import `plugin/rule`.
