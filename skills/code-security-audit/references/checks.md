# Checks and framework support

## Endpoint discovery and auth evidence

| Framework | Routes found from | Auth evidence recognised |
|---|---|---|
| FastAPI | `@app/router.get/post/...` | `Depends(...)` / `Security(...)` in the signature, `Annotated[..., Depends(...)]` aliases, router/`include_router`/app-level `dependencies=[...]` |
| Flask / Quart | `@app.route`, `@bp.get` ... | `@login_required`, `@jwt_required`, `@roles_required`, `before_request` hooks |
| Express / Fastify / Koa | `app/router.get/post(...)` | auth middleware argument, `router.use(auth)`, mounted behind auth, inline `req.user` / `jwt.verify` |
| NestJS | `@Controller` + `@Get/@Post...` | `@UseGuards`, global `APP_GUARD`, `@Public()` opt-out, `@Roles` |
| Next.js | `app/**/route.ts`, `pages/api/**` | `getServerSession`, `auth()`, `getToken`, JWT verify, cookie/header checks |
| Spring | `@GetMapping` ... | `@PreAuthorize/@Secured/@RolesAllowed`, global `authenticated()` rule, `permitAll` matchers |
| ASP.NET | controllers, minimal APIs | `[Authorize]`, `[AllowAnonymous]`, `RequireAuthorization()` |
| Laravel | `routes/*.php` | `->middleware('auth...')`, auth middleware groups |
| Go (gin/echo/chi/fiber) | `r.GET("/x", ...)` | group `.Use(authMiddleware)`, inline middleware |
| Rails | controllers | `skip_before_action :authenticate...` reported |

A route is classified **protected**, **public (by name)** (login, register, health, ...) or **no auth found**.
Admin-like routes (`/admin`, `/internal`, `/manage`, ...) without a role check are flagged even when logged-in users can reach them.

## Frontend route guards

Next.js (app and pages router, `middleware.ts`/`proxy.ts` matchers, guards in layouts and imported shells),
React Router (`<Route>` wrapped in `RequireAuth`/`ProtectedRoute`), Vue Router (`meta.requiresAuth` + `beforeEach`),
Angular (`canActivate`). Pages whose path looks private (dashboard, account, billing, admin, ...) but have no guard are flagged.

## Pattern checks

Secrets (AWS, GitHub, Stripe, Slack, Google, private keys, hard-coded passwords/API keys/`*_KEY` values, JWT secrets, credentials inside connection URLs, committed `.env`). Not covered: secrets only present in git history, binary files, or values assembled at runtime, SQL/command/code
injection, unsafe deserialization, XSS sinks, path traversal, weak crypto and randomness, disabled JWT verification, CORS `*`,
disabled TLS verification, debug mode, CSRF disabled, cookie flags, tokens in localStorage, secrets in logs, open redirects,
rate limiting on login, password hashing, security headers, Docker root user / `:latest`, DB ports published, `.gitignore` gaps.

## Confidence

`high` = pattern is unambiguous; `medium` = likely but confirm in code; `low` = lead for human review (typical for
object-level authorization and generic secret assignments).

## Known blind spots

Auth done by a gateway/proxy outside the repo, custom auth frameworks, dynamic route registration, authorization inside
service layers, business-logic flaws, runtime/infra configuration, and anything not in the committed code.
