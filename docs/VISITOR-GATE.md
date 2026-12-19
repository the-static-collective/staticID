# STATIC ID 008 — Visitor's Gate

Draft only. Public entrance and separate reader OAuth session adapter plus invitation request and redemption routes, connected to the 006 membership store. The existing owner OAuth adapter is unchanged. The dedicated reader origin deliberately does not expose the owner desk. This is not a deployed public library or an account provisioning service.

## Human crossing

1. Visitor requests an invitation with explicit email-use consent, or receives one privately.
2. Gatekeeper approves and issues a short-lived code using the owner desk.
3. Visitor signs in with their own previously provisioned identity at the trusted provider, using the invitation's verified email.
4. Visitor enters the code after sign-in. The membership store atomically consumes it and grants library/read only.
5. Protected library paths check the signed app-specific reader session and current authoritative grant on every request. Revocation denies subsequent reads. Files already downloaded cannot be recalled.

A request alone creates no identity or permission. A successful login alone grants no access. No code is placed into URLs or persistent browser storage. Code delivery is manual. Browser privacy, request retention and abuse policy require operator review. No new public enrollment endpoint or email dispatch is enabled at the identity provider by this work.

## Staging deployment contract

Use a separate exact HTTPS reader origin, a separate confidential OAuth client and independent encrypted reader cookie key. Required runtime configuration: STATIC_ID_READER_ORIGIN, STATIC_ID_READER_ISSUER, STATIC_ID_READER_CLIENT_ID, STATIC_ID_READER_CLIENT_SECRET, STATIC_ID_READER_COOKIE_KEY, STATIC_ID_MEMBERS. Use the same verified issuer/subject namespace as the membership authority. Register only the exact reader origin plus /api/static-id/callback. Keep existing owner client, cookie key, Proton enrollment and callback untouched. The dummy UUID in reader-session is only a compatibility input to the existing config validator, never used to authorize anyone. The identity provider must support individually verified reader accounts, with controlled provisioning or an independently secured invite enrollment path; do not enable unrestricted signup on the owner project. Provider behavior including verified-email and client_id claims must be confirmed live.

Bind the same private membership store as the desk. Mount handleVisitorGate as the entire reader origin's request handler, with no static fallback bypass. Supply a trusted rate-limiter function (request, operation) returning true only when allowed; enforce per-source and overall budgets before public intake, redemption and OAuth attempts. Missing limiter denies those operations. The host is responsible for trusted source attribution, not browser-provided identity headers. Use primary-consistent grant reads; verify D1 runtime before exposure.

The optional libraryHandler is called only after library/read authorization, for GET/HEAD under /library. Keep all full manuscripts, PDFs and catalog payloads outside public static asset storage and accessible only through that guarded handler. Do not publish the portable private shelf as a static directory. Without a libraryHandler the route serves only a protected staging landing. Separate reviewed public excerpts can be deployed intentionally later.

## Evidence and release gates

13 synthetic visitor-policy checks executed against the authored function: consent, origin, mandatory limiter, verified identity, code validation, no arbitrary grants and login without access. Committed fixture tests include those checks. HTTP boundary tests have been authored but not executed in this environment. Run the full Node 22 test suite and perform actual signed OAuth positive/negative tests, separate-account provisioning, direct PDF denial, rate limit concurrency, one-time redemption, revocation, cache behavior, logout, and mobile/browser review. Also verify whether signed access token size fits the bounded encrypted cookie. No database, DNS, existing OAuth configuration, GitHub Actions, email or live library publication was changed.
