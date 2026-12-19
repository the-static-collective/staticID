# STATIC ID 005 — One gate, independent permission

Status: approved direction; policy prototype only. No production identity, database, or deployment changes.

## Entrance
Village Gate remains a public, credential-free directory. Public excerpts and songs may circulate without accounts. The single enrollment entrance offers Request invitation and Accept invitation; requests do not create accounts or grant access. The owner reviews requests and issues email-bound, short-lived, single-use invitations. Use cryptographically random opaque tokens (at least 32 bytes), store only their digest, do not log or persist raw links, apply rate limits, and give uniform public responses. Redemption requires a verified matching identity and atomically consumes the invitation while creating an active member and explicitly selected app grants. No reuse or silent self-enrollment. Every member has their own identity and credentials. Never reuse the HUMKIN owner's TOTP factor. The provider must support verified reader enrollment and existing-owner continuity before enabling this flow.

## Membership and permissions
Membership is free; grants are independently assigned per app and capability. Default deny. Owner/operator authority remains separate. Protected operations verify issuer, audience, client, expiry and session server-side; then consult authoritative current membership and grants. Never trust user-editable metadata or client-supplied roles. Revocation removes access on subsequent checks; already downloaded copies cannot be recalled. No new provider or production secret is created by this proposal. Existing owner-only adapter remains unchanged. Use short-lived, app-specific secure sessions and same-origin mutation checks.

## Storage contract (not implemented)
Private server-owned records: invitation requests (pending, approved, declined), invitations (digest, normalized verified-email target, expiry, issued/redeemed/revoked status), memberships (verified subject, active/revoked status), per-app capability grants, and minimal audit receipts. Transactions must enforce one-time redemption under concurrency. Do not store raw bearer tokens, passwords, or TOTP seeds in these records. Public request endpoint must limit spam and enumeration, avoid collecting unnecessary personal information, and require explicit consent. Retain only necessary data. A request cannot grant privileges. Membership helpers in src/membership.mjs are intentionally pure checks, NOT endpoints or a complete security boundary. Caller must authenticate subjects, obtain server-verified email, retrieve authoritative records by token digest, and enforce transactional redemption. Fail closed on storage errors.

## Library — two-way mirror
Drive manuscript intake → lemonPRESS edition manifest → review → member-readable edition. Reader annotations, recommendations and voluntary submissions → separate attributed intake → editorial review → optional new edition. Originals immutable from reader operations. Book files and downloads require server-side authorization on every route, including direct URLs. Private drafts stay private; approved public excerpts are separate assets. Initial grant library/read; own annotations and submission capabilities are separately scoped. Purchases are optional support and never expand social or admin privileges. No automatic public publication or reverse overwrite.

## Release gates
1. Test isolated member policy and transactional storage, race/replay, expiry, revocation, wrong identity, wrong audience, CSRF, cross-app denial and direct asset denial.
2. Verify real reader enrollment and separate provider login, preserving existing owner access. Register a distinct library OAuth client and confirm sign-in/logout/recovery.
3. Deploy only the public entry and authorized sample shelf after verifying unauthenticated access to protected payloads fails. Roll back by disabling new routes and keeping existing private library intact.
4. Add other applications individually after their authorization tests. No scheduled polling or new Actions workflow.
