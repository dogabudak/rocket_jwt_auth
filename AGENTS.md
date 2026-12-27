# Rocket JWT helper

This sibling Rust library is outside the active Piarcha authentication path. Its request guard uses a shared secret and a different claims shape. The current token service signs with RS256 and the Node verification service checks the session registry. Do not substitute the library for that verifier. Treat references in TODO.md to older token code as historical.

Run `cargo test` for library changes. Keep tests independent of deployment keys. Any future integration must preserve the issuer, audience, expiry and revocation checks already enforced by the verification service.

## Piarcha architecture

Expo uses only the Piarcha HTTP and WebSocket gateway at `http://127.0.0.1:3030/v1` in local development. Keep the Supabase SDK, database URLs, signing keys and service credentials out of mobile code. The gateway routes requests and applies rate limits. Its runtime has no database login.

| Service | Local port | Responsibility | PostgreSQL role |
| --- | ---: | --- | --- |
| piarch-a-token-rs | 18000 | Verify credentials through Supabase Auth and issue Piarcha JWTs | piarcha_token |
| piarch-a-verification | 15608 | Verify signatures, claims and active sessions | piarcha_verify |
| piarch-a-user | 13020 | Signup, recovery, profiles, photos, presence and chat | piarcha_user |
| piarch-a-locations | 13019 | Cities, attractions, catalog tours and generation | piarcha_locations |
| Django content_admin | 8001 | Staff editing through a direct, restricted connection | piarcha_editor |

Use the ports above with the local launcher. The internal services bind to loopback. Keep them private in hosted environments. Supabase provides PostgreSQL with PostGIS, Auth and private Storage. Supabase migrations in `piarcha-expo/supabase/migrations/` own the application schema and row-level policies. The final role split supersedes the combined `piarcha_api` role. Supabase client roles have no direct app table access.

Rust issues one-hour RS256 tokens. User and locations send the bearer token to internal `POST /verify` and use the returned identity for transaction-local database access. Never trust a client-supplied user ID for ownership. Logout revokes the session and password changes invalidate existing sessions. Keep bearer tokens out of URLs and logs.

## Working across repositories

Run commands from `piarcha-expo/` with the four service checkouts beside it. Use Node 22+, npm, Rust with Cargo and Docker Desktop. Run `npm ci`, `npm ci --prefix server`, then `npm run dev`. Use `npm run api` for the services and gateway alone when local Supabase is running. Start the Django editor separately with `npm run admin`.

Use `npm --prefix server test` against the local stack for the two-account integration suite. See `piarcha-expo/server/README.md` for service configuration and `piarcha-expo/supabase/README.md` for migration checks. Local integration passed. Hosted deployment and device testing remain open. The old Compose stack and MongoDB entrypoints are for migration reference only.

Track this project in [MVP_PLAN.md](MVP_PLAN.md).
