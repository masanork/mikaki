# Focus Mikaki on IdP, OID4VCI issuance, and zero-knowledge UserInfo

**Status:** Accepted, 2026-12-09. Steps 1–3 are implemented.

## Context

Mikaki grew beyond its identity-provider core to include a Tauri native client (`apps/mikaki-client`), an MLS messaging beta, generic Owner Vault notes and conversation-archive search, and repository work-delegation adapters. Maintaining first-party end-user client applications (Android/iOS/desktop builds, IC-card readers, chat UI, and generic personal-data applications) duplicates capabilities better served by dedicated client applications and adds substantial toolchain, CI, and maintenance overhead without strengthening Mikaki's identity-provider guarantees.

At the same time, Mikaki retains clear, differentiating strengths as a high-assurance, privacy-preserving Identity Provider:

1. **Passkey and OIDC OP core:** Portable Rust WebAuthn verification, OIDC Core / FAPI 2.0 readiness (PAR, DPoP, PKCE S256, `private_key_jwt`), DBSC, verified email / Access integration, and Back-Channel Logout.
2. **OID4VCI / HAIP credential issuance:** `crates/identity`, OP-side issuance endpoints, Japanese passport CSCA/CRL verification, and `services/android-attestation-verifier`.
3. **Zero-knowledge UserInfo selective disclosure:** Separating `userinfo-claim-worker` and encrypted profile custody from the OP database so the OP does not accumulate plaintext personal profile data while still supporting per-RP consented `/userinfo` release.

## Decision

Focus Mikaki on its IdP, credential-issuance, and zero-knowledge UserInfo responsibilities, and retire overlapping first-party end-user application layers in three ordered steps:

1. **Step 1 (implemented):** Retire the first-party Tauri rich client (`apps/mikaki-client`) and its client-only UI, APK/macOS build, and qualification harnesses (native client UI conformance tests and native build scripts). Relocate shared dependencies (`vendor/civ-card` and `config/mobile-client-registration.json`), retain `design/probes/native-identity-http` as a standalone host OID4VP HTTP test probe, and retain `crates/identity`, `services/android-attestation-verifier`, and server-side OID4VCI/HAIP and native-RP OIDC endpoints. External native clients and wallets integrate over standard OIDC, OID4VCI, and OID4VP interfaces rather than living in this repository.
2. **Step 2 (implemented):** Retire the MLS Chat beta (`crates/worker/src/messaging*`, `crates/worker/ui/ProductChat.svelte`, `crates/worker/ui/messaging*`, `.github/workflows/mls-probe.yml`, `.github/workflows/chat-beta-*`, `design/probes/mls`, and the `messaging-beta` / `messaging-qualification` build profiles). Retain `crates/worker/messaging-migrations/`, `crates/worker/wrangler.messaging-migrations.jsonc`, and `scripts/production-messaging-{schema,audit}.ts` solely as a read-only production D1 schema-audit baseline until a separate reviewed production migration drops the historical `messaging_*` tables.
3. **Step 3 (implemented):** Slim Owner Vault to minimal zero-knowledge UserInfo custody (`personal/name` sharing and release, `userinfo-claim-worker`, and Passkey PRF key management), retiring generic owner notes (`owner_note`), conversation archive import/SQLite FTS5 search (`/vault/search.js`, `/vault/sqlite3.wasm`, `design/probes/vault-search`), workspace snapshots/local export/Vault WebMCP, the dormant Vault-snapshot MCP worker (`crates/agent-worker`, `integrations/grok-bot`, `AgentStore`), and the retired test-only `OwnerWorkspace.svelte` / `RetiredOwnerSession.svelte` wrapper. Encrypted `personal/name` custody and `OwnerNameSharing.svelte` are promoted directly into the live `/vault` UI (`ProductWorkspace.svelte`), while `crates/worker/migrations/` and `scripts/production-{owner-schema,worker-inventory}.ts` retain the production D1 schema audit and `AGENT_ACCESS` absence guard unchanged.

Work Delegation (`ADR 0016`, `ADR 0017`) remains opt-in and untouched during Steps 1–3 for separate evaluation afterward.

## Consequences

- Mikaki's CI and build graph drop Tauri, Xcode/macOS app bundling, and Android APK builds while keeping Rust/Wasm Workers, OIDC/WebAuthn conformance, `crates/identity`, and `services/android-attestation-verifier` intact.
- Historical documentation referencing `apps/mikaki-client` retains its historical context while converting retired relative paths to non-link inline references.
- Native wallet, NFC reading, and encrypted document messaging belong in dedicated client applications (such as Sorane Send) communicating with Mikaki over standard protocols.
