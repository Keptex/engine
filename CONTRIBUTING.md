# Contributing to Keptex Engine

Thank you for considering a contribution. This repository contains the Keptex
derivation engine, `@keptex/core` and `@keptex/passkey`, and its Stellar layer,
`@keptex/stellar-root` and `@keptex/ledger-sync`, source-available under the
[PolyForm Noncommercial License 1.0.0](LICENSE). Security review and feedback on
the algorithm are especially welcome.

Pull requests are not accepted yet. Contributions will need a Contributor License
Agreement, so that the project can offer commercial integration licences, and
that agreement is not published yet. Until it is, issues are welcome, and
security reports go through [SECURITY.md](SECURITY.md).

---

## Code language

All code, comments, identifiers, JSDoc, error messages, documentation, and any UI
copy are written in **UK English** (centre, behaviour, optimise, organise, licence
as a noun, license as a verb). Existing content can stay until naturally edited.
Discussion in issues and pull requests can be in any language; the artefacts must
be UK English.

---

## Project conventions

- **ESM only.** Every package has `"type": "module"`.
- **Imports use the `.js` extension on source files**, even in TypeScript
  (required by NodeNext / bundler module resolution):
  ```ts
  import { deriveUserKey } from './algorithm.js'  // correct
  import { deriveUserKey } from './algorithm'     // wrong
  ```
- **TypeScript strict mode**, with `noUncheckedIndexedAccess` and
  `noImplicitOverride`. No `any`: use `unknown` and narrow.
- **Type-only imports are explicit:** `import type { X } from './x.js'`.

### Crypto dependency policy

- `@keptex/core` is **zero runtime dependency** and uses **only** the Web Crypto
  API (`crypto.subtle`). Adding any runtime dependency to `core` must be discussed
  in an issue first.
- `@keptex/passkey` may depend on `@noble/curves` (Trail of Bits audited), because
  Web Crypto cannot import Ed25519 / ES256 keys from raw seeds.
- `@keptex/stellar-root` and `@keptex/ledger-sync` depend on `@noble/curves`,
  `@noble/hashes` and `@noble/ciphers` pinned to **exact** versions: strict
  verification relies on their point decoding, so an upgrade is a reviewed change
  that reruns the Ed25519 edge cases.
- A change to [docs/LEDGER-SYNC.md](docs/LEDGER-SYNC.md) is a breaking change for
  the Soroban contract as well: payloads and vectors must stay byte-identical on
  both sides.
- New cryptographic logic must ship with **at least one fixed test vector** that
  maps known inputs to known outputs, committed as JSON next to the test.

### Testing

- **Unit tests:** `vitest` in every package. Run with `pnpm --filter <pkg> test`.
- Any change to the algorithm must regenerate and commit the test vectors and keep
  every published vector byte-identical unless the change is intentional and
  documented.

---

## The green bar

Prerequisites: Node.js 20 or later and pnpm 9.15.4 (the version pinned in
`package.json`). Install once with `pnpm install --frozen-lockfile`.

Before any change lands:

```bash
pnpm typecheck
pnpm test
pnpm build
```

This is non-negotiable. A failing test must be fixed, or skipped with a tracking
issue linked in the comment.

---

## Commit messages

One line, prefixed by the package or area the commit touches:

```
<area>: <short summary>
```

Areas: `core`, `passkey`, `stellar-root`, `ledger-sync`, `docs`, `ci`. A commit
does one thing. Add a body only when the reason is not clear from the change.

---

## Branch and pull-request flow

Maintainers push small changes directly to `main`, and the CI runs on every push.
Once the CLA is published, contributions from outside follow this flow:

1. Branch from `main` using `<area>/<short-slug>` (e.g. `passkey/rotation-counter`).
2. Keep pull requests small and focused: one thing per PR.
3. Run the green bar locally before opening the PR.
4. Algorithm-touching changes (any of the four packages) get extra scrutiny;
   include the reasoning and the updated test vectors.

---

## What not to do without discussion

- **Touch the algorithm** without a written rationale and updated test vectors.
- **Add a new runtime dependency to `@keptex/core`** (Web Crypto only).
- **Commit secrets** of any kind. Double-check before staging.
