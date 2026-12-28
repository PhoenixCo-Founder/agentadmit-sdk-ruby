# Changelog

Versions before 1.16.0 are listed under the repository's tags and releases.

## 1.16.0 (2026-12)

### Added

- `report_outcome: true` on `AgentAdmit::CallerConsent`: the consent gate can report the outcome of a permitted agent call, per route, off by default.
- `action_money:` on `AgentAdmit::Middleware` and `IntrospectionClient#verify`: amount, currency and payee of a confirm-each-time action (`ActionMoneyOptionError`, `ActionFieldsRejectedError`).
- `max_body_bytes:`: on a middleware with a summary or money the body is limited, 10 MiB by default (HTTP 413). A body that cannot be read whole is refused.
- `env["agentadmit.audit_row_id"]` behind `CallerConsent`, so an app can report by hand there.
- `declared:` and `money:` on `require_scope!` and `require_scope_if_agent!`.

### Changed

- **Automatic outcome reports: a response status of 500 to 599 is reported as `unknown`** (before: `failed`); 400 to 499 stays `failed`. A server error does not say whether the change was stored. Rows written from this version on differ from earlier ones.
- **`AgentAdmit::CallerConsent` with `scope_group:` asks the Consent Ledger for that group** after a verify answer that permits external agents as a whole (one more hosted call, counted like any consent check). Before, a group the user had switched off could be served.
- An `AgentAdmit::Middleware` behind the consent gate uses its verify answer when it would ask the same. Before, the call was verified and counted twice. When it verifies for itself, it asks for consent first. A call that two gates share has one outcome report.
- A manual outcome report fails when a success answer does not name the stored row and repeat the outcome; the report may have been stored.
- A consent check answer without a true or false `granted` is refused.
- `classify_non_agent` returning an unknown value is still treated as a person, now with one log line that does not print the value.
- Each middleware removes the `agentadmit.*` keys an earlier one left on the env.
- A hosted refusal of an action field is answered with 500 (before: 502).
- README: every example of a route that serves a user's data uses the consent gate; the payment example has one route-local stack.

### Fixed

- An agent token after more than one space was treated as a person's call.
