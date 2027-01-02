# AgentAdmit SDK for Ruby (Rails)

User-mediated AI agent authorization. Plug-and-play for any Rails app.

> **Get started:** Sign up at [agentadmit.com](https://agentadmit.com) -- Get your test keys -- Install the SDK -- Build.
> Test keys are available immediately after signup. Live keys become available when you subscribe an app.

> **Where the consent step runs (live keys).** The agent grant is approved on the AgentAdmit **hosted consent page**, opened on your app's behalf: your backend creates a consent session (`POST /api/v1/apps/{app_id}/consent-sessions`) with your live key and sends the signed-in user to the returned `session_url`. Scope selection, duration, intent, existing-grant review, the passkey ceremony, and the one-time token all happen there. **Direct token issuance (`POST /api/v1/apps/{app_id}/token`, and this SDK's issue-token helpers and any SDK-mounted `generate-token` route) is a sandbox facility for `aa_test_` keys only; a live key receives `403 hosted_consent_required`.** Verification (`/verify`) is unchanged and is the core of this SDK. Full walkthrough: [App Owner Guide, Step 4](https://agentadmit.com/docs/app-owner-guide).

## Quick Start

```ruby
# Gemfile
gem 'agentadmit'
```

```bash
bundle install
```

Add your credentials to `config/credentials.yml.enc` or `.env`:

```env
AGENTADMIT_APP_ID=app_yourappid
AGENTADMIT_API_KEY=aa_test_yourkey
```

Create an initializer at `config/initializers/agentadmit.rb`:

```ruby
AgentAdmit.configure do |config|
  # Defaults are read from ENV - nothing required here unless you need overrides.
end
```

Put the consent gate on every action an agent may call:

```ruby
# config/application.rb, inside your Application class
# Off, so that an agent's call is verified once: each successful verify counts
# toward the daily limit on calls the user set. An action without CallerConsent
# then no longer recognizes an agent's token, so guard every agent action with it.
config.middleware.delete AgentAdmit::Middleware

# app/controllers/orders_controller.rb
class OrdersController < ApplicationController
  # Agents: the data owner's consent for external agents, then the scope.
  # People: passed through, so your own sign-in check decides.
  use AgentAdmit::CallerConsent, required_scope: "read:orders", only: :index

  # An action that changes something: also report how an agent's call ended.
  use AgentAdmit::CallerConsent, required_scope: "create:orders",
                                 report_outcome: true, only: :create

  # A sign-in filter (before_action) must let agents through to these actions.
  def index
    return head :unauthorized unless owner_id

    render json: { orders: Order.where(user_id: owner_id) }
  end

  def create
    return head :unauthorized unless owner_id

    render json: Order.create!(user_id: owner_id, item: params.require(:item)), status: :created
  end

  private

  # Whose records: the user in the agent's token, or your own signed-in user.
  def owner_id
    agent = request.env["agentadmit.auth_type"] == "agent"
    agent ? request.env["agentadmit.user_id"] : current_user&.id
  end
end
```

- `AgentAdmit::CallerConsent` is the gate for an action an agent may call. `require_scope!` and `require_scope_if_agent!`, which the Railtie adds to every controller, check the scope only: they do not read whether the data owner allows external agents, so do not use one of them alone on an action that serves a user's data. The gate does not sign people in; your controller does.
- The Railtie mounts one `AgentAdmit::Middleware` for the whole app. It runs in front of a gate in a controller, so with both an agent's call is verified and counted twice; the `delete` line takes it out. In a plain Rack app nothing is mounted by itself.
- Rails' forgery protection refuses a POST without its token, an agent's included. Skip it only for a request the gate has verified, where `request.env["agentadmit.auth_type"] == "agent"`, and keep it for people.
- `report_outcome` on the gate is new in 1.16.0 (see [Outcome reporting](#outcome-reporting)).

Your app now supports AI agent connections with:
- Scoped access control (you define the scopes)
- User-controlled connection duration
- Token generation and exchange
- Mandatory introspection (every agent request validated through AgentAdmit)
- Revocation support via `tokens.revoke`: the returned hash holds the hosted answer as sent, including `revocation_receipt` once the hosted service issues one: a signed record of when the app revoked the agent's access (a JWS signed with your app's key, pointing at the revoke's row on the consent trail). Give it to the person who revoked; anyone can check it with `verify-revocation-receipt.mjs` from [agentadmit-verifiers](https://github.com/PhoenixCo-Founder/agentadmit-verifiers) and the keys at `GET /api/v1/apps/{app_id}/signing-keys`. It does not prove the agent stopped: a call already past verification when the revoke lands still finishes. When none came back, `revocation_receipt_unavailable` says why; the connection is revoked either way.

## How It Works

1. User clicks "AgentAdmit" in your app
2. Selects scopes and connection duration
3. Gets a token to give to their AI agent
4. Agent exchanges the token for scoped API access
5. User revokes anytime

The token is shown to the user, who gives it to the agent. It does not travel through an automated channel such as a redirect or a webhook, where an injected prompt could intercept it.

## Important

**Mandatory introspection.** All token validation goes through api.agentadmit.com. There is no self-hosted mode. No local JWT validation. No bypass. This is required for security, audit logging, and scope enforcement.

**Embeddable admin panel.** Drop the `<AgentAdmitAdminPanel>` React component into your admin section to view all agent connections, usage metrics, billing status, and revoke any connection without leaving your app. See the React SDK for details.

**In-app AI scopes.** If your app has built-in AI features (analysis, plan generation, photo recognition), do not expose those as agent scopes. The user's AI agent can read the raw data and do the analysis itself. Exposing in-app AI endpoints to agents creates double cost.

### Consent Ledger (Caller-Identity Consent)

AgentAdmit can host per-user consent switches for three independent caller classes: `human_session`, `in_app_ai`, and `external_agent`. No class's setting implies another's.

**External agents:** the verify result already carries the verdict. The hosted service leaves it out when it could not read the consent state, so an absent verdict is unresolved, never a grant, and `consent_granted?` is false for it. Settle an absent or malformed verdict through the ledger:

```ruby
client = AgentAdmit::IntrospectionClient.new
result = client.verify(token)
consent = result.consent
unless consent.is_a?(Hash) && [true, false].include?(consent["granted"])
  # absent/malformed verdict: the ledger holds the authoritative answer
  consent = client.check_consent(app_user_id: result.user_id,
                                 caller_class: "external_agent") # fail closed on error
end
unless consent["granted"] == true
  # the data owner has switched external agents off: return your own 403
end
```

The `AgentAdmit::CallerConsent` middleware does all of this for you.

**Human sessions and in-app AI** never hold AgentAdmit tokens, so ask directly:

```ruby
verdict = AgentAdmit::IntrospectionClient.new.check_consent(
  app_user_id: "user_8842", caller_class: "in_app_ai"
)
head :forbidden unless verdict["granted"]
```

Consent is orthogonal to revocation: a denied verdict means your app returns its own 403; the connection and token stay valid so the user can flip consent back on without re-connecting. Write switches through `PUT /api/v1/consent/settings` from your backend; export the audit trail with `GET /api/v1/consent/export` (every plan).

**One-middleware drop-in.** Instead of wiring the three paths by hand, `AgentAdmit::CallerConsent` classifies the caller from the credential and evaluates the right independent path:

```ruby
use AgentAdmit::CallerConsent,
    # derive the class from your own credential structure, never caller input
    classify_non_agent: ->(env) {
      env["HTTP_X_INTERNAL_AI"] == ENV["INTERNAL_AI_SECRET"] ? "in_app_ai" : "human_session"
    },
    resolve_data_owner_id: ->(env) { Rack::Request.new(env).params["owner_id"] },
    required_scope: "read:records"
# Downstream: env["agentadmit.caller_class"], env["agentadmit.consent"], and the
# standard agent env variables on the external-agent path.
```

In-app AI goes through the Consent Ledger and is refused when that gives no clear answer; the human path defers to your own permission model unless `gate_human: true`. For an agent the data owner is the user in its token (`env["agentadmit.user_id"]`), not the id in the address: check in your app that the two agree. It is a consent gate, not an authenticator, so mount it after your own authentication.

What the gate does with an agent's call:

- **Consent first, then scope.** When the data owner has switched external agents off, the agent gets 403 `consent_not_granted` and learns nothing about scopes. When the verify answer carries no clear verdict, the Consent Ledger is asked; when that gives no clear answer either, the call is refused with 503 `consent_unavailable`.
- **One verify call.** Since 1.16.0, an `AgentAdmit::Middleware` behind this gate on the same route uses its answer when it would ask the hosted service nothing new. It verifies again when it names another scope, or a scope this gate did not name, or when it has a summary or money of its own. Each successful verify counts toward the daily limit on calls the user set.
- **Scope groups.** The verdict in a verify answer covers external agents as a whole, not a single group. With `scope_group:` set, since 1.16.0 a permitted agent call also asks the Consent Ledger for that group: one more hosted call, counted like any consent check. Earlier versions did not ask when verify had answered, so a group the user had switched off could still be served.
- **A scope group on a confirm-each-time route.** Give the group to this gate and the scope to a scope gate behind it. The group can only be asked for after the verify call, which names the owner. With both on this gate, the user can be asked to confirm, or a confirmation can be used up, for a call the group then refuses. The refused call never reaches your handler.
- **Your own classifier.** `classify_non_agent` answers `human_session` or `in_app_ai`, from the credential, never from a value the caller can set. Any other answer is treated as a person's call, and since 1.16.0 warned about once, without the value.

### Presence verification

AgentAdmit can attest that the human who authorized a connection completed a WebAuthn presence ceremony on the consent page. The verify result carries the fact:

```ruby
result = AgentAdmit::IntrospectionClient.new.verify(token)
result.presence_verified?  # true only when the ceremony completed
```

For sensitive actions, enforce it in your controllers the same way you enforce scopes:

```ruby
class TransfersController < ApplicationController
  include AgentAdmit::ScopeEnforcement

  # The data owner's consent for external agents, then the scope.
  use AgentAdmit::CallerConsent, required_scope: "write:transfers", only: :create

  before_action -> { require_presence! }, only: [:create]
end
```

`require_presence!` fails closed: agents whose connection was minted without a completed ceremony get a 403 `presence_required`, and so do connections from servers that predate the feature. `presence_verified?` returns true only on an explicit boolean `verified: true`; absent or malformed presence data reads as not verified.

## Confirm Each Time (Exercise-Time Human Confirmation)

Some actions should never run on a standing grant alone: moving money,
sending or publishing on the user's behalf, deleting data, or touching
production. Mark those scopes `confirm_each_time: true` when you register
them. Every call that exercises one then requires a fresh human confirmation.

```ruby
# In the controller, in this order. In a Rack app leave out `only:`.
use AgentAdmit::CallerConsent, only: :create # the data owner's consent; names no scope here
use AgentAdmit::Middleware,
    scope_for: "write:payments",
    action_summary: ->(env) { "Pay Alex $50" },
    only: :create
```

`AgentAdmit::Middleware` does not read the data owner's consent on its own, so
the consent gate stands in front. Give the scope to the second one only: the
consent gate sends no summary, and a confirmation asked for by its own scoped
verify call would not cover it. The two verify the call separately, and each
successful verify counts toward the daily limit on calls the user set.

The first call is refused with HTTP 403 and a `confirmation_required` body.
The agent gives `confirmation.action_session_url` to the human. After the
human confirms on AgentAdmit's hosted page with their passkey, the agent
retries the same request with
`X-AgentAdmit-Action-Attestation: <action_session_id>`.

The SDK always forwards that header. A configured summary also causes the
middleware to send a `sha256:` digest of the raw Rack body and the summary,
and to hand your application the bytes it digested (since 1.16.0 as a fresh
read-only `rack.input`; see the body notes in the next section). The summary
is trimmed and cut to 200 UTF-16 code units, the unit the hosted limit is
counted in, never inside a surrogate pair. The hosted signature commits to
the scope, method, endpoint, digest, and the words shown to the human.
AgentAdmit does not verify the summary against the request.

Custom gates receive a typed `AgentAdmit::ConfirmationRequiredError` carrying
the strictly parsed ceremony. Malformed ceremony blocks remain generic
fail-closed `ActiveDenialError` instances with no link. On an accepted retry,
`result.action_confirmation` and `env["agentadmit.action_confirmation"]`
expose the consumed ceremony so your own transaction step-up can avoid asking
the human twice.

**The user can decline.** If the user taps Decline on the hosted page, the
hosted service answers the agent's retry with `confirmation_declined` and
holds that answer until `declined["hold_until"]`; no new ceremony is staged
and the user is not notified again. Middlewares return 403 with the strictly
typed `declined` block (`action_session_id`, `declined_at`, `hold_until`,
`scope`, plus nullable `method`, `endpoint`, `request_digest`, `summary`) and
`renewal`; custom gates receive `AgentAdmit::ConfirmationDeclinedError` (an
`ActiveDenialError`) with `.declined` and `.attestation_status`. Agents should
relay the decline to the user and not retry unless the user asks; only the
user can lift a decline, and after the hold ends a retry stages a fresh
confirmation. A malformed `declined` block degrades to a generic 403 with no
block.

### Confirm each time: amount, currency and payee

Since 1.16.0. When a confirm-each-time call moves money, give the middleware the amount, its currency and the payee with an `action_money` option, next to the summary. The SDK sends them as `action_amount`, `action_currency` and `action_payee` on the verify call. The hosted page shows them in a block of their own above your summary, under the caption "Amount and payee as reported by {your app}.", and the amount, currency and payee the person approved are part of what their passkey signs. An option returns `nil` for a call that is not a payment, and no money fields are sent for it.

```ruby
# app/lib/confirm_hooks.rb
module ConfirmHooks
  def self.payment_summary(env)
    "Pay invoice #{body(env)['invoice']}"
  end

  def self.payment_money(env)
    data = body(env)
    { "amount"   => data["amount_text"], # "50.00"
      "currency" => data["currency"],    # "USD"
      "payee"    => data["payee_name"] } # "Alex Rivera", or nil
  end

  def self.body(env)
    JSON.parse(env["rack.input"].read)
  end
end

# app/controllers/payments_controller.rb
class PaymentsController < ApplicationController
  # The data owner's consent. It names no scope: the next middleware declares it.
  use AgentAdmit::CallerConsent, only: :create
  use AgentAdmit::Middleware, scope_for:      "write:payments",
                              action_summary: ->(env) { ConfirmHooks.payment_summary(env) },
                              action_money:   ->(env) { ConfirmHooks.payment_money(env) },
                              only:           :create
  before_action -> { require_scope!("write:payments", money: true) }, only: :create
end
```

On this route these three lines take the place of the scoped gate of the Quick Start. The app-wide middleware of the Railtie is taken out as shown there: left in, it verifies each call once more. `require_scope!` admits agents only; use `require_scope_if_agent!` with the same keywords when people call the action too, and check their sign-in in the action.

Keep the `money: true` line. The action then refuses an agent call that reached it without this scope declared or without action money (HTTP 500 `server_error`; the action does not run), for example when a `use` line was left out or stands in another order. On a confirm-each-time action that moves no money, leave `action_money:` out and use `declared: true`, which checks the scope alone; also where the money option may return `nil`. A `CallerConsent` with a `required_scope` declares that scope too, and sends no money. Without either keyword the two methods check the granted scopes as before.

**One middleware for the whole app** is possible too: `config.middleware.use AgentAdmit::CallerConsent` without a scope, then `config.middleware.use AgentAdmit::Middleware` with a `scope_for` lambda that picks the scope for each path. Then put no consent gate in the controllers of those routes: it would verify again, and the action would find neither the scope nor the money. Such a middleware runs before routing and sees only the path as it was sent, and a Rails route usually accepts more than one form of it: `/api/payments.json` and `/api/payments/` reach the same action as `/api/payments`. A form that `scope_for` does not recognize is verified without a scope, so no confirmation is asked for; the `declared: true` and `money: true` lines are what refuses it.

The lambdas name `ConfirmHooks` inside their bodies, so the constant is looked up on each call and Rails code reloading in development gives them the current module. A lambda that captured the module in a variable at boot would keep calling the old one.

- Each value is a String in one accepted form, and the SDK sends it exactly as you give it: nothing is trimmed, re-cased, rounded or converted. The currency is a capital ISO 4217 code (`USD`, `JPY`, `KWD`); the amount has exactly the currency's number of decimals (`"50.00"` USD, `"5000"` JPY, `"1.250"` KWD) and is greater than zero; the payee is 1 to 140 characters. Leave `payee` out, or give `nil`, when there is no payee. The App Owner Guide ("Amount, currency and payee") has the full rules.
- A value in another form is refused by the hosted service with HTTP 400 `invalid_request` and an `invalid_fields` list. `IntrospectionClient#verify` raises `AgentAdmit::ActionFieldsRejectedError` (`invalid_fields`, `description`; a subclass of `IntrospectionError`), and the middleware answers the agent with HTTP 500 `server_error` naming the field: it is your app's value, not the agent's token. The hosted description is on `description` for your own logs; the answer to the agent and the error's message carry the field names only. Before 1.16.0 this answer was a 502. This middleware runs before your controller's validation. To answer your own 400 for a badly written amount, check it in a middleware between the consent gate and this one that refuses a body over your limit, checks a copy, and hands on exactly the whole body it read: `env["rack.input"] = StringIO.new(raw)`.
- Return `nil` for an action without money. An option that raises, or that returns anything other than `nil`, an `AgentAdmit::ActionMoney`, or a Hash with `amount` and `currency` as non-empty Strings, an optional `payee` String and no other key (String or Symbol keys), fails the call with `AgentAdmit::ActionMoneyOptionError` (HTTP 500 `server_error` from the middleware), and so does a String that is not valid UTF-8 text. The call is not sent. Unlike a summary, the money is not left out silently. A number is refused, not converted: give `"50.00"`, not `50.0`. `ActionController::Parameters` is not a Hash: pick the three values out of it. The answer to the agent is a fixed sentence; what your code raised is on the error's `app_error` and on `env["agentadmit.action_money_error"]`, and not on the error's `cause`.
- A middleware with a money option also sends the `sha256:` digest of the raw request body, as one with a summary does. The option is called once per call, and the same values go out on every rate-limit retry.
- Money needs the scope the call exercises: give the middleware `scope_for` (a direct `verify(..., action_money:)` without `scope_used` raises before any request). In a Rails controller, enforce that same scope with `require_scope!` or `require_scope_if_agent!`: when a call carried money and the controller asks for another scope than the middleware declared (`env["agentadmit.scope_used"]`), the action is refused with HTTP 500 `server_error`.
- On a middleware with a summary or a money option the SDK reads the request body before the agent's token is checked (its digest goes on the verify call), so on a request that carries an AgentAdmit token it accepts a body of at most `max_body_bytes` (default 10 MiB). A larger body, by its `Content-Length` or by its bytes, is refused before the SDK hashes it or calls your code: HTTP 413 `request_too_large`, and your app does not run. Your web server has received the body by then, so this bounds what the SDK holds, hashes and hands on; your server's own request limit still applies. A body that cannot be read whole (cut short, a `Content-Length` that does not match the bytes, a body object without `read`, a stream that fails or that an earlier middleware already consumed and that cannot be rewound) is refused too: HTTP 400 `invalid_request` with only a summary, HTTP 500 `server_error` with a money option. A middleware with only a summary has the limit and these checks since 1.16.0; before, such a body was verified without a digest.
- The SDK reads the body once. It then sets `env["rack.input"]` to a read-only stream over the bytes it digested, afresh before your summary, before your money option and before your app, so each of them reads the whole body from its start, and the original stream does not have to be rewindable.
- Rack leaves the raw bytes of a URL-encoded or multipart form in `rack.input`, so a form is digested like any other body. When an earlier middleware has read the body from a stream that cannot be rewound, no raw bytes are left. A request that declared a `Content-Length` is then refused as a body that cannot be read whole (above). One that declared none is refused with HTTP 500 on a middleware with a money option, and your option is not called, when the env shows that a body was there: a form Rack parsed, or a copy of the body under `RAW_POST_DATA` that is not the bytes the SDK read. With only a summary it is verified as before 1.16.0, with the summary and without a digest. A body that was consumed earlier and left no length, parsed form or cached copy cannot be told from an empty one, so mount `AgentAdmit::Middleware` ahead of anything that reads the body and does not put the same bytes back.
- The body is read, within the limit, before `scope_for` runs as well, and `scope_for` gets the same fresh stream as the other two callables.
- In Rails the Railtie mounts one `AgentAdmit::Middleware` without options, and it stays beside the ones you mount until you delete it (Quick Start). A middleware without `scope_for`, `action_summary`, `action_money` or `report_outcome` passes a call on without a second verify, and leaves the env as it is, when an AgentAdmit middleware outside it has verified that call and is still handling it (same token, method and path). It passes such a call on once. When a layer between the two calls it again inside the same request (a retry layer, for example), a call that spent a confirmation is refused with HTTP 500 `server_error`, and any other call is verified again. Once the outer middleware has returned, the next call is verified again, also on the same env. When the one without options runs first, it verifies without a scope and yours then verifies with everything; the values on the env are those of yours.
- Reach every AgentAdmit middleware of a request on the same fiber. The first one without options that a verified call reaches passes it on, also on another fiber or thread. When the fiber or the thread changes between that one and a further one without options, the further one refuses a call that spent a confirmation with HTTP 500 before your app runs, and verifies any other call again, on a copy of the env. When a layer changes the fiber or the thread, mount only one AgentAdmit middleware behind it.
- With `AgentAdmit::CallerConsent` in front of this middleware, give `required_scope` to only one of the two. `CallerConsent` sends no summary, digest or money, so a confirmation asked for by its own scoped verify would not cover them, and the agent's single-use attestation would be spent there before this middleware's verify. Mount `CallerConsent` without `required_scope` (it then decides consent only) and declare the scope here. This middleware then asks for consent first on its own verify call. Your app runs only when that answer carries a grant, and `env["agentadmit.consent"]` is then the verdict of that answer. A denial, for example because the user switched agent access off in between, is refused with HTTP 403 `consent_not_granted`. When the hosted service itself refuses the call because it could not read the consent state, the answer is HTTP 403 with its error `consent_unavailable`; when it accepts the call but the answer carries no verdict, the middleware answers HTTP 503 `consent_unavailable`.
- Direct callers pass `action_money:` to `IntrospectionClient#verify` (an `ActionMoney` or the same Hash); the same checks run before any request. If your app subclasses `IntrospectionClient` and overrides `verify`, add the `action_money:` keyword: the middleware passes it only on a call that carries money, and an override without it raises `ArgumentError` on such a call.
- On the retry, give the same three values: a retry whose values differ is refused with `attestation_status: "action_mismatch"`.
- The `confirmation` and `declined` blocks carry `amount`, `currency` and `payee` as Strings when the action has them, and are unchanged when it has none.
- Since 1.16.0 each AgentAdmit middleware removes the `agentadmit.*` keys an earlier AgentAdmit middleware left on the env before it verifies and before your callables run, so `agentadmit.audit_row_id`, `agentadmit.action_confirmation` and the other agent keys are those of the middleware that verified last, also after a refusal. A middleware that finds no agent token removes what an agent call left. `agentadmit.consent` and `agentadmit.caller_class`, which `AgentAdmit::CallerConsent` sets, are set again by a later `AgentAdmit::Middleware`, from its own verify answer, when it runs inside that `CallerConsent` with the same agent token; otherwise a pass with an agent token removes them. `CallerConsent` verifies every request that carries an agent token as an external agent, whatever a `classify_caller` override returns, and answers HTTP 500 when an override calls a request without one an external agent. It takes no `action_money` option, as it takes no summary: put `AgentAdmit::Middleware` behind it on a route that reports money (previous point).
- **The amount is the one you report.** AgentAdmit does not see the request itself, and the fields decide nothing: whether a call needs a confirmation is still the mark on the scope, and AgentAdmit sets no limit on the amount. Build the values from the same payload you are about to charge.

### Confirm each time: when the user has no passkey yet

A confirmation needs a passkey the user already has for your app. A user who
granted before you marked the scope `confirm_each_time`, or whose passkeys you
removed, has none, and the link the agent holds cannot be used alone. The
hosted service says so on the refusal: `confirmation["enrollment_required"]`
is `true`, and the SDK tells the agent to ask the user to open the request from
inside your app. `false` means a passkey is on file. The key is left out when
the hosted service did not state it; any value other than `true` or `false` is
treated the same way.

The 403 body the middleware sends in that case (custom gates get the same
hash from `ConfirmationRequiredError#denial_body`):

```json
{
  "error": "confirmation_required",
  "error_description": "This action requires a fresh human confirmation, and this user has no passkey on file for the app yet, so the confirmation link alone cannot be used. Ask the user to open the request from inside the app. After they confirm, retry with the X-AgentAdmit-Action-Attestation header.",
  "confirmation": {
    "action_session_id": "asess_...",
    "action_session_url": "https://agentadmit.com/confirm/action/asess_...",
    "enrollment_required": true,
    "expires_at": "2026-11-20T18:30:00.000Z",
    "scope": "write:payments",
    "method": "POST",
    "endpoint": "/api/payments",
    "request_digest": "sha256:...",
    "summary": "Pay Alex $50"
  }
}
```

Your app then opens the confirmation for its own signed-in user with
`TokensClient#create_owner_link(action_session_id:, app_user_id:)` and sends
that user to
`owner_session_url`. On that page the user creates a passkey and confirms the
action; on a computer the page can show a QR code to continue on the user's
phone. When a passkey is already on file the result has
`"enrollment_required" => false` and the URL is the ordinary confirmation page.

```ruby
# A controller your signed-in user uses (your own session auth), not an agent route.
class PendingConfirmationsController < ApplicationController
  before_action :authenticate_user!

  def open
    link = AgentAdmit::TokensClient.new.create_owner_link(
      action_session_id: params[:id],
      app_user_id: current_user.id.to_s
    )
    redirect_to link["owner_session_url"], allow_other_host: true, status: :see_other
  end
end
```

Two rules:

- Call `create_owner_link` only from a route your signed-in human uses, and pass
  that user's id. The hosted service answers `404 not_found` when the
  confirmation belongs to another user, another app, or the other environment.
- Do not return `owner_session_url` to an agent, and do not log it. Whoever opens
  it can create the passkey that confirms the action.

The SDK does not add this to its middleware. A bad argument raises
`ArgumentError` before any request. Hosted errors raise `AgentAdmit::ApiError`
(an `IntrospectionError`) with `#status` and the hosted `#code`
(`invalid_api_key`, `api_key_not_app_linked`, `not_found`, `already_consumed`,
`already_verified`, `session_expired`); the call does not retry on a 4xx. Calling it again is safe: a new link replaces the previous
one.

Webhook: when your app removes a user's passkeys through the API, AgentAdmit
sends a signed `agentadmit.passkey_removed` event to your webhook URL, and
`AgentAdmit::Webhook.verify_signature` verifies it the same way as every other
delivery. The event carries `removal_id` and, under `data`, `app_user_id`, `credential_ids`,
`removed`, `remaining`, `wait_sec`, `removed_at`, `reenrollment_not_before` and
`removed_by`.

## Rate Limiting

The AgentAdmit introspection endpoint enforces rate limits. The Ruby SDK handles HTTP 429 responses **automatically** with exponential backoff and jitter -- no changes needed in your middleware code.

### Retry behavior

| Parameter | Default | Description |
|-----------|---------|-------------|
| Initial delay | 1 second | First retry wait |
| Backoff multiplier | 2x | Doubles each retry |
| Cap | 30 seconds | Maximum wait per retry |
| Jitter | 0-500 ms | Random addition to each delay |
| Max retries | **3** | Configurable |

The SDK also respects the `Retry-After` response header -- if present, it overrides the computed backoff delay.

### Configuring max retries

```ruby
AgentAdmit.configure do |config|
  config.max_retries = 5  # default: 3
end
```

Or via environment variable:

```env
AGENTADMIT_MAX_RETRIES=5
```

### Handling exhausted retries

When all retries are exhausted, `IntrospectionClient#verify` raises `AgentAdmit::RateLimitError`:

```ruby
begin
  result = client.verify(token)
rescue AgentAdmit::RateLimitError => e
  render json: { error: 'rate_limited', retry_after: e.retry_after }, status: 429
end
```

`RateLimitError` attributes:
- `retry_after` -- seconds from `Retry-After` header (`nil` if absent)
- `limit` -- `X-RateLimit-Limit` header value (`nil` if absent)
- `remaining` -- `X-RateLimit-Remaining` header value (`nil` if absent)
- `reset` -- `X-RateLimit-Reset` Unix timestamp (`nil` if absent)

## Documentation

Full integration guide: https://agentadmit.com/docs/app-owner-guide


## Data Collection & Privacy

The AgentAdmit Ruby SDK runs server-side and does not interact with app stores or end-user devices directly.

### What the SDK does
- Validates AgentAdmit tokens by calling AgentAdmit's hosted introspection endpoint (`https://api.agentadmit.com/api/v1/verify`) on every agent request -- this is mandatory introspection; there is no local or offline validation mode
- Enforces scope-based access control on your API routes
- Manages connection lifecycle (create, revoke) using the AgentAdmit hosted service

### What the SDK does NOT do
- Does not collect end-user PII (such as name, email, or device identifiers) on its own -- each introspection request sends the opaque access token and your API key, plus what the SDK reads from the request (the scope the middleware declares, the request path without its query string, the HTTP method, the agent's confirmation header, and a digest of the body when a middleware has an action summary or a money option) and the values your app chooses to give it: the action summary text (trimmed and cut to at most 200 UTF-16 code units) and the action money amount, currency and payee (sent unchanged), both of which can name a person
- Does not perform passive background telemetry or analytics -- network calls occur only when an agent's token is validated, a consent switch is checked, an outcome is reported, or your own code calls one of the SDK's clients
- Does not maintain its own persistent local storage

### What the AgentAdmit hosted service records
On every token validation, AgentAdmit's `/api/v1/verify` endpoint receives the access token and API key, resolves the token to its `user_id`, `connection_id`, granted `scopes`, and `agent_label`, and records per-call metadata (including the endpoint and timestamp) for billing, audit logging, the security alerts engine, and usage metering. This is integral to how AgentAdmit works and applies to both test and live keys. See the "Mandatory introspection" notes above and the [compliance guide](https://agentadmit.com/docs/compliance) for the full data-handling description.

### Privacy impact
Since this SDK runs on your server, it has no direct App Store or Play Store compliance surface. Your client-side integration (e.g., the AgentAdmit React SDK) handles privacy manifest and data safety requirements.

For complete compliance guidance, see our [compliance guide](https://agentadmit.com/docs/compliance).

## License

All rights reserved. Patent pending.

## Security Alerts

```ruby
alerts = AgentAdmit::AlertsClient.new
```

Six alert type constants: `ALERT_TYPE_VOLUME_SPIKE`, `ALERT_TYPE_FAILED_SCOPE_ATTEMPTS`, `ALERT_TYPE_BURST_PATTERN`, `ALERT_TYPE_STALE_REACTIVATION`, `ALERT_TYPE_NEW_SCOPE_USAGE`, `ALERT_TYPE_REVOKED_CONNECTION_ATTEMPT`. The hosted service has a seventh, `boundary_deviation` (use that drifts from the connection's own pattern; for review only, no kill switch): set it in the dashboard.

### Configure

```ruby
alerts.configure_alerts(
  app_id: 'app_abc123',
  alert_type: AgentAdmit::AlertsClient::ALERT_TYPE_VOLUME_SPIKE,
  enabled: true, threshold_value: 3, threshold_window_minutes: 60,
  kill_switch_enabled: true, kill_switch_threshold_value: 10
)
```

For `volume_spike` the two thresholds are multiples of the connection's own average over the last 7 days: 3 alerts at three times the average (and at least 10 calls in the window), 10 revokes at ten times. A kill switch without `kill_switch_threshold_value` revokes nothing. With an API key you can only tighten: a value looser than the current one is refused with 403 `weakening_requires_human`. Settings for the whole app, like this example, take the live key or the dashboard; a test key sets those of one of its test connections (give its connection id).

### List Events

```ruby
result = alerts.list_alerts(app_id: 'app_abc123', alert_type: AgentAdmit::AlertsClient::ALERT_TYPE_VOLUME_SPIKE)
```

### Get Config

```ruby
config = alerts.get_alert_config(app_id: 'app_abc123')
```


### Notifying Your Users

AgentAdmit detects anomalies, fires alerts, and (with kill switch) auto-revokes connections. **How you notify your own users is up to you.** AgentAdmit provides the data -- you deliver it through your own system (in-app notifications, email, push, etc.).

- **Poll alerts** -- Use the SDK methods above from your backend to check for new events, then notify users through your existing system.
- **Webhook delivery** -- Configure a webhook URL in your AgentAdmit dashboard. When an alert fires, AgentAdmit POSTs the payload to your server, signed with your `whsec_...` secret. The payload carries `alert_id`, `alert_type`, `severity`, the connection's `agent_label`, and the grant's declared `purpose`; the full shape is documented in the Webhook Delivery section of the MCP guide at https://agentadmit.com/docs/mcp-guide. Always verify the signature against the raw request body before trusting the payload:

  ```ruby
  # Rails controller
  def alerts
    AgentAdmit::Webhook.verify_signature(
      request.raw_post,
      request.headers["X-AgentAdmit-Signature"].to_s,
      AgentAdmit.configuration.webhook_secret # whsec_... from AGENTADMIT_WEBHOOK_SECRET
    )
    event = JSON.parse(request.raw_post)
    # ...
    head :ok
  rescue AgentAdmit::WebhookSignatureError
    head :bad_request
  end
  ```

  The header format is `t=<unix_ts>,v1=<hex>` -- an HMAC-SHA256 of `{t}.{raw_body}` keyed with your signing secret. Verification compares in constant time and rejects timestamps more than 5 minutes off (replay protection).
- **React SDK** -- Embed the `<AlertsPanel>` component so users can view their own alert history and tighten thresholds.

### Issuing & Exchanging Tokens

```ruby
tokens = AgentAdmit::TokensClient.new

# Duration is tri-state:
#   omit the argument          => AgentAdmit default (30 days)
#   nil                        => until the user revokes
#   Integer (60-31536000)      => explicit seconds
issued = tokens.issue_token(
  user_id: "user_42",
  scopes: ["read:orders"],
  role: "user",
  duration_seconds: nil # until revoked
)
connection_token = issued["token"] # ag_ct_...

# Agent side -- no API key needed; the connection token is the credential.
granted = tokens.exchange(connection_token, agent_label: "MyAssistant")

# Revoke when the user disconnects the agent.
tokens.revoke(granted["connection_id"], reason: "user_requested")
```

### Declared purpose

Declared purpose: the user-facing reason recorded on the grant at the consent moment. Review-time record only, never an enforcement input; authorization decisions ride scopes, connection status, and consent.

Pass it when issuing a connection token (optional, max 300 characters; omitted from the request when `nil`):

```ruby
issued = tokens.issue_token(
  user_id: "user_42",
  scopes: ["read:orders"],
  purpose: "Book quarterly travel for the sales team"
)
```

The verify result carries it back for display in dashboards, review screens, and audit views:

```ruby
result = AgentAdmit::IntrospectionClient.new.verify(token)
result.purpose # => "Book quarterly travel for the sales team" or nil
```

`purpose` is nullable -- connections issued without one (or by servers that predate the field) read as `nil`. Do not branch authorization on it; keep enforcement on scopes, connection status, and consent.

### User-declared intent

User-declared intent: the user's OWN words, typed at the consent moment. `purpose` is the app's words for why the connection exists; `user_intent` is what the user actually said they wanted ("build me a weekly workout summary"). On the hosted consent page the user can type it into an optional field; apps collecting consent in their own UI can pass it at token issuance.

Pass it when issuing a connection token (optional, 1-300 characters; a malformed value -- non-string, empty, or over 300 characters -- normalizes to `nil` and is omitted from the request rather than rejected):

```ruby
issued = tokens.issue_token(
  user_id: "user_42",
  scopes: ["read:orders"],
  purpose: "Book quarterly travel for the sales team",
  user_intent: "Book my flights to the Austin offsite in October"
)
```

It flows exactly like purpose: stored on the connection, returned by verify, stamped into every audit row, and carried on grant and revocation ledger events. When the hosted presence ceremony runs, the user's own words are included in the verifiable-consent-evidence commitment, so their authenticator signs what they said they wanted.

```ruby
result = AgentAdmit::IntrospectionClient.new.verify(token)
result.user_intent # => "Book my flights to the Austin offsite in October" or nil
```

`user_intent` is nullable -- connections issued without one (or by servers that predate the field) read as `nil`. Months later, a review screen can answer "is this still appropriate?" with the user's own stated boundary, not just the app's. Like purpose, it is a review-time record and never an enforcement input; authorization decisions ride scopes, connection status, and consent.

## Agent Designation

On AgentAdmit's consent page the user says which agent app a connection is for and, optionally, which AI model family it mainly uses. That is the user's statement, recorded with the grant; it is not a verified identity of the agent. Separately, an agent may report its own platform and model when it redeems the connection token; that is unverified too.

The verify response reports both on every introspection, and the SDK surfaces them on the result as `designated_agent` and `agent_reported` (`nil` when the connection carries none):

```ruby
result = AgentAdmit::IntrospectionClient.new.verify(token)

# {"agent_id" => ..., "name" => ..., "source" => "user_declared",
#  "model" => {"model_id" => ..., "name" => ...} or nil}
named = result.designated_agent
# {"platform" => ..., "model" => {"id" => ..., "version" => ...} or nil}
reported = result.agent_reported

puts "Named by the user: #{named ? named['name'] : '(not named)'}"
puts "Reported by the agent: #{reported&.dig('model', 'id') || '(nothing)'}"
```

Use `designated_agent["name"]` when you tell a user which of their connections did something: it is the name they chose. `agent_id` and `model["model_id"]` are the ids of your list entries, or `nil` when the user typed a name that is not on your list.

If your code redeems connection tokens with `TokensClient#exchange`, pass `agent_platform:` and `agent_model:` to send along what the agent says it runs on (since 1.14.1).

Do not branch authorization on either field. They are records for people reviewing a connection, not a gate. Scope checks, connection status, and consent verdicts remain the only decision inputs. To act on a designation, use the hosted revoke API (`designated_agent_id`, `designated_model_id`) or your list's block setting in the dashboard.

## App-Attested Presence

If your app gates token minting behind its own embedded passkey/WebAuthn ceremony, AgentAdmit never witnesses that ceremony (it is origin-bound), so by default the hosted service reports `presence.verified: false` for those connections. Attest the ceremony fact at issuance to close that gap -- AFTER verifying and consuming your own fresh, purpose-bound attestation:

```ruby
issued = tokens.issue_token(
  user_id: "user_42",
  scopes: ["read:orders"],
  presence: AgentAdmit::AppAttestedPresence.new(
    method: "my_webauthn",             # lowercase alphanumeric/underscore
    verified_at: attestation.created_at # Time or DateTime
  )
)
```

The SDK sends it as `presence: {verified: true, uv: true, method, verified_at}` -- `verified`/`uv` are literal true by construction and the class cannot represent anything else; a raw Hash is rejected so the wire contract stays owned by the typed class. The hosted service validates freshness (10-minute window, 60 s future clock-skew slack) and stores the method provenance-marked `app:<method>` so app-attested facts stay distinct from ceremonies AgentAdmit witnessed itself. Introspection, the grant-event ledger, and the evidence API then carry `presence.verified: true` for the connection.

Honesty ceiling: this is your app's attestation, recorded and provenance-marked. It is not witnessed by AgentAdmit and not independently verifiable. Only attest a ceremony that verified the user with UV (biometric or PIN user verification); a ceremony without UV carries no presence fact, so pass `nil` (the default). An out-of-contract method (`^[a-z0-9_]+$`, 1-60) raises `ArgumentError` at construction, before any request; Ruby `Time`/`DateTime` always carry an offset, so `verified_at` serializes RFC 3339 with an explicit offset by construction.

## Per-Call Audit Telemetry

Every verified call reports the exercised scope, endpoint, and method to your app's tamper-evident audit log on the hosted service. The introspection request body carries three optional fields alongside the token:

- `scope_used` -- the single declared scope this call enforces (never a joined list)
- `endpoint` -- the request path only; the query string is stripped before sending (queries can carry PII) and the path is truncated to 500 characters
- `method` -- the HTTP method, uppercased, capped at 20 characters

Each field is sent whenever it is known and OMITTED when it is not -- never null, never an empty string. When a field is omitted, the audit row honestly records "not reported".

The Rack middleware always sends `endpoint` (from `PATH_INFO`) and `method`; declare the enforced scope at mount time to send `scope_used` too:

```ruby
# Behind AgentAdmit::CallerConsent on a route that serves a user's data.
# Scope resolved per request (env -> scope String or nil) ...
use AgentAdmit::Middleware, scope_for: ->(env) { SCOPES[env["PATH_INFO"]] }
# ... or one static scope for everything behind this middleware.
use AgentAdmit::Middleware, scope_for: "read:orders"
```

`AgentAdmit::CallerConsent` reports its configured scope too and sets the hosted `consent_first` guard automatically, so denied caller classes receive no scope-state disclosure. Direct client calls pass the same optional keyword arguments:

```ruby
result = AgentAdmit::IntrospectionClient.new.verify(
  token,
  scope_used: "read:orders",
  endpoint: request.path,
  method: request.request_method
)
```

The local `ScopeEnforcement` checks (`require_scope!`, `require_scope_if_agent!`) work as before for a call without action money -- defense in depth on top of the hosted decision. Since 1.16.0, for a call that carried action money they also refuse, with HTTP 500, a scope other than the one the middleware declared.

### Outcome reporting

Report the calls that change something: a payment, a write, a delete. A read needs no report. The report says what your app says happened; it is not proof that the action happened.

- `executed`: the change is stored.
- `failed`: the change did not happen.
- `unknown`: your app cannot tell, for example because a service you called did not answer in time.

**Let the SDK report.** Off unless you ask for it, per middleware:

```ruby
use AgentAdmit::CallerConsent, required_scope: "create:orders", report_outcome: true
```

The option is on `AgentAdmit::CallerConsent` since 1.16.0, and on
`AgentAdmit::Middleware`, where it covers every route behind the middleware. The
report goes out after the app has returned its response triple and never changes
the response. By the HTTP status: below 400 is `executed`, 400 to 499 is
`failed`, and since 1.16.0 500 to 599 is `unknown`, because a server error does
not say whether the change was stored (before, it was `failed`, so rows written
from 1.16.0 on differ). Nothing is reported for a person, for in-app AI, or
when the app raises. A failed report is one warning.

A report belongs to one verify call. A middleware reports nothing for a call it
refuses itself. Middlewares that share a verify call (see
[Consent Ledger](#consent-ledger-caller-identity-consent)) send one report. When
a middleware behind the reporting one verifies for itself and refuses the call,
the reporting one's row is reported by the status of that refusal: `failed` for a
403, `unknown` for a 502 or 503. On a route where two
middlewares verify for themselves, turn the option on at the last one only. When
a layer between the two calls the app again, the inner middleware verifies each
further attempt itself and reports it only when it has the option on too. When
the two shared one verify call that spent a confirmation, a further attempt is
refused with 500; a middleware that verified for itself verifies again, and the
hosted service decides.

**Report by hand** with the audit row id of the verified call:

```ruby
# A failed report must not change the answer your app gives.
def report(audit_row_id, outcome, status_class = nil)
  return if audit_row_id.to_s.strip.empty?

  AgentAdmit::IntrospectionClient.new.report_outcome(
    audit_row_id, outcome: outcome, status_class: status_class
  )
rescue StandardError => e
  warn "Outcome report failed: #{e.message}"
end

# In your job, when it ends. Keep request.env["agentadmit.audit_row_id"] with the job.
report(job.audit_row_id, "executed", "2xx")
```

`outcome` is `"executed"`, `"failed"` or `"unknown"`; `status_class` is optional,
`"1xx"` through `"5xx"`.

Report by hand, and leave the option off, in these cases:

- **Queued and slow work.** If the route only accepts the job, answer the agent "accepted" and keep the audit row id with the job. Report when the job ends. Never report `executed` for work that is only queued: the first report stands, and a different one for the same call is refused with 409.
- **A route that can fail after its write is stored.** The option can only say `unknown` for a server error. Your app may know that the change is stored: then report `executed` yourself.
- **A gate of your own.** If your code calls `IntrospectionClient#verify` itself, report with `result.audit_row_id`.

`report_outcome` raises when the report fails, so rescue it as above: an uncaught one would turn a stored change into an error answer. Since 1.16.0 a report also fails when the hosted service answers with a success status but does not name the stored row: the report may have been stored then. Sending the same outcome and status class again is safe, because it returns the row that is already there. The SDK sends a report once and does not retry it.

For downstream code, the Rack env includes `env["agentadmit.audit_row_id"]`
when the hosted service returned one, behind either middleware (behind
`CallerConsent` since 1.16.0).

### Replay receipts

When an agent retries with an already-consumed confirm-each-time attestation,
verify may return `result.consumed_receipt`. It is a diagnostic receipt for
the earlier consumption event:

```ruby
result.consumed_receipt
# => {
#      "consumed_at" => "2026-09-30T02:54:07.000Z",
#      "connection_id" => "conn_123",
#      "chain_seq" => nil,
#      "row_hash" => nil
#    }
```

This is not a fresh authorization and must not be treated as permission to
run the action. It exists so agents and apps can explain an
`already_consumed` replay without staging another confirmation. Rack exposes
the typed block at `env["agentadmit.consumed_receipt"]` when present.

### Active-error responses are denials

An introspection response with `active: true` AND a string `error` field means the token itself is valid but the authorization service refused this call. The SDK treats every such response as a denial, never a pass-through -- the downstream app does not run:

- `insufficient_scope` -> `AgentAdmit::InsufficientScopeError`; middlewares return 403 with the step-up shape (`error`, `required_scope`, `granted_scopes`)
- `bound_exceeded` -> `AgentAdmit::BoundExceededError`; middlewares return 403 passing the hosted fields (`error_description`, `bound`, `renewal`) through verbatim
- `confirmation_required` -> `AgentAdmit::ConfirmationRequiredError`; middlewares return 403 with the strictly typed `confirmation` block (`action_session_id`, `action_session_url`, `expires_at`, `scope`, ...) plus `attestation_status`/`attestation_description`/`renewal` when the hosted service sent them, so the agent can relay the confirmation link to the human (see [Confirm Each Time](#confirm-each-time-exercise-time-human-confirmation)); a malformed `confirmation` block degrades to the generic `ActiveDenialError` shape with no link
- `confirmation_declined` -> `AgentAdmit::ConfirmationDeclinedError`; middlewares return 403 with the strictly typed `declined` block (`action_session_id`, `declined_at`, `hold_until`, `scope`, ...) plus `attestation_status`/`attestation_description`/`renewal` when sent, so the agent can relay the user's decline instead of nagging with a link; a malformed `declined` block degrades to the generic shape with no block
- any other error string -> `AgentAdmit::ActiveDenialError`; middlewares return 403 with `{error: <code>, error_description: "Call refused by the authorization service."}` -- unknown codes fail closed

All four inherit from `AgentAdmit::ActiveDenialError` and expose `#code`, `#data` (the parsed hosted response), and `#denial_body` (the ready-made 403 JSON body) for apps that call `verify` directly.
