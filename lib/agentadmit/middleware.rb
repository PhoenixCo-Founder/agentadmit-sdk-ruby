# frozen_string_literal: true

require "stringio"

module AgentAdmit
  ##
  # Rack middleware that intercepts requests with ag_at_ tokens
  # and validates them via introspection.
  #
  # Sets env variables for downstream use:
  #   env['agentadmit.auth_type']     -- "agent" or nil
  #   env['agentadmit.user_id']       -- validated user ID
  #   env['agentadmit.scopes']        -- granted scopes array
  #   env['agentadmit.connection_id'] -- connection identifier
  #   env['agentadmit.agent_label']   -- agent display name
  #   env['agentadmit.presence']      -- human-presence block (Hash) or nil
  #   env['agentadmit.audit_row_id']  -- hosted audit row id for this verify
  #   env['agentadmit.consumed_receipt']
  #                                   -- replay diagnostic for an already-
  #                                      consumed confirmation, or nil
  #   env['agentadmit.action_confirmation']
  #                                   -- {"action_session_id" =>, "consumed" => true}
  #                                      when a confirm-each-time confirmation
  #                                      was spent on THIS call; key absent
  #                                      otherwise
  #   env['agentadmit.scope_used']    -- the scope this middleware declared on
  #                                      the verify call (1.16.0); key absent
  #                                      when it declared none
  #   env['agentadmit.action_money_sent']
  #                                   -- true when this call carried action
  #                                      money (1.16.0); key absent otherwise
  #   env['agentadmit.action_money_error']
  #                                   -- what the app's money option raised,
  #                                      on a call refused for it (1.16.0)
  #
  # Since 1.16.0 a pass that verifies an agent token first removes the keys
  # an earlier verification left on the same env, before scope_for,
  # action_summary or action_money run; a pass without an agent token removes
  # what an agent call left (see RequestState).
  #
  # Every verify call carries per-call audit telemetry: the request path
  # (PATH_INFO -- no query string) and the uppercase HTTP method, plus the
  # scope the call enforces when the middleware is mounted with one:
  #
  #   # scope resolved per request (env -> scope String or nil) ...
  #   use AgentAdmit::Middleware, scope_for: ->(env) { SCOPES[env["PATH_INFO"]] }
  #   # ... or one static scope for everything behind this middleware
  #   use AgentAdmit::Middleware, scope_for: "read:orders"
  #
  # When no scope is known the field is omitted (never null) and the hosted
  # audit row records "not reported". The local ScopeEnforcement checks
  # remain as they were for a call without action money -- defense in depth;
  # for a call that carried money they also refuse a scope other than the one
  # declared here (1.16.0).
  #
  # Two of these middlewares on one request (in Rails the Railtie mounts one
  # without options, and an app may add its own with options): since 1.16.0
  # one mounted without scope_for, action_summary, action_money or
  # report_outcome passes on, without a second verify and without touching
  # the env, a call that an AgentAdmit middleware outside it has verified
  # and is still handling, for the same token, method and path. It does so
  # once per call: when a layer in between calls it again (a retry), a call
  # that spent a confirmation is refused with HTTP 500 and any other one is
  # verified again.
  #
  # Behind CallerConsent (1.16.0), on the call it has just verified: a
  # middleware that would ask nothing new (the same scope or none, the same
  # attestation, no summary and no money of its own) goes by that answer, so
  # the call is verified and counted once. When it asks more, its own verify
  # call asks for consent first, and the app runs only on a grant in that
  # answer, which is the verdict it then reads. A denial is 403
  # consent_not_granted, an answer without a verdict 503 consent_unavailable.
  #
  # An introspection response with active: true AND an error string is a
  # DENIAL: the token is valid but the authorization service refused this
  # call (insufficient_scope, bound_exceeded, confirmation_required, or an
  # error code this SDK has never heard of). The middleware returns 403 and
  # never calls the app.
  #
  # Confirm-each-time (1.11.0). The agent's
  # X-AgentAdmit-Action-Attestation header is ALWAYS forwarded when present
  # -- with or without an action summary. Declare an action summary to make
  # a route confirm-each-time-ready: the middleware then also digests the
  # raw request body and sends the human-readable summary, so the hosted
  # ceremony (and the passkey signature) covers the exact payload:
  #
  #   use AgentAdmit::Middleware, scope_for: "write:payments",
  #       action_summary: ->(env) { "Pay #{params(env)['trainer']} $#{params(env)['amount']}" }
  #   # ... a static String, or a block, work too:
  #   use AgentAdmit::Middleware, scope_for: "write:payments" do |env|
  #     "Publish the draft post"
  #   end
  #
  # Amount, currency and payee (1.16.0). For a call that moves money, an
  # action_money option reports them as fields of their own:
  #
  #   use AgentAdmit::Middleware, scope_for: "write:payments",
  #       action_summary: ->(env) { Payments::ConfirmHooks.summary(env) },
  #       action_money:   ->(env) { Payments::ConfirmHooks.money(env) }
  #
  class Middleware
    # RFC 7235: the auth-scheme token is case-insensitive.
    # Match "bearer", "Bearer", "BEARER", etc. followed by the ag_at_ prefix.
    # More than one space may stand between the two (1.16.0).
    BEARER_AGENT_RE = /\Abearer[ \t]+ag_at_/i

    # Bytes asked of rack.input per read.
    BODY_CHUNK_BYTES = 64 * 1024

    # Env keys Rack::Request writes once it has parsed a form body.
    PARSED_FORM_KEYS = %w[rack.request.form_hash rack.request.form_pairs
                          rack.request.form_vars].freeze

    ##
    # @param app [#call] the downstream Rack app
    # @param scope_for [Proc, String, nil] the scope this request enforces
    # @param action_summary [Proc, String, nil] confirm-each-time (1.11.0):
    #   the plain-language description of THIS action for the human ("Pay
    #   Alex $50"). A Proc (env -> String or nil) or a static String; a block
    #   is accepted as an alternative. Supplying one also turns on the raw
    #   request-body digest for this middleware. AgentAdmit does not verify
    #   the summary against the request; the signature commits to the text as
    #   sent: trimmed, at most 200 UTF-16 code units, and left out when the
    #   Proc raises.
    #
    # @param action_money [Proc, ActionMoney, Hash, nil] 1.16.0: the amount,
    #   currency and payee your app reports for a call that moves money. A
    #   callable (env -> nil, an ActionMoney, or a Hash with "amount",
    #   "currency" and an optional "payee") or one such value. Only nil means
    #   "no money on this call". A callable that raises, or any other value,
    #   answers the agent with HTTP 500 `server_error`; the call is not sent.
    #   Supplying the option also turns on the raw request-body digest, and
    #   the call must resolve a scope (scope_for).
    #
    # @param max_body_bytes [Integer] 1.16.0: the largest request body this
    #   middleware reads on a request that carries an agent token, when it
    #   has an action summary or a money option. Default
    #   IntrospectionClient::DEFAULT_MAX_ACTION_BODY_BYTES (10 MiB). A larger
    #   body is refused with HTTP 413 `request_too_large` before it is
    #   hashed or a callable runs.
    #
    # @param report_outcome [Boolean] when true, reports the downstream
    #   Rack response status class to AgentAdmit after the app returns a
    #   response triple. Reporting is skipped when the app raises, returns no
    #   observable Rack triple, or has no audit_row_id. Reporting failures are
    #   logged and never replace the app's response.
    #
    def initialize(app, scope_for: nil, action_summary: nil, action_money: nil,
                   max_body_bytes: IntrospectionClient::DEFAULT_MAX_ACTION_BODY_BYTES,
                   report_outcome: false, &action_summary_block)
      unless max_body_bytes.is_a?(Integer) && max_body_bytes.positive?
        raise ArgumentError, "max_body_bytes must be a positive Integer"
      end

      @app = app
      @client = IntrospectionClient.new
      @config = AgentAdmit.configuration || Config.new
      @scope_for = scope_for
      @action_summary = action_summary || action_summary_block
      @action_money = action_money
      @max_body_bytes = max_body_bytes
      @report_outcome = report_outcome
    end

    def call(env)
      auth = env["HTTP_AUTHORIZATION"]
      auth = "" unless auth.is_a?(String)
      agent = BEARER_AGENT_RE.match?(auth)
      RequestState.on_own_env(env, agent: agent) { |own| handle(own, auth, agent) }
    end

    private

    def handle(env, auth, agent)
      if agent
        # Strip the scheme prefix (case-insensitively) to get the bare token.
        token = auth.sub(/\Abearer/i, "").strip
        # Mounted without options, inside an AgentAdmit middleware that
        # verified this very call: nothing to add, nothing to clear.
        if plain?
          consented = RequestState.consented_verify(env, token)
          taken, place = RequestState.take_verified_call(env, token, report: @report_outcome)
          case taken
          when :pass_on
            return go_by(consented, place, env, token)
          when :refuse
            return refuse_second_run(env)
          end
        end

        shared = false
        consented = body_route? ? nil : RequestState.consented_verify(env, token)
        call_keys = RequestState.snapshot(env) if consented

        RequestState.clear_for_agent_pass(env)
        carried_consent = RequestState.carried_consent?(env, token)

        begin
          # The body is bounded and read before any of the app's callables
          # runs, scope_for included: each gets the same bytes from the start.
          body = read_action_body(env)
          offer_body(env, body)
          scope = resolve_scope(env)
          if consented&.answers?(scope)
            RequestState.restore(env, call_keys)
            taken, place = RequestState.take_verified_call(env, token, report: @report_outcome)
            case taken
            when :pass_on then shared = true
            when :refuse  then return refuse_second_run(env)
            # Called again by a layer in between: verified anew.
            else RequestState.clear_for_agent_pass(env)
            end
          end
          unless shared
            summary = resolve_action_summary(env, body)
            money = resolve_action_money(env, body)
            offer_body(env, body)

            options = { scope_used: scope,
                        endpoint: env["PATH_INFO"],
                        method: env["REQUEST_METHOD"],
                        action_attestation_id:
                          IntrospectionClient.action_attestation_from_env(env),
                        request_digest: IntrospectionClient.request_digest_for(body),
                        action_summary: summary }
            # Passed only when there is money, so a client subclass whose
            # verify predates the keyword still decides every other call.
            options[:action_money] = money if money
            # Consent first: a verdict that has changed since CallerConsent's
            # verify is answered before a confirmation is staged or spent.
            options[:consent_first] = true if carried_consent
            result = @client.verify(token, **options)

            if carried_consent
              # A consent-first answer carries the verdict. The one from
              # CallerConsent's own verify is not used in its place.
              unless explicit_verdict?(result.consent)
                return refuse(503, "consent_unavailable", "Consent check failed")
              end
              unless result.consent["granted"]
                return refuse(403, "consent_not_granted",
                              "The data owner has not enabled external agent access.")
              end
              env["agentadmit.consent"] = result.consent
              env["agentadmit.caller_class"] = CallerConsent::EXTERNAL_AGENT
            end

            env["agentadmit.auth_type"] = "agent"
            env["agentadmit.user_id"] = result.user_id
            env["agentadmit.scopes"] = result.scopes
            env["agentadmit.connection_id"] = result.connection_id
            env["agentadmit.agent_label"] = result.agent_label
            env["agentadmit.presence"] = result.presence
            env["agentadmit.audit_row_id"] = result.audit_row_id
            env["agentadmit.consumed_receipt"] = result.consumed_receipt if result.consumed_receipt
            # Only set when the hosted service actually SPENT a confirmation on
            # this call; the key stays absent otherwise, so `env.key?` is a
            # truthful test.
            if result.action_confirmation
              env["agentadmit.action_confirmation"] = result.action_confirmation
            end
            env["agentadmit.scope_used"] = scope if String === scope && !scope.empty?
            env["agentadmit.action_money_sent"] = true if money
          end
        rescue RequestBodyError => e
          return refuse(e.status, e.code, e.message)
        rescue ActionMoneyOptionError => e
          # The app's own value or code, not the agent's token: a fixed
          # sentence for the agent, the app's error for the app.
          env["agentadmit.action_money_error"] = e.app_error if e.app_error
          return refuse(500, e.code, e.message)
        rescue ActionFieldsRejectedError => e
          return refuse(500, e.code, e.message)
        rescue ActiveDenialError => e
          # Token valid, call refused (active: true + error). Fail closed:
          # 403 with the denial's contract shape; the app never runs.
          return RequestState.json_response(403, e.denial_body)
        rescue InvalidTokenError => e
          return refuse(401, "invalid_token", e.message)
        rescue IntrospectionError => e
          return refuse(502, "introspection_failed", e.message)
        end
      else
        RequestState.clear_for_tokenless_pass(env)
        return @app.call(env)
      end

      # Outside the rescues above: what the app raises is the app's own.
      return go_by(consented, place, env, token) if shared

      confirmed = !result.action_confirmation.nil?
      response = RequestState.during_verified_call(env, token, confirmed: confirmed) { @app.call(env) }
      RequestState.report_response(@client, result.audit_row_id, response) if @report_outcome
      response
    end

    # Pass on a call verified further out. One that CallerConsent verified is
    # reported by the innermost middleware that goes by it.
    def go_by(consented, place, env, token)
      response = RequestState.during_passed_call(env, token) { @app.call(env) }
      RequestState.report_response(@client, consented.audit_row_id, response) if consented&.reports?(place)
      response
    end

    def refuse_second_run(env)
      RequestState.clear_for_refused_dispatch(env)
      refuse(500, "server_error", "This confirmed call already reached the app once.")
    end

    def refuse(status, error, description)
      RequestState.json_response(status, "error" => error, "error_description" => description)
    end

    def explicit_verdict?(consent)
      consent.is_a?(Hash) && [true, false].include?(consent["granted"])
    end

    ##
    # The scope this request enforces, when the app declared one at mount
    # time. scope_for may be a Proc (env -> scope String or nil) or a
    # static String; nil (the default) omits scope_used from the verify body.
    #
    # A String is copied here, so the scope sent on the verify call and the
    # one the controller compares are one value whatever the app does to its
    # own object meanwhile.
    #
    def resolve_scope(env)
      scope = @scope_for.respond_to?(:call) ? @scope_for.call(env) : @scope_for
      String === scope ? String.new(scope).freeze : scope
    end

    # Options are compared with nil by identity: an object of the app's own
    # may answer nil? itself, or (BasicObject) not have it.
    def plain?
      nil.equal?(@scope_for) && !body_route? && !@report_outcome
    end

    def body_route?
      !nil.equal?(@action_summary) || !nil.equal?(@action_money)
    end

    ##
    # The plain-language action summary for this request, when the app
    # declared one at mount time. A Proc (env -> String or nil) or a static
    # String. A summary is telemetry for the human's confirmation page, never
    # an authorization input, so a callback that raises must not turn a
    # legitimate call into an error: it degrades to no summary.
    #
    def resolve_action_summary(env, body)
      return nil unless @action_summary

      offer_body(env, body)
      summary = @action_summary.respond_to?(:call) ? @action_summary.call(env) : @action_summary
      summary.is_a?(String) ? summary : nil
    rescue StandardError
      nil
    end

    ##
    # The action money for this request, or nil when the app's option gives
    # nil. Unlike a summary, money is never left out silently: a callable
    # that raises anything, or a value that is not nil, an ActionMoney or a
    # well-formed Hash, stops the call. Signals, exit and out-of-memory pass
    # through untouched.
    #
    # @raise [ActionMoneyOptionError]
    #
    def resolve_action_money(env, body)
      return nil if nil.equal?(@action_money)

      offer_body(env, body)
      begin
        value = @action_money
        value = value.call(env) if value.respond_to?(:call)
      rescue SignalException, SystemExit, NoMemoryError
        raise
      rescue Exception => e # rubocop:disable Lint/RescueException
        raise ActionMoneyOptionError.new(:raised, app_error: e), cause: nil
      end
      ActionMoney.from(value)
    end

    ##
    # The raw request body, read once and within the limit, for a middleware
    # configured with an action summary or a money option (a
    # confirm-each-time route): the confirmation must cover the exact
    # payload, not just the route. nil on any other route (nothing is read).
    #
    # The bytes returned are the bytes digested, and they are what each
    # callable and the downstream app then read (see #offer_body): the
    # original stream is not read a second time and need not be rewindable.
    #
    # @return [String, nil] frozen binary String, possibly empty
    # @raise [RequestBodyError] over the limit, or not readable whole
    #
    def read_action_body(env)
      return nil unless body_route?

      money_route = !nil.equal?(@action_money)
      declared = declared_length(env, money_route)
      raise RequestBodyError.too_large(@max_body_bytes) if declared && declared > @max_body_bytes

      input = env["rack.input"]
      bytes = String.new(encoding: Encoding::BINARY)
      unless nil.equal?(input)
        # A body object that cannot be read is not an empty body.
        raise RequestBodyError.unreadable(money: money_route) unless input.respond_to?(:read)

        begin
          rewind_input(input, declared)
          # Not Kernel#loop: it ends quietly on a StopIteration the stream
          # raises, and the bytes so far would pass for the whole body.
          while true # rubocop:disable Style/InfiniteLoop
            wanted = [BODY_CHUNK_BYTES, @max_body_bytes + 1 - bytes.bytesize].min
            chunk = input.read(wanted)
            break if chunk.nil?
            raise RequestBodyError.unreadable(money: money_route) unless chunk.is_a?(String)

            if chunk.empty?
              # Nothing came although the stream says it has not ended.
              if input.respond_to?(:eof?) && !input.eof?
                raise RequestBodyError.unreadable(money: money_route)
              end

              break
            end
            bytes << chunk.b
            raise RequestBodyError.too_large(@max_body_bytes) if bytes.bytesize > @max_body_bytes
          end
        rescue RequestBodyError
          raise
        rescue StandardError, NotImplementedError
          # NotImplementedError is a ScriptError: a stream class that leaves
          # out rewind or read raises it.
          raise RequestBodyError.unreadable(money: money_route), cause: nil
        end
      end

      # A body cut short, already consumed by an earlier middleware, or
      # longer than declared is not the request the agent sent.
      if declared && bytes.bytesize != declared
        raise RequestBodyError.unreadable(money: money_route)
      end
      # No raw bytes although a form was parsed from this request: there is
      # nothing to digest for the fields a money option would read.
      if bytes.empty? && money_route && parsed_form?(env)
        raise RequestBodyError.unreadable(money: money_route)
      end
      # A copy of the body an earlier reader cached on the env (Rails keeps
      # one under RAW_POST_DATA) that is not the bytes read here: a money
      # option or the app could read data the digest does not cover.
      cached = env["RAW_POST_DATA"]
      if money_route && cached.is_a?(String) && cached.b != bytes
        raise RequestBodyError.unreadable(money: money_route)
      end

      bytes.freeze
    end

    # To the start of the body. A stream that has the method and cannot seek
    # (a pipe) is read from where it is when the request declares a length:
    # one that an earlier reader took bytes from then comes up short and is
    # refused. Without a length that cannot be told, so the error stands.
    def rewind_input(input, declared)
      input.rewind if input.respond_to?(:rewind)
    rescue Errno::ESPIPE
      raise if declared.nil?
    end

    # CONTENT_LENGTH as an Integer, or nil when the request gives none.
    def declared_length(env, money_route)
      raw = env["CONTENT_LENGTH"]
      return nil if raw.nil? || raw == ""
      return Integer(raw, 10) if raw.is_a?(String) && raw.match?(/\A\d+\z/)

      raise RequestBodyError.unreadable(money: money_route)
    end

    def parsed_form?(env)
      PARSED_FORM_KEYS.any? do |key|
        value = env[key]
        value.respond_to?(:empty?) && !value.empty?
      end
    end

    ##
    # Put the bytes that were read (and digested) in front of the next
    # reader: a fresh read-only stream over the same frozen String, at its
    # start. Called before each callable and before the downstream app, so
    # one reader cannot leave the next an exhausted or altered body.
    #
    def offer_body(env, body)
      return if body.nil?
      return if body.empty? && env["rack.input"].nil?

      env["rack.input"] = StringIO.new(body)
    end
  end
end
