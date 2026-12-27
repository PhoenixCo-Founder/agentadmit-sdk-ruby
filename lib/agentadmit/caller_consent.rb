# frozen_string_literal: true

module AgentAdmit
  ##
  # Caller-Identity Consent middleware: the "classify caller, then gate the
  # right independent path" recipe as one Rack middleware, so an app owner
  # does not have to hand-roll it.
  #
  # One endpoint serves every caller class. On each request the middleware:
  #
  #  1. classifies the caller from the STRUCTURE of the credential (a class
  #     the caller cannot self-select), before any consent check;
  #  2. routes to that class's ISOLATED consent path; no path reads or
  #     inherits another class's preference;
  #  3. permits or denies, and sets env variables
  #     (agentadmit.caller_class, agentadmit.consent, plus the standard agent
  #     env variables on the external-agent path).
  #
  # Since 1.16.0 every pass first removes the AgentAdmit keys an earlier pass
  # left on the same env (see RequestState), before classify_non_agent or
  # resolve_data_owner_id run. A request that carries an ag_at_ token is
  # always verified as an external agent, whatever a classify_caller
  # override returns; a request without one that an override classifies as
  # an external agent is refused with HTTP 500. While the app runs, an
  # external-agent verdict has a record beside it
  # (`agentadmit.consent_binding`) of the token it was decided for. The
  # middleware publishes `agentadmit.audit_row_id` and
  # `agentadmit.consumed_receipt` of its own verify call, and
  # `agentadmit.scope_used` when it has a required_scope.
  #
  # An AgentAdmit::Middleware behind it with the same scope (or none), and no
  # summary or money option, goes by this middleware's verify call: the call
  # is verified, counted and reported once.
  #
  # With AgentAdmit::Middleware behind it on a confirm-each-time route: give
  # required_scope to only one of the two. This middleware sends no action
  # summary, digest or money, so a confirmation asked for by its own scoped
  # verify would not cover them, and the agent's single-use attestation would
  # be spent here before the inner middleware's verify. Mount it without
  # required_scope (consent only) and let the inner middleware declare the
  # scope. The inner middleware's verify carries a consent verdict too: a
  # denial there refuses the call, whatever this middleware was told before.
  #
  # The same holds with a scope_group: give the group to this middleware and a
  # confirm-each-time scope to the inner one. The group is asked for after the
  # verify call, whose answer names the owner, so with both here a
  # confirmation can be asked for, or spent, on a call the group then refuses
  # (the refused call never reaches the app).
  #
  #  - external_agent: an ag_at_ access token -> hosted introspection, which
  #    returns the external-agent consent verdict inline plus the granted
  #    scopes. Consent is evaluated BEFORE scope (a denied class must not
  #    learn scope state). A missing or malformed verdict is resolved through
  #    the Consent Ledger, fail-closed -- absence is never a grant.
  #  - in_app_ai: your application's own server-side AI code path -> the
  #    Consent Ledger /consent/check for the in-app-AI class.
  #  - human_session: your application's own permission model (sharing,
  #    roles, grants). Deferred to your existing authorization by default;
  #    opt in to a stored human-session switch with gate_human: true.
  #
  # The three decisions are independent: granting one never grants another.
  #
  # SECURITY: this is a consent gate, not an authenticator. It classifies the
  # caller and enforces the per-class CONSENT decision; it does not by itself
  # authenticate a human session. Mount it AFTER your own authentication. On
  # the human_session path it defers to your application's permission model
  # and calls the app without re-authenticating. The external_agent path is
  # always authenticated (hosted introspection); the in_app_ai path always
  # evaluates the ledger.
  #
  # Usage:
  #   use AgentAdmit::CallerConsent,
  #       # derive the class from your own credential structure, never caller input
  #       classify_non_agent: ->(env) {
  #         env["HTTP_X_INTERNAL_AI"] == ENV["INTERNAL_AI_SECRET"] ? "in_app_ai" : "human_session"
  #       },
  #       resolve_data_owner_id: ->(env) { Rack::Request.new(env).params["owner_id"] },
  #       required_scope: "read:records"
  #
  class CallerConsent
    # RFC 7235: the auth-scheme token is case-insensitive.
    BEARER_AGENT_RE = Middleware::BEARER_AGENT_RE

    HUMAN_SESSION  = "human_session"
    IN_APP_AI      = "in_app_ai"
    EXTERNAL_AGENT = "external_agent"

    ##
    # @param app [#call] the downstream Rack app
    # @param resolve_data_owner_id [Proc, nil] env -> your app's identifier
    #   for the data owner whose resource is accessed. Required for the
    #   in_app_ai path, and for human_session when gate_human is set. The
    #   external-agent owner comes from the token, so it is not used there.
    # @param classify_non_agent [Proc, nil] env -> "in_app_ai" or
    #   "human_session", derived from the STRUCTURE of the credential (for
    #   example an internal service token), never a value the caller can set.
    #   Defaults to treating non-agent callers as human sessions.
    # @param required_scope [String, nil] for the external_agent path,
    #   require this scope (403 insufficient_scope if not granted).
    # @param scope_group [String, nil] optional finer-than-class consent
    #   group. The verdict a verify call carries is class-wide, so since
    #   1.16.0 an external agent that verdict permits is also checked against
    #   this group in the Consent Ledger (one consent check per call),
    #   fail-closed.
    # @param gate_human [Boolean] also gate the human_session class against a
    #   stored switch. Off by default: the human path belongs to your own
    #   permission model.
    # @param report_outcome [Boolean] 1.16.0: report the outcome of a
    #   permitted external-agent call by the status of the app's response, as
    #   {Middleware}'s option of the same name does. Off by default. A refused
    #   call, a person's call and in-app AI report nothing. A call
    #   that a {Middleware} behind it goes by has one report, by the response
    #   that one got, when either of the two has the option on.
    #
    def initialize(app, resolve_data_owner_id: nil, classify_non_agent: nil,
                   required_scope: nil, scope_group: nil, gate_human: false,
                   report_outcome: false)
      @app = app
      @client = IntrospectionClient.new
      @resolve_data_owner_id = resolve_data_owner_id
      @classify_non_agent = classify_non_agent
      @required_scope = String === required_scope ? String.new(required_scope).freeze : required_scope
      @scope_group = scope_group
      @gate_human = gate_human
      @report_outcome = report_outcome
      @unknown_class_logged = false
    end

    ##
    # Classify the caller from credential structure, before any consent
    # check. An ag_at_ bearer token is an external agent; anything else is
    # resolved by classify_non_agent (default: human_session). The class is
    # derived, never self-selected by the caller.
    #
    def classify_caller(env)
      auth = env["HTTP_AUTHORIZATION"] || ""
      return EXTERNAL_AGENT if BEARER_AGENT_RE.match?(auth)
      return HUMAN_SESSION unless @classify_non_agent

      said = @classify_non_agent.call(env)
      return IN_APP_AI if said == IN_APP_AI

      unless said == HUMAN_SESSION || @unknown_class_logged
        # Once per middleware. The value may come from a credential, so it is
        # not printed.
        @unknown_class_logged = true
        warn "[AgentAdmit] classify_non_agent returned neither human_session nor in_app_ai; " \
             "such callers are treated as human sessions"
      end
      HUMAN_SESSION
    end

    def call(env)
      # The credential is read once; what is verified and what the verdict
      # is bound to are this one value.
      auth = env["HTTP_AUTHORIZATION"]
      auth = "" unless auth.is_a?(String)
      agent = BEARER_AGENT_RE.match?(auth)
      RequestState.on_own_env(env, agent: agent) { |own| handle(own, auth, agent) }
    end

    private

    def handle(env, auth, agent)
      RequestState.clear_all(env)

      if agent
        env["agentadmit.caller_class"] = EXTERNAL_AGENT
        return call_external_agent(env, auth.sub(/\Abearer/i, "").strip)
      end

      caller_class = classify_caller(env)
      unless [IN_APP_AI, HUMAN_SESSION].include?(caller_class)
        # A request without an agent token cannot be an external agent.
        return json_error(500, "server_error",
                          "The caller could not be classified for this request.")
      end
      env["agentadmit.caller_class"] = caller_class

      case caller_class
      when IN_APP_AI
        call_ledger_gated(env, IN_APP_AI, "in_app_ai",
                          "The data owner has not enabled in-app AI analysis.")
      else
        if @gate_human
          call_ledger_gated(env, HUMAN_SESSION, "user",
                            "The data owner has not enabled this access.")
        else
          # Defer the human path to the app's existing authorization.
          env["agentadmit.auth_type"] = "user"
          @app.call(env)
        end
      end
    end

    ##
    # External-agent path: hosted introspection carries the verdict and the
    # scopes. Consent is evaluated first (Patent FIG. 3: the class consent
    # decision precedes scope evaluation) -- checking scope first would leak
    # granted-scope state to callers whose class the owner has denied. The
    # hosted service omits the verdict when its consent-store read fails
    # (designed degraded mode), so an absent or malformed verdict is resolved
    # through the Consent Ledger, fail-closed -- never treated as a grant.
    #
    def call_external_agent(env, token)
      begin
        # Declare the exact exercised scope in the same hosted round trip.
        # consent_first guarantees a denied caller class cannot learn scope
        # state before this middleware returns its consent 403.
        # The agent's confirm-each-time attestation (1.11.0) rides along
        # whenever it is present, so a retry after a completed ceremony is
        # accepted on this path too. This middleware declares no action
        # summary, so it sends no request digest.
        result = @client.verify(token,
                                scope_used: @required_scope,
                                endpoint: env["PATH_INFO"],
                                method: env["REQUEST_METHOD"],
                                consent_first: true,
                                action_attestation_id:
                                  IntrospectionClient.action_attestation_from_env(env))
      rescue InsufficientScopeError
        # Hosted consent-first ordering guarantees this refusal is reachable
        # only after consent was granted.
        return RequestState.json_response(
          403, error: "insufficient_scope", message: "Call refused by the authorization service."
        )
      rescue ActiveDenialError => e
        # Token valid, call refused (bound_exceeded or an unknown error
        # string on an active response). Fail closed: 403, app never runs.
        return RequestState.json_response(403, e.denial_body)
      rescue InvalidTokenError => e
        return json_error(401, "invalid_token", e.message)
      rescue IntrospectionError => e
        return json_error(502, "introspection_failed", e.message)
      end

      status, consent = resolve_external_consent(result.consent, result.user_id)
      return consent unless status == :granted

      if @required_scope && !(result.scopes || []).include?(@required_scope)
        return RequestState.json_response(
          403, error: "insufficient_scope",
               required_scope: @required_scope,
               granted_scopes: result.scopes || [],
               message: "This action requires '#{@required_scope}' scope."
        )
      end

      env["agentadmit.auth_type"] = "agent"
      env["agentadmit.user_id"] = result.user_id
      env["agentadmit.scopes"] = result.scopes
      env["agentadmit.connection_id"] = result.connection_id
      env["agentadmit.agent_label"] = result.agent_label
      env["agentadmit.presence"] = result.presence
      env["agentadmit.audit_row_id"] = result.audit_row_id
      env["agentadmit.consumed_receipt"] = result.consumed_receipt if result.consumed_receipt
      env["agentadmit.consent"] = consent
      env["agentadmit.scope_used"] = @required_scope if String === @required_scope && !@required_scope.empty?
      if result.action_confirmation
        env["agentadmit.action_confirmation"] = result.action_confirmation
      end

      consented = RequestState::ConsentedVerify.new(env, scope: @required_scope,
                                                         audit_row_id: result.audit_row_id)
      response = nil
      begin
        response = RequestState.during_consent(env, token) do
          confirmed = !result.action_confirmation.nil?
          RequestState.during_verified_call(env, token, confirmed: confirmed, consented: consented) do
            @app.call(env)
          end
        end
      ensure
        # By the answer of the run this call was verified for, whatever a
        # layer in between made of it (a second attempt has a row of its own).
        consented.settle(response, report: @report_outcome)
        RequestState.report_response(@client, consented.audit_row_id, consented.answer) if consented.report?
      end
    end

    ##
    # Resolve the external-agent consent verdict, fail-closed. An inline
    # refusal stands; an inline grant is class-wide and does not speak for a
    # named scope group, which is asked for in the Consent Ledger. So is an
    # absent or malformed verdict (absence is never a grant). The owner comes
    # from the introspection payload.
    #
    # @return [Array] [:granted, verdict Hash] when the class is allowed,
    #   otherwise [:denied | :unavailable, Rack response triple] ready to
    #   return.
    #
    def resolve_external_consent(consent, owner)
      inline = consent["granted"] if consent.is_a?(Hash)
      unless inline == false || (inline == true && !scope_group?)
        if !owner.is_a?(String) || owner.empty?
          return [:unavailable,
                  json_error(503, "consent_unavailable",
                             "Introspection carried no consent verdict and no resolvable data owner")]
        end

        begin
          consent = @client.check_consent(app_user_id: owner, caller_class: EXTERNAL_AGENT,
                                          scope_group: @scope_group)
        rescue StandardError
          return [:unavailable, json_error(503, "consent_unavailable", "Consent check failed")]
        end
      end

      unless consent.is_a?(Hash) && consent["granted"] == true
        return [:denied,
                json_error(403, "consent_not_granted",
                           "The data owner has not enabled external agent access.")]
      end

      [:granted, consent]
    end

    ##
    # A hosted insufficient_scope refusal (active: true, valid token). The
    # class consent decision still comes first: a caller whose class the
    # owner denied must not learn scope state, so the verdict is resolved
    # from the hosted payload (or the ledger, fail-closed) and a denied or
    # unresolvable class gets its consent response, never the step-up shape.
    # Only a consent-granted caller sees the 403 step-up body.
    #

    ##
    # Token-less caller class (in_app_ai, or human_session under gate_human),
    # gated on the Consent Ledger. Fail closed: an unreachable or erroring
    # ledger denies, never allows.
    #
    def call_ledger_gated(env, caller_class, auth_type, denied_message)
      owner = @resolve_data_owner_id&.call(env)
      if owner.nil? || owner.empty?
        return json_error(500, "server_error",
                          "resolve_data_owner_id is required for this caller class")
      end

      begin
        verdict = @client.check_consent(app_user_id: owner, caller_class: caller_class,
                                        scope_group: @scope_group)
      rescue StandardError
        return json_error(503, "consent_unavailable", "Consent check failed")
      end

      return json_error(403, "consent_not_granted", denied_message) unless verdict["granted"] == true

      env["agentadmit.auth_type"] = auth_type
      env["agentadmit.consent"] = verdict
      @app.call(env)
    end

    def scope_group?
      !@scope_group.nil? && !@scope_group.to_s.strip.empty?
    end

    def json_error(status, error, description)
      RequestState.json_response(status, error: error, error_description: description)
    end
  end
end
