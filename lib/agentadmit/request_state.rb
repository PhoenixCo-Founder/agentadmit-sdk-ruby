# frozen_string_literal: true

require "digest"
require "json"
require "stringio"

module AgentAdmit
  ##
  # The Rack env keys AgentAdmit's middlewares publish, and the rule for what
  # one pass may leave for the next (SDK 1.16.0): a middleware that verifies
  # an agent token first removes what an earlier verification left on the
  # same env, before any of the app's callables run, so the values the app
  # reads are those of the middleware that verified last, also after a
  # refusal. A middleware that finds no agent token removes what an agent
  # call left.
  #
  module RequestState
    # Written for a verified agent call.
    AGENT_KEYS = %w[
      agentadmit.auth_type
      agentadmit.user_id
      agentadmit.scopes
      agentadmit.connection_id
      agentadmit.agent_label
      agentadmit.presence
      agentadmit.audit_row_id
      agentadmit.consumed_receipt
      agentadmit.action_confirmation
      agentadmit.scope_used
      agentadmit.action_money_sent
      agentadmit.action_money_error
      agentadmit.verified_call
    ].freeze

    # Written by CallerConsent. The binding is the {TokenRecord} of the agent
    # token an external-agent verdict was decided for.
    CONSENT_KEYS = %w[
      agentadmit.consent
      agentadmit.caller_class
      agentadmit.consent_binding
    ].freeze

    # Fiber-local (Thread#[]): the record on the env and the hand-off made
    # from it, while a {Middleware} that passed the call on is calling the app.
    HAND_OFF = :agentadmit_hand_off

    ##
    # What a middleware leaves on the env while it is calling the app, for the
    # middlewares further in: the digest of the agent token it decided for. It
    # is good for that one downstream call. The middleware that wrote it ends
    # it when the app returns or raises, so a copy of the env kept from the
    # call holds a record that no longer counts.
    #
    class TokenRecord
      def initialize(token)
        @digest = Digest::SHA256.hexdigest(token)
        @live   = true
      end

      def finish
        @live = false
      end

      def live?
        @live
      end

      def for?(token)
        @live && @digest == Digest::SHA256.hexdigest(token)
      end
    end

    ##
    # What {CallerConsent}'s own verify call asked and got (1.16.0), shared by
    # every record of that call: a {Middleware} further in that would ask
    # nothing new goes by it. The audit row has one report,
    # when any of them asks for one, by the answer of the run of the app this
    # call was verified for ({#reports?}).
    #
    class ConsentedVerify
      attr_reader :audit_row_id

      def initialize(env, scope:, audit_row_id:)
        @scope = scope
        @attestation = IntrospectionClient.action_attestation_from_env(env)
        @audit_row_id = audit_row_id
        @lock = Mutex.new
        @report = false
        @entered = 0
        @settled = false
      end

      # Whether a verify call for this scope (nil or empty: none declared)
      # would ask nothing new.
      def answers?(scope)
        nil.equal?(scope) || (String === scope && (scope.empty? || scope == @scope))
      end

      def same_attestation?(env)
        @attestation == IntrospectionClient.action_attestation_from_env(env)
      end

      ##
      # A middleware starts its run of the app for this call. Runs of one call
      # are nested, so the last to start is the innermost, and what every one
      # of them wants is known by then.
      #
      # @return [Integer, nil] its place, for {#reports?}; nil once the run
      #   that decides the report is over: this call answers for no other
      #
      def enter(report:)
        @lock.synchronize do
          next if @settled

          @report ||= report
          @entered += 1
        end
      end

      # Whether the middleware at this place, whose run is over, reports the
      # call: the innermost does, by the answer it got. A layer further out
      # may have run the app again, on a call with an audit row of its own,
      # and may be done before this one is.
      def reports?(place)
        @lock.synchronize do
          next false unless place == @entered

          @settled = true
          @report
        end
      end
    end

    ##
    # The record of an accepted verification (`agentadmit.verified_call`):
    # also copies of the method and the path, and whether the call spent a
    # confirmation. It is good for one dispatch. The {Middleware} that takes
    # it leaves it on the env, taken, and hands a new one ({#next_call}) to
    # its own downstream call only ({RequestState.during_passed_call}).
    #
    class VerifiedCall < TokenRecord
      # The {ConsentedVerify} behind this call, nil when {Middleware} made it.
      attr_reader :consented

      def initialize(env, token, confirmed:, consented: nil)
        super(token)
        @consented = consented
        @method    = env["REQUEST_METHOD"].to_s.dup.freeze
        @path      = env["PATH_INFO"].to_s.dup.freeze
        @confirmed = confirmed
        @taken     = false
        @lock      = Mutex.new
      end

      ##
      # Taking the call and becoming the one that reports it are one step: a
      # middleware further out that is done in between would report the call
      # too, by the answer of another run.
      #
      # @param report [Boolean] whether the {Middleware} wants the call reported
      # @return [Array] :pass_on and its place ({ConsentedVerify#enter}; nil
      #   without a consented call) the first time the call is dispatched;
      #   after that :refuse when the call spent a confirmation (one
      #   confirmation, one run of the app) and :verify when it did not;
      #   :verify for any other call
      #
      def take(env, token, report:)
        return [:verify] unless same_call?(env, token)

        @lock.synchronize do
          unless @taken
            @taken = true
            place = @consented&.enter(report: report)
            return [:pass_on, place] if place || @consented.nil?
          end
        end
        [@confirmed ? :refuse : :verify]
      end

      def same_call?(env, token)
        for?(token) && @method == env["REQUEST_METHOD"].to_s && @path == env["PATH_INFO"].to_s &&
          (@consented.nil? || @consented.same_attestation?(env))
      end

      def next_call(env, token)
        VerifiedCall.new(env, token, confirmed: @confirmed, consented: @consented)
      end
    end

    # The envs an agent call is being handled on, each with its fiber.
    ENVS_IN_USE = {}.compare_by_identity
    ENVS_LOCK = Mutex.new
    private_constant :ENVS_IN_USE, :ENVS_LOCK

    module_function

    ##
    # Every pass of either middleware runs inside this block, on the env it
    # yields. An env belongs to the fiber whose agent call is being handled
    # on it: a middleware further in, on the same fiber, works on the same
    # env. A pass that arrives from another fiber or thread meanwhile (a
    # layer that starts a second attempt before the first returned) works on
    # a copy, so whatever it clears or publishes, the app of the call that is
    # still running keeps reading its own results.
    #
    # An env that is not in use gets a reader of its own over a body held in
    # memory, at the same place: a layer that copied the env (`env.dup`)
    # copied only the reference, and the app of the call it was copied from
    # may be in the middle of that body.
    #
    # @param agent [Boolean] whether this pass carries an agent token; one
    #   without never makes the env its own
    #
    def on_own_env(env, agent:, &pass)
      fiber = Fiber.current
      owner = ENVS_LOCK.synchronize do
        ENVS_IN_USE[env].tap { |current| ENVS_IN_USE[env] = fiber if current.nil? && agent }
      end
      return on_own_env(env.dup, agent: agent, &pass) if owner && !owner.equal?(fiber)
      return yield(env) if owner

      begin
        take_own_reader(env)
        yield env
      ensure
        ENVS_LOCK.synchronize { ENVS_IN_USE.delete(env) } if agent
      end
    end

    def take_own_reader(env)
      input = env["rack.input"]
      return unless input.instance_of?(StringIO) && input.string

      own = StringIO.new(input.string, "r")
      own.set_encoding(input.external_encoding)
      own.pos = input.pos
      env["rack.input"] = own
    end

    ##
    # Run the downstream app for a call that was just verified. A {Middleware}
    # further in that was mounted without options (the one the Railtie adds)
    # passes the call on unverified only while this block runs, once, and
    # only for the same token, method and path.
    #
    def during_verified_call(env, token, confirmed:, consented: nil, &app)
      record = VerifiedCall.new(env, token, confirmed: confirmed, consented: consented)
      during(env, "agentadmit.verified_call", record, &app)
    end

    # Run the downstream app while the consent verdict on the env holds for
    # this token.
    def during_consent(env, token, &app)
      during(env, "agentadmit.consent_binding", TokenRecord.new(token), &app)
    end

    ##
    # Run the downstream app of a {Middleware} that passed a call on. The new
    # hand-off is kept for this fiber, not on the env: the caller holds the
    # same env, and a second attempt it starts before this one returned finds
    # the record that was taken. A middleware without options further in that
    # is reached on another fiber or thread finds it too: a call that spent a
    # confirmation is then refused before the app, any other verified again.
    #
    def during_passed_call(env, token)
      child = current_call(env).next_call(env, token)
      earlier = Thread.current[HAND_OFF]
      Thread.current[HAND_OFF] = [env["agentadmit.verified_call"], child]
      yield
    ensure
      Thread.current[HAND_OFF] = earlier
    end

    # The record the next {Middleware} on this fiber takes: the hand-off of
    # the one that passed this call on, otherwise the record on the env.
    def current_call(env)
      record = env["agentadmit.verified_call"]
      parent, child = Thread.current[HAND_OFF]
      !child.nil? && parent.equal?(record) ? child : record
    end

    def during(env, key, record)
      env[key] = record
      yield
    ensure
      record.finish
      env.delete(key) if env[key].equal?(record)
    end

    # What a {Middleware} that would ask nothing new does with this call, and
    # its place: see {VerifiedCall#take}.
    def take_verified_call(env, token, report:)
      record = current_call(env)
      record.instance_of?(VerifiedCall) ? record.take(env, token, report: report) : [:verify]
    end

    # The {ConsentedVerify} of the CallerConsent that is handling this very
    # call, or nil.
    def consented_verify(env, token)
      record = current_call(env)
      record.consented if record.instance_of?(VerifiedCall) && record.same_call?(env, token)
    end

    # The AgentAdmit keys on the env, to be put back by {restore}.
    def snapshot(env)
      env.slice(*AGENT_KEYS, *CONSENT_KEYS)
    end

    def restore(env, keys)
      clear_all(env)
      env.update(keys)
    end

    ##
    # Report a verified call by the Rack response the app returned. A report
    # that failed is one warning and never replaces the response. Nothing
    # without an audit row id or an observable response triple.
    #
    def report_response(client, audit_row_id, response)
      return unless audit_row_id
      return unless response.is_a?(Array) && response.length >= 3

      status_class = IntrospectionClient.status_class_for(response[0])
      outcome = IntrospectionClient.outcome_for_status(response[0])
      return unless status_class && outcome

      client.report_outcome(audit_row_id, outcome: outcome, status_class: status_class)
    rescue StandardError => e
      warn "[AgentAdmit] Outcome report failed: #{e.message}"
    end

    # A Rack response with a JSON body. Rack 3 wants lowercase header names.
    def json_response(status, body)
      [status, { "content-type" => "application/json" }, [JSON.generate(body)]]
    end

    # Remove everything an earlier pass of either middleware left.
    def clear_all(env)
      (AGENT_KEYS + CONSENT_KEYS).each { |key| env.delete(key) }
    end

    ##
    # Start of a pass of {Middleware} that carries an agent token. The agent
    # keys and the consent verdict go. Inside a CallerConsent that decided
    # for this same token, the pass asks for a verdict of its own and
    # publishes that one.
    #
    def clear_for_agent_pass(env)
      AGENT_KEYS.each { |key| env.delete(key) }
      clear_consent(env)
    end

    # A second dispatch of a confirmed call was refused: its results go, the
    # record that says so stays for the next one.
    def clear_for_refused_dispatch(env)
      (AGENT_KEYS - %w[agentadmit.verified_call]).each { |key| env.delete(key) }
      clear_consent(env)
    end

    # Whether a CallerConsent that decided for this token is still handling
    # the call.
    def carried_consent?(env, token)
      record = env["agentadmit.consent_binding"]
      record.instance_of?(TokenRecord) && record.for?(token)
    end

    ##
    # Remove the verdict and the caller class. The record of a CallerConsent
    # that is still handling the call stays: every pass inside it has to ask
    # for consent.
    #
    def clear_consent(env)
      record = env["agentadmit.consent_binding"]
      live = record.instance_of?(TokenRecord) && record.live?
      CONSENT_KEYS.each { |key| env.delete(key) unless live && key == "agentadmit.consent_binding" }
    end

    ##
    # A pass of {Middleware} without an agent token. When the env holds
    # anything of an agent call, all of it goes. A decision CallerConsent
    # made for a human session or in-app AI on this env is left in place.
    #
    def clear_for_tokenless_pass(env)
      return unless agent_state?(env)

      AGENT_KEYS.each { |key| env.delete(key) }
      clear_consent(env)
    end

    def agent_state?(env)
      return true if env["agentadmit.auth_type"] == "agent"
      return true if env["agentadmit.caller_class"] == "external_agent"
      return true if env.key?("agentadmit.consent_binding")

      (AGENT_KEYS - %w[agentadmit.auth_type]).any? { |key| env.key?(key) }
    end
  end
end
