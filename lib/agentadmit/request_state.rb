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
    # The record of an accepted verification (`agentadmit.verified_call`):
    # also copies of the method and the path, and whether the call spent a
    # confirmation. It is good for one dispatch. The {Middleware} that takes
    # it leaves it on the env, taken, and hands a new one ({#next_call}) to
    # its own downstream call only ({RequestState.during_passed_call}).
    #
    class VerifiedCall < TokenRecord
      def initialize(env, token, confirmed:)
        super(token)
        @method    = env["REQUEST_METHOD"].to_s.dup.freeze
        @path      = env["PATH_INFO"].to_s.dup.freeze
        @confirmed = confirmed
        @taken     = false
        @lock      = Mutex.new
      end

      ##
      # @return [Symbol] :pass_on the first time the call is dispatched; after
      #   that :refuse when the call spent a confirmation (one
      #   confirmation, one run of the app) and :verify when it did not;
      #   :verify for any other call
      #
      def take(env, token)
        return :verify unless for?(token) && @method == env["REQUEST_METHOD"].to_s &&
                              @path == env["PATH_INFO"].to_s

        first = @lock.synchronize { !@taken && (@taken = true) }
        return :pass_on if first

        @confirmed ? :refuse : :verify
      end

      def next_call(env, token)
        VerifiedCall.new(env, token, confirmed: @confirmed)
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
    def during_verified_call(env, token, confirmed:, &app)
      during(env, "agentadmit.verified_call", VerifiedCall.new(env, token, confirmed: confirmed), &app)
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

    # What a {Middleware} mounted without options does with this call: see
    # {VerifiedCall#take}.
    def take_verified_call(env, token)
      record = current_call(env)
      record.instance_of?(VerifiedCall) ? record.take(env, token) : :verify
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
