# frozen_string_literal: true

require "digest"
require "json"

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

    ##
    # What a middleware leaves on the env while it is calling the app, for the
    # middlewares further in: the digest of the agent token it decided for. It
    # is good for that one downstream call. The middleware that wrote it ends
    # it when the app returns or raises, so a copy of the env kept from the
    # call holds a record that no longer counts.
    #
    class TokenRecord
      def initialize(token)
        @digest  = Digest::SHA256.hexdigest(token)
        @live    = true
        @verdict = true
      end

      # For a consent record: whether the verdict it was written for still
      # stands. Kept here and not on the env, because a layer in between may
      # hand each attempt a copy of the env made before the refusal.
      attr_accessor :verdict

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
    # confirmation. Each {Middleware} instance further in takes it once.
    #
    class VerifiedCall < TokenRecord
      def initialize(env, token, confirmed:)
        super(token)
        @method    = env["REQUEST_METHOD"].to_s.dup.freeze
        @path      = env["PATH_INFO"].to_s.dup.freeze
        @confirmed = confirmed
        # Ids, not the middlewares: an env that is printed must not lead to
        # a client's configuration.
        @taken_by  = []
        @lock      = Mutex.new
      end

      ##
      # @return [Symbol] :pass_on the first time +middleware+ sees this call;
      #   after that :refuse when the call spent a confirmation (one
      #   confirmation, one run of the app) and :verify when it did not;
      #   :verify for any other call
      #
      def take(middleware, env, token)
        return :verify unless for?(token) && @method == env["REQUEST_METHOD"].to_s &&
                              @path == env["PATH_INFO"].to_s

        id = middleware.object_id
        first = @lock.synchronize { !@taken_by.include?(id) && @taken_by.push(id) }
        return :pass_on if first

        @confirmed ? :refuse : :verify
      end
    end

    module_function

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

    def during(env, key, record)
      env[key] = record
      yield
    ensure
      record.finish
      env.delete(key) if env[key].equal?(record)
    end

    # What a {Middleware} mounted without options does with this call: see
    # {VerifiedCall#take}.
    def take_verified_call(middleware, env, token)
      record = env["agentadmit.verified_call"]
      record.instance_of?(VerifiedCall) ? record.take(middleware, env, token) : :verify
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
    # keys go. The consent verdict and caller class CallerConsent set stay
    # only when they were decided for this same token by a CallerConsent that
    # this pass runs inside of, and no pass was refused since.
    #
    def clear_for_agent_pass(env, token)
      AGENT_KEYS.each { |key| env.delete(key) }
      clear_consent(env) unless carried_consent?(env, token) && env["agentadmit.consent_binding"].verdict
    end

    # A second dispatch of a confirmed call was refused: its results go, the
    # record that says so stays for the next one.
    def clear_for_refused_dispatch(env)
      (AGENT_KEYS - %w[agentadmit.verified_call]).each { |key| env.delete(key) }
      clear_consent(env)
    end

    # The verify call of a carried consent answered with a grant.
    def renew_consent(env, consent)
      env["agentadmit.consent"] = consent
      env["agentadmit.caller_class"] = CallerConsent::EXTERNAL_AGENT
      env["agentadmit.consent_binding"].verdict = true
    end

    # Whether the env holds an external-agent verdict decided for this token
    # by a CallerConsent that is still handling the call.
    def carried_consent?(env, token)
      record = env["agentadmit.consent_binding"]
      record.instance_of?(TokenRecord) && record.for?(token)
    end

    ##
    # Remove the verdict and the caller class. The record of a CallerConsent
    # that is still handling the call stays, marked as without a verdict:
    # when a layer inside it calls a {Middleware} again, with this env or a
    # copy of it, that pass still has to ask for consent.
    #
    def clear_consent(env)
      record = env["agentadmit.consent_binding"]
      live = record.instance_of?(TokenRecord) && record.live?
      record.verdict = false if live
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
