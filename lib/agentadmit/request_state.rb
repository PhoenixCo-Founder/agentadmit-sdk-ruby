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

    # Written by CallerConsent. The binding is the SHA-256 of the agent token
    # an external-agent verdict was decided for.
    CONSENT_KEYS = %w[
      agentadmit.consent
      agentadmit.caller_class
      agentadmit.consent_binding
    ].freeze

    ##
    # The record an accepted verification puts under
    # `agentadmit.verified_call` while its middleware is calling the app: the
    # token's digest and copies of the method and the path. It is good for
    # that one downstream call. The middleware that wrote it ends it when the
    # app returns or raises, so a copy of the env kept from the call holds a
    # record that no longer counts.
    #
    class VerifiedCall
      def initialize(env, token)
        @binding = RequestState.binding_for(token)
        @method  = env["REQUEST_METHOD"].to_s.dup.freeze
        @path    = env["PATH_INFO"].to_s.dup.freeze
        @live    = true
      end

      def finish
        @live = false
      end

      def covers?(env, token)
        @live && @binding == RequestState.binding_for(token) &&
          @method == env["REQUEST_METHOD"].to_s && @path == env["PATH_INFO"].to_s
      end
    end

    module_function

    # @return [String] what CallerConsent stores beside an external-agent verdict
    def binding_for(token)
      Digest::SHA256.hexdigest(token.to_s)
    end

    ##
    # Run the downstream app for a call that was just verified. A {Middleware}
    # further in that was mounted without options (the one the Railtie adds)
    # passes the call on unverified only while this block runs, and only for
    # the same token, method and path.
    #
    def during_verified_call(env, token)
      record = VerifiedCall.new(env, token)
      env["agentadmit.verified_call"] = record
      yield
    ensure
      record&.finish
      env.delete("agentadmit.verified_call") if env["agentadmit.verified_call"].equal?(record)
    end

    def verified_call?(env, token)
      record = env["agentadmit.verified_call"]
      record.instance_of?(VerifiedCall) && record.covers?(env, token)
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
    # only when they were decided for this same token.
    #
    def clear_for_agent_pass(env, token)
      AGENT_KEYS.each { |key| env.delete(key) }
      clear_consent(env) unless carried_consent?(env, token)
    end

    # Whether the env holds an external-agent verdict CallerConsent decided
    # for this token.
    def carried_consent?(env, token)
      bound = env["agentadmit.consent_binding"]
      bound.is_a?(String) && bound == binding_for(token)
    end

    def clear_consent(env)
      CONSENT_KEYS.each { |key| env.delete(key) }
    end

    ##
    # A pass of {Middleware} without an agent token. When the env holds
    # anything of an agent call, all of it goes. A decision CallerConsent
    # made for a human session or in-app AI on this env is left in place.
    #
    def clear_for_tokenless_pass(env)
      clear_all(env) if agent_state?(env)
    end

    def agent_state?(env)
      return true if env["agentadmit.auth_type"] == "agent"
      return true if env["agentadmit.caller_class"] == "external_agent"
      return true if env.key?("agentadmit.consent_binding")

      (AGENT_KEYS - %w[agentadmit.auth_type]).any? { |key| env.key?(key) }
    end
  end
end
