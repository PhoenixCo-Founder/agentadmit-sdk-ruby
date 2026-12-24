# frozen_string_literal: true

require "digest"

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

    module_function

    # @return [String] what CallerConsent stores beside an external-agent verdict
    def binding_for(token)
      Digest::SHA256.hexdigest(token.to_s)
    end

    ##
    # What an accepted verification of an agent call writes under
    # `agentadmit.verified_call`: the token's digest, the method and the
    # path. A later {Middleware} that was mounted without options (the one
    # the Railtie adds) passes a call on unverified only when this record is
    # of the same token, method and path.
    #
    def verified_call_for(env, token)
      [binding_for(token), env["REQUEST_METHOD"], env["PATH_INFO"]].freeze
    end

    def verified_call?(env, token)
      record = env["agentadmit.verified_call"]
      record.is_a?(Array) && record == verified_call_for(env, token)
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
      bound = env["agentadmit.consent_binding"]
      return if bound.is_a?(String) && bound == binding_for(token)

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
