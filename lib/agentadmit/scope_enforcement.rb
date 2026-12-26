# frozen_string_literal: true

module AgentAdmit
  ##
  # Controller concern for scope enforcement in Rails controllers.
  #
  # Usage:
  #   class OrdersController < ApplicationController
  #     include AgentAdmit::ScopeEnforcement
  #
  #     before_action -> { require_scope!("read:orders") }, only: [:index, :show]
  #     before_action -> { require_scope_if_agent!("create:orders") }, only: [:create]
  #     before_action -> { require_presence! }, only: [:destroy]
  #   end
  #
  # On an action whose scope is confirm each time (1.16.0), have the action
  # check that the middleware declared the scope, or also that it sent the
  # action money. Both apply to agent calls only:
  #
  #   before_action -> { require_scope!("delete:records", declared: true) }
  #   before_action -> { require_scope!("write:payments", money: true) }
  #
  module ScopeEnforcement
    extend ActiveSupport::Concern

    private

    ##
    # Enforce scope — agent MUST have this scope or gets 403.
    #
    # @param scope [String]
    # @param declared [Boolean] 1.16.0: also refuse, with HTTP 500, an agent
    #   call the middleware verified without declaring this scope. The hosted
    #   service asks for a confirmation only for a declared scope, so a route
    #   the middleware's scope_for does not recognize (an optional format
    #   suffix, a trailing slash) would otherwise reach the action on the
    #   standing grant alone.
    # @param money [Boolean] 1.16.0: declared, and the call must also have
    #   carried action money.
    #
    def require_scope!(scope, declared: false, money: false)
      unless request.env["agentadmit.auth_type"] == "agent"
        render json: { error: "invalid_token", error_description: "AgentAdmit token required" }, status: :unauthorized
        return
      end

      return if agentadmit_undeclared_refused?(scope, declared: declared, money: money)
      return if agentadmit_money_scope_refused?(scope)

      scopes = request.env["agentadmit.scopes"] || []
      unless scopes.include?(scope)
        render json: {
          error: "insufficient_scope",
          required_scope: scope,
          granted_scopes: scopes,
          message: "This action requires '#{scope}' scope."
        }, status: :forbidden
      end
    end

    ##
    # Enforce scope only for agent tokens. Regular users pass through.
    # `declared:` and `money:` as on {#require_scope!}.
    #
    def require_scope_if_agent!(scope, declared: false, money: false)
      return unless request.env["agentadmit.auth_type"] == "agent"
      return if agentadmit_undeclared_refused?(scope, declared: declared, money: money)
      return if agentadmit_money_scope_refused?(scope)

      scopes = request.env["agentadmit.scopes"] || []
      unless scopes.include?(scope)
        render json: {
          error: "insufficient_scope",
          required_scope: scope,
          granted_scopes: scopes,
          message: "This action requires '#{scope}' scope."
        }, status: :forbidden
      end
    end

    ##
    # SDK 1.16.0. A call that carried action money was verified, and a
    # confirmation asked for, under the scope the middleware declared
    # (env["agentadmit.scope_used"]). When the scope this action enforces is
    # another one, the money was reported under a scope the action does not
    # use: an integration fault. The action is refused with HTTP 500
    # `server_error` rather than run on a confirmation decided for another
    # scope.
    #
    # @return [Boolean] true when the refusal was rendered
    #
    def agentadmit_money_scope_refused?(scope)
      return false unless request.env["agentadmit.action_money_sent"] == true
      return false if request.env["agentadmit.scope_used"] == scope

      render json: {
        error: "server_error",
        error_description: "Action money was reported under another scope than this action enforces."
      }, status: :internal_server_error
      true
    end

    ##
    # SDK 1.16.0. The check behind `declared:` and `money:`: the middleware
    # declared this very scope on the verify call, and, with `money:`, sent
    # action money with it.
    #
    # @return [Boolean] true when the refusal was rendered
    #
    def agentadmit_undeclared_refused?(scope, declared:, money:)
      return false unless declared || money

      sent = request.env["agentadmit.scope_used"] == scope
      sent &&= request.env["agentadmit.action_money_sent"] == true if money
      return false if sent

      what = money ? "scope and action money" : "scope"
      render json: {
        error: "server_error",
        error_description: "This action needs its #{what} reported on the verify call, and this request reached it without."
      }, status: :internal_server_error
      true
    end

    ##
    # Enforce human-presence verification -- agent's connection MUST have been
    # authorized with a completed WebAuthn presence ceremony or gets 403.
    # Fail closed: connections from servers that predate the presence feature
    # (no presence block) are treated as not verified.
    #
    def require_presence!
      unless request.env["agentadmit.auth_type"] == "agent"
        render json: { error: "invalid_token", error_description: "AgentAdmit token required" }, status: :unauthorized
        return
      end

      presence = request.env["agentadmit.presence"]
      unless presence.is_a?(Hash) && presence["verified"] == true
        render json: {
          error: "presence_required",
          error_description: "This action requires a connection authorized with human presence verification."
        }, status: :forbidden
      end
    end

    ##
    # Get the current agent/user context.
    #
    def agentadmit_context
      {
        auth_type: request.env["agentadmit.auth_type"],
        user_id: request.env["agentadmit.user_id"],
        scopes: request.env["agentadmit.scopes"],
        connection_id: request.env["agentadmit.connection_id"],
        agent_label: request.env["agentadmit.agent_label"],
        presence: request.env["agentadmit.presence"],
        # Confirm-each-time (1.11.0): the confirmation the hosted service
        # spent to accept THIS call, or nil. An app running its own
        # transaction step-up can treat a present block as that confirmation
        # instead of asking the human twice.
        action_confirmation: request.env["agentadmit.action_confirmation"],
      }
    end
  end
end
