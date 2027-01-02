# frozen_string_literal: true

require "net/http"
require "json"
require "uri"
require "digest"

module AgentAdmit
  ##
  # Mandatory introspection client -- validates tokens via AgentAdmit hosted service.
  # No local JWT decode. Every verification call goes through AgentAdmit.
  #
  class IntrospectionClient
    # Hard cap on any single retry wait -- including a server-supplied Retry-After.
    MAX_RETRY_WAIT_MS = 30_000
    # Hard cap on cumulative wait across all retries of a single verify call.
    MAX_RETRY_BUDGET_MS = 120_000

    # Confirm-each-time (1.11.0). Request header an agent sets on its retry
    # after the human completed the hosted confirmation ceremony, and the
    # Rack env key Rack exposes it under.
    ACTION_ATTESTATION_HEADER   = "X-AgentAdmit-Action-Attestation"
    ACTION_ATTESTATION_RACK_KEY = "HTTP_X_AGENTADMIT_ACTION_ATTESTATION"

    # Hosted BodySchema caps on the verify route for the confirm-each-time
    # fields (endpoint <=500 and method <=20 are enforced elsewhere).
    ATTESTATION_MAX = 120
    DIGEST_MAX      = 128
    SUMMARY_MAX     = 200
    # A scope name is at most 120 characters; a call that carries action
    # money must name one (SDK 1.16.0).
    SCOPE_MAX       = 120
    # Default limit for the request body {Middleware} reads on a route with
    # an action summary or a money option (SDK 1.16.0): 10 MiB, the limit
    # Go's net/http puts on a URL-encoded form body (net/http request.go,
    # parsePostForm), which the Go SDK uses for the same read.
    DEFAULT_MAX_ACTION_BODY_BYTES = 10 * 1024 * 1024
    OUTCOMES        = %w[executed failed unknown].freeze
    STATUS_CLASSES  = %w[1xx 2xx 3xx 4xx 5xx].freeze

    IntrospectionResult = Struct.new(:user_id, :connection_id, :scopes, :agent_label,
                                     :sub, :role, :app_id, :jti, :exp, :consent,
                                     :presence, :purpose, :user_intent,
                                     :action_confirmation, :audit_row_id,
                                     :consumed_receipt, :designated_agent,
                                     :agent_reported, keyword_init: true) do
      def has_scope?(scope)
        scopes.include?(scope)
      end

      # Consent Ledger verdict for the external-agent path (additive; may be
      # nil). A denied verdict means the app returns its own 403 -- the token
      # itself stays valid (consent is orthogonal to revocation).
      #
      # Contract: grants ONLY on an explicit boolean true. An ABSENT block is
      # NEVER a grant -- the hosted service deliberately omits it when its
      # consent-store read fails (designed degraded mode), so absence here
      # fails closed. A missing or non-boolean granted value is likewise
      # denied (malformed = deny). Callers that want the authoritative answer
      # for an absent/malformed verdict should resolve it through
      # #check_consent for the external_agent class (CallerConsent does this
      # automatically).
      def consent_granted?
        consent.is_a?(Hash) && consent["granted"] == true
      end

      # Human-presence fact from the WebAuthn step-up (additive; may be nil).
      # True ONLY when the connection was authorized by a human who completed
      # a presence ceremony on the consent page: verified must be the boolean
      # true. Absence fails closed -- older servers never send the block, and
      # connections minted without a ceremony carry verified: false, so
      # nil/false/malformed all read as not verified.
      def presence_verified?
        presence.is_a?(Hash) && presence["verified"] == true
      end

      # `purpose` (String or nil) is the declared purpose: the user-facing
      # reason recorded on the grant at the consent moment. Review-time record
      # only, never an enforcement input; authorization decisions ride scopes,
      # connection status, and consent.

      # `user_intent` (String or nil) is the user-declared intent: the user's
      # OWN words, typed at the consent moment (purpose is the app's words;
      # user_intent is the user's). Review-time record only, never an
      # enforcement input; authorization decisions ride scopes, connection
      # status, and consent.

      # `action_confirmation` (Hash or nil) is the confirm-each-time
      # attestation the hosted service CONSUMED to accept this call:
      # {"action_session_id" => String, "consumed" => true}. Present only
      # when a fresh human confirmation was spent on exactly this action, and
      # only when the block is strictly typed -- anything else is dropped. An
      # app that runs its own transaction step-up can treat this as that
      # confirmation instead of asking the human twice.
      def action_confirmed?
        action_confirmation.is_a?(Hash) && action_confirmation["consumed"] == true
      end

      # `audit_row_id` (String or nil) identifies the hosted audit row for
      # this successful verify call. Use it with #report_outcome after the
      # application observes whether its handler executed or failed.

      # `consumed_receipt` (Hash or nil) is a replay diagnostic for an
      # already-consumed confirm-each-time attestation. It is not a fresh
      # authorization and must not be treated as permission to run.

      # `designated_agent` (Hash or nil) is what the USER said on AgentAdmit's
      # consent page: which agent app the connection is for and, optionally,
      # which AI model family it mainly uses:
      # {"agent_id" => String|nil, "name" => String,
      #  "source" => "user_declared",
      #  "model" => {"model_id" => String|nil, "name" => String} | nil}.
      # It is the user's statement, recorded with the grant; it is not a
      # verified identity of the agent. `agent_id` / `model_id` are nil when
      # the user typed a name that is not on the app's list.

      # `agent_reported` (Hash or nil) is what the AGENT reported about itself
      # when it redeemed the connection token:
      # {"platform" => String|nil,
      #  "model" => {"id" => String, "version" => String|nil} | nil}.
      # Unverified. Both fields are review-time records only, never an
      # enforcement input; authorization decisions ride scopes, connection
      # status, and consent.
    end

    class << self
      def status_class_for(status)
        code = Integer(status) rescue nil
        return nil unless code && (100..599).cover?(code)

        "#{code / 100}xx"
      end

      def outcome_for_status(status)
        return nil unless status_class_for(status)

        code = Integer(status)
        # 1.16.0: a server error does not say whether the action happened.
        code < 400 ? "executed" : (code < 500 ? "failed" : "unknown")
      rescue ArgumentError, TypeError
        nil
      end

      ##
      # `sha256:<hex>` over the RAW request body bytes, so a confirmation
      # covers the exact payload and not merely the route. nil for an empty
      # or absent body (the field is then omitted, never sent as null).
      #
      # @param body [String, nil] raw request body bytes
      # @return [String, nil]
      #
      def request_digest_for(body)
        return nil unless body.is_a?(String) && !body.empty?

        "sha256:#{Digest::SHA256.hexdigest(body)}"
      end

      ##
      # A strictly-typed copy of the wire `confirmation` block, or nil when
      # it is malformed. ids/urls/expiry/scope must be Strings; method,
      # endpoint, request_digest and summary are nullable Strings (anything
      # else reads as nil). "enrollment_required" (1.15.0) is present only
      # when the wire value is true or false. Nothing outside the contract
      # is copied through.
      #
      # @param raw [Object] the `confirmation` value from the hosted response
      # @return [Hash, nil]
      #
      def parse_action_confirmation(raw)
        return nil unless raw.is_a?(Hash)
        return nil unless %w[action_session_id action_session_url expires_at scope]
                          .all? { |key| raw[key].is_a?(String) }

        nullable = ->(value) { value.is_a?(String) ? value : nil }
        confirmation = {
          "action_session_id"  => raw["action_session_id"],
          "action_session_url" => raw["action_session_url"],
          "expires_at"         => raw["expires_at"],
          "scope"              => raw["scope"],
          "method"             => nullable.call(raw["method"]),
          "endpoint"           => nullable.call(raw["endpoint"]),
          "request_digest"     => nullable.call(raw["request_digest"]),
          "summary"            => nullable.call(raw["summary"])
        }
        # SDK 1.15.0: kept only when the wire value is true or false; any
        # other value reads as if the key were missing (never coerced).
        enrollment = raw["enrollment_required"]
        confirmation["enrollment_required"] = enrollment if enrollment == true || enrollment == false
        copy_money_members(raw, confirmation)
      end

      # SDK 1.16.0: "amount", "currency" and "payee" are copied onto a typed
      # confirmation or declined block only when the wire value is a String,
      # so the block of an action without money is unchanged.
      def copy_money_members(raw, block)
        ActionMoney::KEYS.each { |key| block[key] = raw[key] if raw[key].is_a?(String) }
        block
      end

      ##
      # The app-supplied summary as it goes on the wire, or nil: trimmed and
      # cut to SUMMARY_MAX UTF-16 code units (the unit of the hosted limit),
      # between characters, with the cut end trimmed again so that capping a
      # capped summary changes nothing. The count of UTF-16 units stops at the
      # cut; the check for valid UTF-8 and the trim read the whole text.
      # A String that is not valid UTF-8 text gives nil (no summary).
      #
      # @param value [Object]
      # @return [String, nil]
      #
      def cap_summary(value)
        text = ActionMoney.wire_text(value)
        return nil if text.nil?

        text = text.strip
        return nil if text.empty?

        units = 0
        kept = 0
        cut = false
        text.each_char do |char|
          width = char.ord > 0xFFFF ? 2 : 1
          if units + width > SUMMARY_MAX
            cut = true
            break
          end
          units += width
          kept += 1
        end
        cut ? text[0, kept].rstrip : text
      end

      ##
      # The typed error for a hosted HTTP 400 that refuses action fields, or
      # nil for any other 400: `error` is "invalid_request" and
      # `invalid_fields` is a non-empty list of Strings that are all action
      # field names.
      #
      # @param body [String, nil] the raw response body
      # @return [ActionFieldsRejectedError, nil]
      #
      def parse_action_fields_rejected(body)
        data = begin
          JSON.parse(body.to_s)
        rescue JSON::ParserError, TypeError
          nil
        end
        return nil unless data.is_a?(Hash) && data["error"] == "invalid_request"

        fields = data["invalid_fields"]
        return nil unless fields.is_a?(Array) && !fields.empty?
        return nil unless fields.all? { |f| ActionFieldsRejectedError::ACTION_FIELD_NAMES.include?(f) }

        ActionFieldsRejectedError.new(fields.uniq, description: data["error_description"])
      end

      ##
      # A strictly-typed copy of the wire `declined` block (SDK 1.12.0), or
      # nil when it is malformed. action_session_id, declined_at, hold_until
      # and scope must be Strings; method, endpoint, request_digest and
      # summary are nullable Strings (anything else reads as nil). Nothing
      # outside the contract is copied through.
      #
      # @param raw [Object] the `declined` value from the hosted response
      # @return [Hash, nil]
      #
      def parse_action_decline(raw)
        return nil unless raw.is_a?(Hash)
        return nil unless %w[action_session_id declined_at hold_until scope]
                          .all? { |key| raw[key].is_a?(String) }

        nullable = ->(value) { value.is_a?(String) ? value : nil }
        declined = {
          "action_session_id" => raw["action_session_id"],
          "declined_at"       => raw["declined_at"],
          "hold_until"        => raw["hold_until"],
          "scope"             => raw["scope"],
          "method"            => nullable.call(raw["method"]),
          "endpoint"          => nullable.call(raw["endpoint"]),
          "request_digest"    => nullable.call(raw["request_digest"]),
          "summary"           => nullable.call(raw["summary"])
        }
        copy_money_members(raw, declined)
      end

      ##
      # A strictly-typed replay diagnostic for an already-consumed action
      # attestation, or nil when the block is absent/malformed. This is a
      # receipt for an earlier consumption event, not authorization for this
      # call.
      #
      def parse_consumed_receipt(raw)
        return nil unless raw.is_a?(Hash)
        return nil unless raw["consumed_at"].is_a?(String)
        return nil unless raw["connection_id"].is_a?(String)

        { "consumed_at"   => raw["consumed_at"],
          "connection_id" => raw["connection_id"],
          "chain_seq"     => raw["chain_seq"].is_a?(Integer) ? raw["chain_seq"] : nil,
          "row_hash"      => raw["row_hash"].is_a?(String) ? raw["row_hash"] : nil }
      end

      ##
      # The user's agent designation from a verify response, or nil when the
      # block is absent, null, or not a user-declared designation. Strict: a
      # non-empty String name and source "user_declared", or the whole block
      # is dropped. A malformed model is dropped and the app is kept. This is
      # what the user said on the consent page, not a verified identity.
      #
      # @param raw [Object] the `designated_agent` value from the verify body
      # @return [Hash, nil]
      #
      def parse_designated_agent(raw)
        return nil unless raw.is_a?(Hash)
        name = raw["name"]
        return nil unless name.is_a?(String) && !name.empty?
        return nil unless raw["source"] == "user_declared"

        m = raw["model"]
        model =
          if m.is_a?(Hash) && m["name"].is_a?(String) && !m["name"].empty?
            { "model_id" => m["model_id"].is_a?(String) ? m["model_id"] : nil,
              "name"     => m["name"] }
          end

        { "agent_id" => raw["agent_id"].is_a?(String) ? raw["agent_id"] : nil,
          "name"     => name,
          "source"   => "user_declared",
          "model"    => model }
      end

      ##
      # What the agent reported about itself at token exchange, or nil when
      # the block carries neither a platform nor a model id. Unverified.
      #
      # @param raw [Object] the `agent_reported` value from the verify body
      # @return [Hash, nil]
      #
      def parse_agent_reported(raw)
        return nil unless raw.is_a?(Hash)

        platform = raw["platform"]
        platform = nil unless platform.is_a?(String) && !platform.empty?
        m = raw["model"]
        model =
          if m.is_a?(Hash) && m["id"].is_a?(String) && !m["id"].empty?
            { "id"      => m["id"],
              "version" => m["version"].is_a?(String) ? m["version"] : nil }
          end
        return nil if platform.nil? && model.nil?

        { "platform" => platform, "model" => model }
      end

      ##
      # The agent's X-AgentAdmit-Action-Attestation header from a Rack env:
      # first value only, trimmed, capped at 120 characters. nil when absent
      # or empty, so the field is omitted from the verify body.
      #
      # @param env [Hash] the Rack env
      # @return [String, nil]
      #
      def action_attestation_from_env(env)
        return nil unless env.is_a?(Hash)

        raw = env[ACTION_ATTESTATION_RACK_KEY]
        raw = raw.first if raw.is_a?(Array)
        return nil unless raw.is_a?(String)

        # Rack folds a repeated header into one comma-joined String; an
        # attestation id is a single opaque value, so take the first.
        value = raw.split(",").first.to_s.strip
        value.empty? ? nil : value[0, ATTESTATION_MAX]
      end
    end

    def initialize(config = nil)
      @config = config || AgentAdmit.configuration || Config.new
      @config.validate_api_key!
    end

    ##
    # Validate an ag_at_ token via introspection.
    #
    # Automatically retries on HTTP 429 with exponential backoff + jitter.
    # Raises {RateLimitError} when retries are exhausted.
    #
    # Per-call audit telemetry (all optional, all omitted from the request
    # body when unknown -- never sent as null or empty string):
    #
    # @param token [String] The full token including ag_at_ prefix
    # @param scope_used [String, nil] the single scope this call enforces
    #   (from the scope-enforcing integration point). Never a joined list;
    #   omit for bare auth resolution / presence-only gates.
    # @param endpoint [String, nil] inbound request path. Sent path-only:
    #   the query string is stripped (queries can carry PII) and the path is
    #   truncated to 500 characters.
    # @param method [String, nil] inbound HTTP method; sent uppercased,
    #   capped at 20 characters.
    # @param action_attestation_id [String, nil] confirm-each-time (1.11.0):
    #   the single-use attestation id from a completed hosted ceremony, which
    #   the agent presents on its retry via the
    #   X-AgentAdmit-Action-Attestation header. Capped at 120 characters.
    # @param request_digest [String, nil] `sha256:<hex>` over the raw request
    #   body, so the confirmation covers the exact payload, not just the
    #   route. Capped at 128 characters.
    # @param action_summary [String, nil] the app's plain-language
    #   description of THIS action, shown to the human on the hosted
    #   confirmation page and committed into the signature. Trimmed and
    #   capped at 200 UTF-16 code units. AgentAdmit does not verify the
    #   summary against the request; the signature commits to the text as sent.
    # @param action_money [ActionMoney, Hash, nil] SDK 1.16.0: the amount,
    #   currency and payee your app reports for a confirm-each-time action
    #   that moves money, sent as action_amount, action_currency and
    #   action_payee exactly as given (see {ActionMoney}). Only nil means no
    #   money. Needs scope_used. The amount is the one your app reports.
    # @return [IntrospectionResult]
    # @raise [ActionMoneyOptionError] if action_money is not nil, an
    #   ActionMoney or a well-formed Hash, or is given without a scope; no
    #   request is made
    # @raise [ActionFieldsRejectedError] if the hosted service refused an
    #   action field (HTTP 400 invalid_request naming only action fields)
    # @raise [InvalidTokenError] if validation fails
    # @raise [ActiveDenialError] (incl. {InsufficientScopeError},
    #   {BoundExceededError}, {ConfirmationRequiredError}) if the response is
    #   active but carries an error string -- the service refused this call;
    #   always a denial
    # @raise [IntrospectionError] if the service is unreachable
    # @raise [RateLimitError] if rate-limited and retries exhausted
    #
    def verify(token, scope_used: nil, endpoint: nil, method: nil, consent_first: false,
               action_attestation_id: nil, request_digest: nil, action_summary: nil,
               action_money: nil)
      unless token.start_with?(@config.token_prefix_access)
        raise InvalidTokenError, "Not an AgentAdmit access token"
      end

      # Read once, before any request: the same values go out on every
      # rate-limit retry. Money needs the scope the call exercises.
      money = ActionMoney.from(action_money)
      if money && !(scope_used.is_a?(String) && !scope_used.strip.empty? &&
                    scope_used.length <= SCOPE_MAX)
        raise ActionMoneyOptionError.new(:no_scope)
      end

      payload = JSON.generate(
        build_verify_body(token, scope_used: scope_used, endpoint: endpoint, method: method,
                                 consent_first: consent_first,
                                 action_attestation_id: action_attestation_id,
                                 request_digest: request_digest,
                                 action_summary: action_summary, money: money)
      )

      max_retries = @config.respond_to?(:max_retries) ? @config.max_retries.to_i : 3
      delay_ms    = 1000 # initial backoff in milliseconds
      waited_ms   = 0    # cumulative wait across retries

      uri  = URI.parse(@config.verify_url)
      http = build_http(uri)

      (0..max_retries).each do |attempt|
        request = build_request(uri, payload)

        begin
          response = http.request(request)
        rescue StandardError => e
          raise IntrospectionError, "Introspection failed: #{e.message}"
        end

        status = response.code.to_i

        if status == 429
          retry_after  = parse_float_header(response, "Retry-After")
          rl_limit     = parse_int_header(response, "X-RateLimit-Limit")
          rl_remaining = parse_int_header(response, "X-RateLimit-Remaining")
          rl_reset     = parse_int_header(response, "X-RateLimit-Reset")

          if attempt >= max_retries
            raise RateLimitError.new(
              "AgentAdmit rate limit exceeded. Max retries (#{max_retries}) exhausted.",
              retry_after: retry_after,
              limit: rl_limit,
              remaining: rl_remaining,
              reset: rl_reset
            )
          end

          # Compute wait: Retry-After beats exponential backoff, but both are
          # capped -- Retry-After is untrusted server input and must not pin
          # the caller.
          requested_ms = retry_after ? (retry_after * 1000).ceil : delay_ms
          wait_ms   = [[requested_ms, 0].max, MAX_RETRY_WAIT_MS].min
          jitter_ms = rand(0..500)
          total_ms  = wait_ms + jitter_ms

          if waited_ms + total_ms > MAX_RETRY_BUDGET_MS
            raise RateLimitError.new(
              "AgentAdmit rate limit retry budget (#{MAX_RETRY_BUDGET_MS / 1000}s) exhausted.",
              retry_after: retry_after,
              limit: rl_limit,
              remaining: rl_remaining,
              reset: rl_reset
            )
          end
          waited_ms += total_ms

          warn "[AgentAdmit] Rate-limited (attempt #{attempt + 1}/#{max_retries}). " \
               "Retrying in #{total_ms}ms."

          sleep(total_ms / 1000.0)
          delay_ms = [delay_ms * 2, 30_000].min
          next
        end

        # Non-429: only treat 2xx as a candidate for a valid token.
        unless (200..299).cover?(status)
          if status == 401
            data = JSON.parse(response.body) rescue {}
            description = data.is_a?(Hash) ? data["error_description"] : nil
            description = "Token validation failed" unless description.is_a?(String) && !description.empty?
            raise InvalidTokenError, description
          end
          if status == 400
            rejected = self.class.parse_action_fields_rejected(response.body)
            raise rejected if rejected
          end
          raise IntrospectionError, "Verification service returned #{response.code}"
        end

        # 2xx -- parse and strictly validate the response body.
        data = begin
          JSON.parse(response.body.to_s)
        rescue JSON::ParserError
          raise IntrospectionError, "Introspection response is not valid JSON"
        end
        raise IntrospectionError, "Introspection response is not a JSON object" unless data.is_a?(Hash)

        # active must be strictly true (boolean).
        unless data["active"] == true
          reason = data["error"]
          reason = "invalid_token" unless reason.is_a?(String) && !reason.empty?
          raise InvalidTokenError.new("Token is not active: #{reason}", code: reason)
        end

        # Active-error fail-closed: `active: true` with a string `error`
        # means the token is valid but the authorization service refused
        # THIS call (insufficient_scope, bound_exceeded, or anything the
        # service may add later). Every such response is a DENIAL, never a
        # pass-through -- unknown error strings included.
        if data["error"].is_a?(String) && !data["error"].empty?
          raise_active_denial!(data, scope_used)
        end

        # Validate that consumed fields have the expected types when present.
        validate_introspection_types!(data)

        # Keep the consent block only when it is a Hash; anything else reads
        # as nil. Absent and malformed are both safe: neither is ever a grant
        # (consent_granted? fails closed, and CallerConsent resolves the
        # authoritative verdict through the Consent Ledger).
        consent = data["consent"]
        consent = nil unless consent.is_a?(Hash)

        # Presence rides along when the platform returns it. Same strictness
        # as active: verified must be the boolean true or false, never coerced.
        # A malformed block is dropped -- presence_verified? fails closed on
        # nil, so dropping cannot fail open.
        presence = data["presence"]
        presence = nil unless presence.is_a?(Hash) && [true, false].include?(presence["verified"])

        # Declared purpose passes through as-is when it is a String (the
        # hosted /verify returns it nullable). It is a review-time record,
        # never an enforcement input, so a malformed value is simply dropped.
        purpose = data["purpose"]
        purpose = nil unless purpose.is_a?(String)

        # User-declared intent passes through the same way (the hosted
        # /verify returns it nullable). Review-time record, never an
        # enforcement input, so a malformed value is simply dropped.
        user_intent = data["user_intent"]
        user_intent = nil unless user_intent.is_a?(String)

        # Confirm-each-time (1.11.0): the confirmation this accepted call
        # SPENT. Strict -- a String session id and a literal boolean true
        # consumed flag, or the block is dropped entirely. Surfacing a
        # half-formed block would let an app skip its own step-up on a
        # confirmation that was never actually consumed.
        action_confirmation = data["action_confirmation"]
        action_confirmation =
          if action_confirmation.is_a?(Hash) &&
             action_confirmation["action_session_id"].is_a?(String) &&
             action_confirmation["consumed"] == true
            { "action_session_id" => action_confirmation["action_session_id"],
              "consumed" => true }
          end

        audit_row_id = data["audit_row_id"]
        audit_row_id = nil unless audit_row_id.is_a?(String)
        consumed_receipt = self.class.parse_consumed_receipt(data["consumed_receipt"])

        # Agent designation (1.14.0): what the user said the connection is
        # for, and what the agent reported about itself. Review-time records,
        # never an enforcement input, so a malformed block is dropped rather
        # than failing the verify.
        designated_agent = self.class.parse_designated_agent(data["designated_agent"])
        agent_reported = self.class.parse_agent_reported(data["agent_reported"])

        return IntrospectionResult.new(
          user_id:      data["user_id"],
          connection_id: data["connection_id"],
          scopes:       data["scopes"] || [],
          agent_label:  data["agent_label"] || "Unknown Agent",
          sub:          data["sub"],
          role:         data["role"],
          app_id:       data["app_id"],
          jti:          data["jti"],
          exp:          data["exp"],
          consent:      consent,
          presence:     presence,
          purpose:      purpose,
          user_intent:  user_intent,
          action_confirmation: action_confirmation,
          audit_row_id: audit_row_id,
          consumed_receipt: consumed_receipt,
          designated_agent: designated_agent,
          agent_reported: agent_reported
        )
      end

      # Should never be reached
      raise IntrospectionError, "Unexpected exit from retry loop"
    end

    ##
    # Report what the application observed after a successful verify call.
    #
    # This appends an outcome row to the hosted tamper-evident audit chain.
    # It reports the app's observed result; it is not independent proof of
    # execution. Use outcome: "unknown" only when you explicitly cannot
    # classify the result.
    #
    # @param audit_row_id [String] result.audit_row_id from #verify
    # @param outcome [String] "executed" | "failed" | "unknown"
    # @param status_class [String, nil] "1xx".."5xx" or nil
    # @return [Hash] parsed hosted outcome response
    # @raise [ArgumentError] invalid arguments
    # @raise [IntrospectionError] hosted service unreachable or rejected the report
    #
    def report_outcome(audit_row_id, outcome:, status_class: nil)
      unless audit_row_id.is_a?(String) && !audit_row_id.empty?
        raise ArgumentError, "audit_row_id is required"
      end
      unless OUTCOMES.include?(outcome)
        raise ArgumentError, "outcome must be executed, failed, or unknown"
      end
      unless status_class.nil? || STATUS_CLASSES.include?(status_class)
        raise ArgumentError, "status_class must be 1xx, 2xx, 3xx, 4xx, 5xx, or nil"
      end

      origin = @config.api_url.sub(%r{/\z}, "")
      uri = URI.parse("#{origin}/api/v1/audit/#{audit_row_id}/outcome")
      http = build_http(uri)

      request = Net::HTTP::Post.new(uri.path)
      request["Authorization"] = "Bearer #{@config.api_key}"
      request["Content-Type"]  = "application/json"
      request.body = JSON.generate(outcome: outcome, status_class: status_class)

      response = begin
        http.request(request)
      rescue StandardError => e
        raise IntrospectionError, "Outcome report failed: #{e.message}"
      end

      unless (200..299).cover?(response.code.to_i)
        data = JSON.parse(response.body) rescue {}
        raise IntrospectionError,
              data["error_description"] || data["error"] || "Outcome report returned #{response.code}"
      end

      receipt = begin
        JSON.parse(response.body.to_s)
      rescue JSON::ParserError
        nil
      end
      row = receipt["outcome_row_id"] if receipt.is_a?(Hash)
      # The hosted service names the row it stored and repeats the outcome.
      unless row.is_a?(String) && row.match?(/[^[:space:]\x00]/) && receipt["outcome"] == outcome
        raise IntrospectionError,
              "Outcome report returned #{response.code} with an unreadable receipt; it may have been stored"
      end
      receipt
    end

    CALLER_CLASSES = %w[human_session in_app_ai external_agent].freeze

    ##
    # Ask the Consent Ledger whether a caller class may act on a user's data.
    # Decision point for the token-less caller classes (human_session,
    # in_app_ai); external agents get the same verdict on the verify result.
    #
    # @param app_user_id [String] your app's identifier for the data owner
    # @param caller_class [String] "human_session" | "in_app_ai" | "external_agent"
    # @param scope_group [String, nil] optional finer-than-class group
    # @return [Hash] verdict: granted, caller_class, scope_group, source, evaluated_at
    # @raise [ArgumentError] unknown caller_class
    # @raise [IntrospectionError] hosted service unreachable or rejected the call
    #
    def check_consent(app_user_id:, caller_class:, scope_group: nil)
      unless CALLER_CLASSES.include?(caller_class)
        raise ArgumentError, "caller_class must be one of #{CALLER_CLASSES.join(', ')}"
      end

      uri  = URI.parse("#{@config.api_url.sub(%r{/\z}, '')}/api/v1/consent/check")
      http = build_http(uri)

      request = Net::HTTP::Post.new(uri.path)
      request["Authorization"] = "Bearer #{@config.api_key}"
      request["Content-Type"]  = "application/json"
      body = { app_user_id: app_user_id, caller_class: caller_class }
      body[:scope_group] = scope_group if scope_group
      request.body = JSON.generate(body)

      response = begin
        http.request(request)
      rescue StandardError => e
        raise IntrospectionError, "Consent check failed: #{e.message}"
      end

      unless (200..299).cover?(response.code.to_i)
        data = JSON.parse(response.body) rescue {}
        raise IntrospectionError,
              data["error_description"] || data["error"] || "Consent check returned #{response.code}"
      end

      # 2xx -- parse strictly; a garbage body must not read as an empty verdict.
      verdict = begin
        JSON.parse(response.body.to_s)
      rescue JSON::ParserError
        raise IntrospectionError, "Consent check response is not valid JSON"
      end
      # 1.16.0: an answer that states no true or false is no answer.
      unless verdict.is_a?(Hash) && [true, false].include?(verdict["granted"])
        raise IntrospectionError, "Consent check response carries no verdict"
      end

      verdict
    end

    private

    ##
    # Enforce that the fields the middleware relies on have the correct types.
    # Any type mismatch means we cannot safely use the response -- treat as invalid.
    #
    # @raise [InvalidTokenError]
    #
    def validate_introspection_types!(data)
      # user_id is required and must be a String.
      unless data["user_id"].is_a?(String)
        raise InvalidTokenError, "Introspection returned no user"
      end

      # agent_id, connection_id -- must be String when present.
      %w[agent_id connection_id].each do |field|
        val = data[field]
        next if val.nil?
        unless val.is_a?(String)
          raise InvalidTokenError, "Introspection field '#{field}' must be a String"
        end
      end

      # scopes -- must be Array of Strings when present.
      if data.key?("scopes")
        scopes = data["scopes"]
        unless scopes.is_a?(Array) && scopes.all? { |s| s.is_a?(String) }
          raise InvalidTokenError, "Introspection field 'scopes' must be an Array of Strings"
        end
      end
    end

    def build_http(uri)
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl     = uri.scheme == "https"
      http.read_timeout = 5
      http.open_timeout = 5
      http
    end

    ##
    # Map an active-response error string to its typed denial (always raises).
    #
    #  - insufficient_scope: token valid, enforced scope not granted. Carries
    #    the step-up fields: required_scope from the hosted response when
    #    present, else the scope this call enforced; granted_scopes from the
    #    hosted response when present.
    #  - bound_exceeded: the hosted bounded-capabilities layer refused the
    #    call; hosted fields ride along verbatim on the error's data.
    #  - confirmation_required: the scope IS granted but this call needs a
    #    fresh human confirmation; the staged ceremony rides along, strictly
    #    typed, so the agent can hand the link to the human. A malformed
    #    ceremony block degrades to the generic denial -- fail closed rather
    #    than relay an unusable confirmation.
    #  - confirmation_declined: the user declined this exact action on the
    #    hosted page; the hold rides along, strictly typed, so the agent can
    #    relay the decline to the user. A malformed block degrades to the
    #    generic denial.
    #  - anything else: unknown refusal -> generic typed denial. Fail closed.
    #
    def raise_active_denial!(data, scope_used)
      case data["error"]
      when "insufficient_scope"
        required = data["required_scope"].is_a?(String) ? data["required_scope"] : scope_used
        granted  = data["granted_scopes"]
        granted  = data["scopes"] unless granted.is_a?(Array)
        granted  = nil unless granted.is_a?(Array)
        raise InsufficientScopeError.new(
          data["error_description"] || "Scope not granted",
          required_scope: required, granted_scopes: granted, data: data
        )
      when "bound_exceeded"
        raise BoundExceededError.new(
          data["error_description"] || "Call refused by the authorization service.",
          data: data
        )
      when "confirmation_required"
        confirmation = self.class.parse_action_confirmation(data["confirmation"])
        if confirmation
          description = data["error_description"]
          description = ConfirmationRequiredError::DESCRIPTION unless
            description.is_a?(String) && !description.empty?
          # SDK 1.15.0: the user has no passkey yet, so the link alone cannot
          # be used; the agent is told to send the user into the app.
          description = ConfirmationRequiredError::ENROLLMENT_REQUIRED_DESCRIPTION if
            confirmation["enrollment_required"] == true
          status = data["attestation_status"]
          raise ConfirmationRequiredError.new(
            description,
            confirmation: confirmation,
            attestation_status: status.is_a?(String) ? status : nil,
            data: data
          )
        end
        # Malformed ceremony: fall through to the generic denial below.
        raise ActiveDenialError.new(
          "Call refused by the authorization service.",
          code: "confirmation_required", data: data
        )
      when "confirmation_declined"
        # SDK 1.12.0: the user declined exactly this action on the hosted
        # page and the hold still runs. Relay the decline so the agent can
        # tell the user instead of nagging with a link.
        declined = self.class.parse_action_decline(data["declined"])
        if declined
          description = data["error_description"]
          description = ConfirmationDeclinedError::DESCRIPTION unless
            description.is_a?(String) && !description.empty?
          status = data["attestation_status"]
          raise ConfirmationDeclinedError.new(
            description,
            declined: declined,
            attestation_status: status.is_a?(String) ? status : nil,
            data: data
          )
        end
        # Malformed decline: generic denial, fail closed, no block.
        raise ActiveDenialError.new(
          "Call refused by the authorization service.",
          code: "confirmation_declined", data: data
        )
      else
        raise ActiveDenialError.new(
          "Call refused by the authorization service.",
          code: data["error"], data: data
        )
      end
    end

    ##
    # Build the introspection POST. Beyond the token, the body carries the
    # per-call audit telemetry when known: scope_used (the single scope this
    # call enforces), endpoint (path only -- query stripped, queries can
    # carry PII -- truncated to 500 chars), method (uppercase, capped at
    # 20). Unknown fields are OMITTED, never sent as null or empty string --
    # the hosted audit row then honestly records "not reported".
    #
    # Confirm-each-time (1.11.0) adds three more optional fields under the
    # same rule: action_attestation_id (<=120), request_digest (<=128) and
    # action_summary (trimmed, <=200 UTF-16 code units). SDK 1.16.0 adds
    # action_amount, action_currency and action_payee from an ActionMoney,
    # exactly as given.
    #
    # The body is built once per verify call; every rate-limit retry sends
    # the same bytes.
    #
    def build_request(uri, payload)
      req = Net::HTTP::Post.new(uri.path)
      req["Authorization"] = "Bearer #{@config.api_key}"
      req["Content-Type"]  = "application/json"
      req.body = payload
      req
    end

    def build_verify_body(token, scope_used: nil, endpoint: nil, method: nil,
                          consent_first: false, action_attestation_id: nil,
                          request_digest: nil, action_summary: nil, money: nil)
      body = { token: token }
      scope = presence_of(scope_used)
      body[:scope_used] = scope if scope
      path = normalize_endpoint(endpoint)
      body[:endpoint] = path if path
      verb = presence_of(method)
      body[:method] = verb.upcase[0, 20] if verb
      body[:consent_first] = true if consent_first

      attestation = trimmed_presence_of(action_attestation_id)
      body[:action_attestation_id] = attestation[0, ATTESTATION_MAX] if attestation
      digest = presence_of(request_digest)
      body[:request_digest] = digest[0, DIGEST_MAX] if digest
      summary = self.class.cap_summary(action_summary)
      body[:action_summary] = summary if summary
      money&.to_verify_fields&.each { |name, value| body[name.to_sym] = value }

      body
    end

    # The value when it is a non-empty String, else nil (field omitted).
    def presence_of(value)
      value.is_a?(String) && !value.empty? ? value : nil
    end

    # Same, after stripping surrounding whitespace (agent-supplied header
    # values and app-supplied summaries both arrive padded).
    def trimmed_presence_of(value)
      presence_of(value.is_a?(String) ? value.strip : nil)
    end

    # Path only: strip everything from the first "?" (query strings can
    # carry PII) and cap at 500 characters. nil when nothing usable remains
    # so the field is omitted, never null.
    def normalize_endpoint(endpoint)
      path = presence_of(endpoint)
      return nil unless path

      path = path.split("?", 2).first
      return nil if path.nil? || path.empty?

      path[0, 500]
    end

    ##
    # Parse a response header as Float, returning nil if absent or non-numeric.
    #
    def parse_float_header(response, name)
      val = response[name]
      return nil if val.nil? || val.empty?
      Float(val) rescue nil
    end

    ##
    # Parse a response header as Integer, returning nil if absent or non-numeric.
    #
    def parse_int_header(response, name)
      val = response[name]
      return nil if val.nil? || val.empty?
      Integer(val) rescue nil
    end
  end
end
