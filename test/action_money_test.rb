# frozen_string_literal: true

# SDK 1.16.0: amount, currency and payee on a confirm-each-time action.
# The client sends them exactly as given, only nil means "no money", every
# read of the app's own code is protected, the request body is read once and
# within a limit, and one pass leaves nothing of an earlier one on the env.

require "minitest/autorun"
require "json"
require "stringio"
require "digest"
require "timeout"
require_relative "../lib/agentadmit"

module ActionMoneyHelpers
  FakeResponse = Struct.new(:code, :headers, :body) do
    def [](name)
      headers[name]
    end
  end

  TOKEN = "ag_at_dummy"

  def setup
    AgentAdmit.configuration = config
  end

  def teardown
    AgentAdmit.configuration = nil
  end

  def config
    cfg = AgentAdmit::Config.new
    cfg.app_id = "app_test"
    cfg.api_key = "aa_test_key"
    cfg.max_retries = 2
    cfg
  end

  def active(extra = {})
    { "active" => true, "user_id" => "user_1", "connection_id" => "conn_1",
      "scopes" => ["write:payments"], "agent_label" => "Test Agent",
      "audit_row_id" => "row_1",
      "consent" => { "granted" => true } }.merge(extra)
  end

  def ok(body = active)
    FakeResponse.new("200", {}, JSON.generate(body))
  end

  # A client whose HTTP layer answers from a list (the last entry repeats).
  def client_for(responses, requests = [])
    queue = responses.is_a?(Array) ? responses.dup : [responses]
    client = AgentAdmit::IntrospectionClient.new(config)
    fake_http = Object.new
    fake_http.define_singleton_method(:request) do |request|
      requests << request
      queue.length > 1 ? queue.shift : queue.first
    end
    client.define_singleton_method(:build_http) { |_uri| fake_http }
    client.define_singleton_method(:sleep) { |_seconds| nil }
    client
  end

  def sent(requests, index = -1)
    JSON.parse(requests[index].body)
  end

  def money
    { "amount" => "50.00", "currency" => "USD", "payee" => "Alex Rivera" }
  end

  def env_for(body: nil, token: TOKEN, length: :auto, input: :auto, extra: {})
    env = { "PATH_INFO" => "/api/payments", "REQUEST_METHOD" => "POST" }
    env["HTTP_AUTHORIZATION"] = "Bearer #{token}" if token
    env["rack.input"] = input == :auto ? StringIO.new((body || "").b) : input unless input.nil?
    if length == :auto
      env["CONTENT_LENGTH"] = body.bytesize.to_s if body
    elsif length
      env["CONTENT_LENGTH"] = length
    end
    env.merge(extra)
  end

  def build(responses, requests = [], **options)
    seen = []
    app = lambda do |env|
      seen << { body: env["rack.input"]&.read, env: env.dup }
      [200, {}, ["ok"]]
    end
    middleware = AgentAdmit::Middleware.new(app, **options)
    middleware.instance_variable_set(:@client, client_for(responses, requests))
    [middleware, seen]
  end

  def error_of(response)
    JSON.parse(response[2].join)
  end
end

class ActionMoneyValueTest < Minitest::Test
  include ActionMoneyHelpers

  def test_only_nil_means_no_money
    assert_nil AgentAdmit::ActionMoney.from(nil)
    [false, "", 0, [], {}, "50.00", :none, -> { nil }].each do |value|
      error = assert_raises(AgentAdmit::ActionMoneyOptionError, value.inspect) do
        AgentAdmit::ActionMoney.from(value)
      end
      assert_equal :unusable_value, error.reason
    end
  end

  def test_reads_string_and_symbol_keys_and_keeps_the_object
    from_strings = AgentAdmit::ActionMoney.from(money)
    from_symbols = AgentAdmit::ActionMoney.from(amount: "50.00", currency: "USD", payee: "Alex Rivera")
    assert_equal from_strings, from_symbols
    assert_same from_strings, AgentAdmit::ActionMoney.from(from_strings)
    assert_predicate from_strings, :frozen?
    assert_equal({ "action_amount" => "50.00", "action_currency" => "USD",
                   "action_payee" => "Alex Rivera" }, from_strings.to_verify_fields)
  end

  # Values that answer nil? or is_a? for themselves, or have neither method.
  def test_objects_that_answer_for_themselves_are_refused
    bare = BasicObject.new
    posing = Object.new
    posing.define_singleton_method(:nil?) { true }
    pairs = money
    hashlike = Object.new
    hashlike.define_singleton_method(:is_a?) { |_klass| true }
    hashlike.define_singleton_method(:each_pair) { |&block| pairs.each_pair(&block) }
    values = [bare, posing, hashlike, money.merge("payee" => posing), money.merge("payee" => bare),
              money.merge("amount" => bare)]
    values.each_with_index do |value, index|
      requests = []
      assert_raises(AgentAdmit::ActionMoneyOptionError, "value #{index}") do
        client_for(ok, requests).verify(TOKEN, scope_used: "write:payments", action_money: value)
      end
      assert_empty requests
      middleware, seen = build(ok, requests, scope_for: "write:payments", action_money: ->(_env) { value })
      assert_equal 500, middleware.call(env_for(body: "{}"))[0]
      assert_empty seen
      next unless index < 3

      # The same value given as the option itself, with and without a scope.
      [{ scope_for: "write:payments" }, {}].each do |options|
        middleware, seen = build(ok, requests, action_money: value, **options)
        assert_equal 500, middleware.call(env_for(body: "{}"))[0], "option #{index}"
        assert_empty seen
        assert_empty requests
      end
    end
    assert_raises(AgentAdmit::ActionMoneyOptionError) do
      AgentAdmit::ActionMoney.new(amount: "50.00", currency: "USD", payee: bare)
    end
  end

  def test_payee_is_optional_and_left_out
    value = AgentAdmit::ActionMoney.from("amount" => "5000", "currency" => "JPY", "payee" => nil)
    assert_nil value.payee
    refute value.to_verify_fields.key?("action_payee")
    assert_nil AgentAdmit::ActionMoney.from("amount" => "5000", "currency" => "JPY").payee
  end

  def test_nothing_is_converted_or_trimmed
    value = AgentAdmit::ActionMoney.from("amount" => " 50.0 ", "currency" => "usd")
    assert_equal " 50.0 ", value.amount
    assert_equal "usd", value.currency
    [50, 50.0, :"50.00", ["50.00"], Rational(50, 1)].each do |amount|
      assert_raises(AgentAdmit::ActionMoneyOptionError, amount.inspect) do
        AgentAdmit::ActionMoney.from("amount" => amount, "currency" => "USD")
      end
    end
  end

  def test_refuses_incomplete_extra_and_doubled_members
    bad = [
      { "amount" => "50.00" },
      { "currency" => "USD" },
      { "amount" => "", "currency" => "USD" },
      { "amount" => "50.00", "currency" => "" },
      { "amount" => "50.00", "currency" => "USD", "payee" => "" },
      { "amount" => "50.00", "currency" => "USD", "payee" => 7 },
      { "amount" => "50.00", "currency" => "USD", "memo" => "x" },
      { "amount" => "50.00", :amount => "60.00", "currency" => "USD" },
      { 1 => "50.00", "currency" => "USD" }
    ]
    bad.each do |value|
      assert_raises(AgentAdmit::ActionMoneyOptionError, value.inspect) do
        AgentAdmit::ActionMoney.from(value)
      end
    end
  end

  def test_text_must_be_valid_utf8_and_bytes_are_kept
    assert_raises(AgentAdmit::ActionMoneyOptionError) do
      AgentAdmit::ActionMoney.from("amount" => "50.00", "currency" => "USD", "payee" => "Zo\xFF".dup)
    end
    assert_raises(AgentAdmit::ActionMoneyOptionError) do
      AgentAdmit::ActionMoney.from("amount" => "50.00", "currency" => "USD",
                                   "payee" => "Zoë".encode(Encoding::UTF_16LE))
    end
    assert_raises(AgentAdmit::ActionMoneyOptionError) do
      AgentAdmit::ActionMoney.from("amount" => "50.00", "currency" => "USD",
                                   "payee" => "Zoë".encode(Encoding::ISO_8859_1))
    end
    binary = "Zoë".b
    value = AgentAdmit::ActionMoney.from("amount" => "50.00", "currency" => "USD", "payee" => binary)
    assert_equal "Zoë".bytes, value.payee.bytes
    assert_equal Encoding::UTF_8, value.payee.encoding
    assert_equal Encoding::BINARY, binary.encoding, "the app's own String is not touched"
  end

  def test_a_hash_that_raises_while_read_is_kept_off_the_cause_chain
    boom = Class.new(Hash) do
      def each_pair
        raise NotImplementedError, "secret-internal-detail"
      end
    end.new
    error = assert_raises(AgentAdmit::ActionMoneyOptionError) { AgentAdmit::ActionMoney.from(boom) }
    assert_equal :unusable_value, error.reason
    assert_instance_of NotImplementedError, error.app_error
    assert_nil error.cause
    refute_includes error.message, "secret-internal-detail"
    refute_includes error.full_message, "secret-internal-detail"
  end
end

class ActionMoneyClientTest < Minitest::Test
  include ActionMoneyHelpers

  def test_sends_the_three_fields_exactly_as_given
    requests = []
    client_for(ok, requests).verify(TOKEN, scope_used: "write:payments", action_money: money)
    body = sent(requests)
    assert_equal "50.00", body["action_amount"]
    assert_equal "USD", body["action_currency"]
    assert_equal "Alex Rivera", body["action_payee"]
  end

  def test_no_money_means_no_money_keys
    requests = []
    client_for(ok, requests).verify(TOKEN, scope_used: "write:payments")
    client_for(ok, requests).verify(TOKEN, scope_used: "write:payments",
                                           action_money: { amount: "5000", currency: "JPY" })
    assert_empty sent(requests, 0).keys.grep(/action_(amount|currency|payee)/)
    assert_equal %w[action_amount action_currency],
                 sent(requests, 1).keys.grep(/action_(amount|currency|payee)/)
  end

  def test_unusable_money_makes_no_request
    requests = []
    client = client_for(ok, requests)
    [50, "50.00", { "amount" => 50, "currency" => "USD" }, []].each do |value|
      assert_raises(AgentAdmit::ActionMoneyOptionError) do
        client.verify(TOKEN, scope_used: "write:payments", action_money: value)
      end
    end
    assert_empty requests
  end

  def test_money_needs_the_scope
    requests = []
    client = client_for(ok, requests)
    [nil, "", "   ", "s" * 121, :write].each do |scope|
      error = assert_raises(AgentAdmit::ActionMoneyOptionError, scope.inspect) do
        client.verify(TOKEN, scope_used: scope, action_money: money)
      end
      assert_equal :no_scope, error.reason
    end
    assert_empty requests
    client.verify(TOKEN, scope_used: "s" * 120, action_money: money)
    assert_equal 1, requests.length
  end

  def test_money_is_read_once_and_every_retry_sends_the_same_bytes
    reads = 0
    counting = Class.new(Hash) do
      define_method(:each_pair) do |&block|
        reads += 1
        super(&block)
      end
    end.new.merge!(money)
    requests = []
    limited = FakeResponse.new("429", { "Retry-After" => "0" }, "{}")
    client = client_for([limited, limited, ok], requests)
    client.define_singleton_method(:rand) { |*_args| 0 }
    client.verify(TOKEN, scope_used: "write:payments", action_money: counting)
    assert_equal 1, reads
    assert_equal 3, requests.length
    assert_equal 1, requests.map(&:body).uniq.length
    assert_equal "50.00", sent(requests)["action_amount"]
  end

  def test_a_refused_field_is_a_typed_error_without_hosted_text
    body = { "error" => "invalid_request", "error_description" => "MARKER amount has the wrong form",
             "invalid_fields" => %w[action_amount action_currency action_amount] }
    client = client_for(FakeResponse.new("400", {}, JSON.generate(body)))
    error = assert_raises(AgentAdmit::ActionFieldsRejectedError) do
      client.verify(TOKEN, scope_used: "write:payments", action_money: money)
    end
    assert_kind_of AgentAdmit::IntrospectionError, error
    assert_equal %w[action_amount action_currency], error.invalid_fields
    assert_equal "MARKER amount has the wrong form", error.description
    refute_includes error.message, "MARKER"
    assert_includes error.message, "action_amount, action_currency"
  end

  def test_any_other_400_keeps_the_earlier_path
    bodies = [
      JSON.generate("error" => "invalid_request", "invalid_fields" => %w[token]),
      JSON.generate("error" => "invalid_request", "invalid_fields" => %w[action_amount endpoint]),
      JSON.generate("error" => "invalid_request", "invalid_fields" => []),
      JSON.generate("error" => "invalid_request", "invalid_fields" => "action_amount"),
      JSON.generate("error" => "other", "invalid_fields" => %w[action_amount]),
      JSON.generate("error" => "invalid_request", "invalid_fields" => [1]),
      "null", "[]", "not json", nil
    ]
    bodies.each do |raw|
      error = assert_raises(AgentAdmit::IntrospectionError, raw.inspect) do
        client_for(FakeResponse.new("400", {}, raw)).verify(TOKEN, scope_used: "write:payments")
      end
      refute_kind_of AgentAdmit::ActionFieldsRejectedError, error
      assert_equal "Verification service returned 400", error.message
    end
  end

  def test_typed_blocks_carry_money_only_when_strings
    base = { "action_session_id" => "asess_a", "action_session_url" => "https://agentadmit.com/x",
             "expires_at" => "2026-12-24T00:00:00Z", "scope" => "write:payments" }
    with = AgentAdmit::IntrospectionClient.parse_action_confirmation(base.merge(money))
    assert_equal "50.00", with["amount"]
    assert_equal "USD", with["currency"]
    assert_equal "Alex Rivera", with["payee"]

    without = AgentAdmit::IntrospectionClient.parse_action_confirmation(base)
    assert_empty without.keys & %w[amount currency payee]
    odd = AgentAdmit::IntrospectionClient.parse_action_confirmation(
      base.merge("amount" => 50, "currency" => nil, "payee" => ["x"])
    )
    assert_empty odd.keys & %w[amount currency payee]

    declined_base = { "action_session_id" => "asess_a", "declined_at" => "t", "hold_until" => "u",
                      "scope" => "write:payments" }
    declined = AgentAdmit::IntrospectionClient.parse_action_decline(
      declined_base.merge("amount" => "5000", "currency" => "JPY")
    )
    assert_equal "5000", declined["amount"]
    assert_equal "JPY", declined["currency"]
    refute declined.key?("payee")
    plain = AgentAdmit::IntrospectionClient.parse_action_decline(declined_base)
    assert_empty plain.keys & %w[amount currency payee]
  end

  def test_the_403_body_of_a_money_action_carries_the_fields
    block = { "action_session_id" => "asess_a", "action_session_url" => "https://agentadmit.com/x",
              "expires_at" => "2026-12-24T00:00:00Z", "scope" => "write:payments" }.merge(money)
    body = active("error" => "confirmation_required", "confirmation" => block)
    error = assert_raises(AgentAdmit::ConfirmationRequiredError) do
      client_for(ok(body)).verify(TOKEN, scope_used: "write:payments", action_money: money)
    end
    assert_equal "50.00", error.denial_body["confirmation"]["amount"]
    assert_equal "Alex Rivera", error.denial_body["confirmation"]["payee"]
  end

  def test_summary_is_capped_in_utf16_units_between_characters
    cap = ->(text) { AgentAdmit::IntrospectionClient.cap_summary(text) }
    units = ->(text) { text.encode(Encoding::UTF_16LE).bytesize / 2 }

    assert_equal "Pay Alex $50", cap.call("  Pay Alex $50  ")
    assert_nil cap.call("   ")
    assert_nil cap.call(nil)
    assert_nil cap.call("bad \xFF".dup)
    assert_equal 200, cap.call("a" * 500).length

    emoji = "\u{1F600}" * 150
    capped = cap.call(emoji)
    assert_equal 100, capped.length
    assert_equal 200, units.call(capped)

    odd = cap.call("a" + ("\u{1F600}" * 150))
    assert_equal 199, units.call(odd), "a character is never cut in two"
    assert_predicate odd, :valid_encoding?

    spaced = cap.call(("a" * 190) + (" " * 20) + "tail")
    assert_equal "a" * 190, spaced
    [emoji, "a" * 500, ("a" * 190) + (" " * 20) + "tail"].each do |text|
      once = cap.call(text)
      assert_equal once, cap.call(once), "capping twice changes nothing"
    end
  end

  def test_summary_cap_of_a_large_text
    huge = "\u{1F600}" * (2 * 1024 * 1024)
    assert_equal "\u{1F600}" * 100, AgentAdmit::IntrospectionClient.cap_summary(huge)
    # Text that is not valid UTF-8 past the cut is still no summary.
    assert_nil AgentAdmit::IntrospectionClient.cap_summary("a" * 1000 + "\xFF")
  end

  def test_summary_on_the_wire_uses_the_cap
    requests = []
    client_for(ok, requests).verify(TOKEN, scope_used: "write:payments",
                                           action_summary: " #{"\u{1F600}" * 150} ")
    assert_equal 100, sent(requests)["action_summary"].length
    client_for(ok, requests).verify(TOKEN, scope_used: "write:payments",
                                           action_summary: "bad \xFF".dup)
    refute sent(requests).key?("action_summary")
  end

  def test_hosted_bodies_of_an_unexpected_shape_do_not_raise_type_errors
    ["[]", "null", '{"error_description": 5}', '{"error_description": ""}', "x"].each do |raw|
      error = assert_raises(AgentAdmit::InvalidTokenError, raw) do
        client_for(FakeResponse.new("401", {}, raw)).verify(TOKEN)
      end
      assert_equal "Token validation failed", error.message
    end
    ["[]", "null", "7", '"text"'].each do |raw|
      assert_raises(AgentAdmit::IntrospectionError, raw) do
        client_for(FakeResponse.new("200", {}, raw)).verify(TOKEN)
      end
    end
    error = assert_raises(AgentAdmit::InvalidTokenError) do
      client_for(FakeResponse.new("200", {}, '{"active": false, "error": {"x": 1}}')).verify(TOKEN)
    end
    assert_equal "invalid_token", error.code
  end
end

class ActionMoneyMiddlewareTest < Minitest::Test
  include ActionMoneyHelpers

  PAYLOAD = '{"invoice":"INV-7","amount":"50.00","currency":"USD","payee":"Alex Rivera"}'

  def money_option
    lambda do |env|
      data = JSON.parse(env["rack.input"].read)
      { "amount" => data["amount"], "currency" => data["currency"], "payee" => data["payee"] }
    end
  end

  def test_money_route_sends_fields_and_digest_and_every_reader_gets_the_same_bytes
    requests = []
    summary = ->(env) { "Pay invoice #{JSON.parse(env['rack.input'].read)['invoice']}" }
    middleware, seen = build(ok, requests, scope_for: "write:payments",
                                           action_summary: summary, action_money: money_option)
    status, = middleware.call(env_for(body: PAYLOAD))
    assert_equal 200, status
    body = sent(requests)
    assert_equal "Pay invoice INV-7", body["action_summary"]
    assert_equal "50.00", body["action_amount"]
    assert_equal "USD", body["action_currency"]
    assert_equal "Alex Rivera", body["action_payee"]
    assert_equal "sha256:#{Digest::SHA256.hexdigest(PAYLOAD)}", body["request_digest"]
    assert_equal PAYLOAD, seen.first[:body]
    assert_equal true, seen.first[:env]["agentadmit.action_money_sent"]
    assert_equal "write:payments", seen.first[:env]["agentadmit.scope_used"]
    assert_equal "row_1", seen.first[:env]["agentadmit.audit_row_id"]
  end

  def test_nil_from_the_option_sends_no_money_but_still_the_digest
    requests = []
    middleware, seen = build(ok, requests, scope_for: "write:records", action_money: ->(_env) {})
    status, = middleware.call(env_for(body: PAYLOAD))
    assert_equal 200, status
    body = sent(requests)
    assert_empty body.keys.grep(/action_(amount|currency|payee)/)
    assert_equal "sha256:#{Digest::SHA256.hexdigest(PAYLOAD)}", body["request_digest"]
    refute seen.first[:env].key?("agentadmit.action_money_sent")
  end

  def test_a_plain_value_applies_to_every_call
    requests = []
    middleware, = build(ok, requests, scope_for: "write:payments",
                                      action_money: AgentAdmit::ActionMoney.new(amount: "5000", currency: "JPY"))
    middleware.call(env_for(input: nil, length: nil))
    assert_equal "5000", sent(requests)["action_amount"]
    refute sent(requests).key?("request_digest")
  end

  def test_whatever_the_option_raises_stops_the_call_with_a_fixed_sentence
    custom = Class.new(Exception) # rubocop:disable Lint/InheritException
    [RuntimeError, NotImplementedError, SystemStackError, custom].each do |kind|
      requests = []
      middleware, seen = build(ok, requests, scope_for: "write:payments",
                                             action_money: ->(_env) { raise kind, "secret-internal-detail" })
      env = env_for(body: PAYLOAD)
      response = middleware.call(env)
      assert_equal 500, response[0], kind.name
      assert_equal "server_error", error_of(response)["error"]
      assert_equal AgentAdmit::ActionMoneyOptionError::MESSAGES[:raised],
                   error_of(response)["error_description"]
      refute_includes response[2].join, "secret-internal-detail"
      assert_empty requests, "the call is not sent"
      assert_empty seen, "the app does not run"
      assert_instance_of kind, env["agentadmit.action_money_error"]
      refute env.key?("agentadmit.auth_type")
    end
  end

  def test_process_signals_are_not_swallowed
    middleware, = build(ok, [], scope_for: "write:payments",
                                action_money: ->(_env) { raise Interrupt })
    assert_raises(Interrupt) { middleware.call(env_for(body: PAYLOAD)) }
    middleware, = build(ok, [], scope_for: "write:payments",
                                action_money: ->(_env) { exit })
    assert_raises(SystemExit) { middleware.call(env_for(body: PAYLOAD)) }
  end

  def test_an_unusable_value_or_a_missing_scope_stops_the_call
    cases = {
      { scope_for: "write:payments", action_money: ->(_env) { 50 } } => :unusable_value,
      { scope_for: "write:payments", action_money: ->(_env) { { "amount" => "50.00" } } } => :unusable_value,
      { scope_for: "write:payments", action_money: ->(_env) { false } } => :unusable_value,
      { action_money: ->(_env) { { "amount" => "50.00", "currency" => "USD" } } } => :no_scope,
      { scope_for: ->(_env) {}, action_money: { amount: "50.00", currency: "USD" } } => :no_scope
    }
    cases.each do |options, reason|
      requests = []
      middleware, seen = build(ok, requests, **options)
      response = middleware.call(env_for(body: PAYLOAD))
      assert_equal 500, response[0]
      assert_equal AgentAdmit::ActionMoneyOptionError::MESSAGES[reason],
                   error_of(response)["error_description"]
      assert_empty requests
      assert_empty seen
    end
  end

  def test_a_field_the_hosted_service_refuses_is_a_500_naming_the_field_only
    refusal = FakeResponse.new("400", {}, JSON.generate(
                                            "error" => "invalid_request",
                                            "error_description" => "MARKER wrong decimals",
                                            "invalid_fields" => ["action_amount"]
                                          ))
    middleware, seen = build(refusal, [], scope_for: "write:payments", action_money: money_option)
    response = middleware.call(env_for(body: PAYLOAD))
    assert_equal 500, response[0]
    assert_equal "server_error", error_of(response)["error"]
    assert_includes error_of(response)["error_description"], "action_amount"
    refute_includes response[2].join, "MARKER"
    assert_empty seen
  end

  def test_a_body_over_the_limit_is_refused_before_it_is_read_or_hashed
    reads = 0
    input = Object.new
    input.define_singleton_method(:read) { |*_args| reads += 1; nil }
    called = false
    middleware, seen = build(ok, [], scope_for: "write:payments", max_body_bytes: 16,
                                     action_money: ->(_env) { called = true; nil })
    response = middleware.call(env_for(input: input, length: "17"))
    assert_equal 413, response[0]
    assert_equal "request_too_large", error_of(response)["error"]
    assert_equal 0, reads
    refute called
    assert_empty seen

    # No declared length: bounded by the bytes themselves, one byte past the limit.
    requests = []
    middleware, seen = build(ok, requests, scope_for: "write:payments", max_body_bytes: 16,
                                           action_summary: "Pay")
    response = middleware.call(env_for(body: "x" * 17, length: nil))
    assert_equal 413, response[0]
    assert_empty requests
    assert_empty seen
    response = middleware.call(env_for(body: "x" * 16, length: nil))
    assert_equal 200, response[0]
  end

  def test_every_refusal_has_a_lowercase_header_and_a_json_body
    refusals = [FakeResponse.new("401", {}, "{}"), FakeResponse.new("503", {}, "{}"),
                FakeResponse.new("204", {}, nil), ok(active("error" => "insufficient_scope")),
                ok(active("error" => "bound_exceeded")), ok(active("scopes" => []))]
    expected = [401, 502, 502, 403, 403, 403]
    refusals.each_with_index do |refusal, index|
      stacks = [AgentAdmit::CallerConsent.new(->(_env) { flunk }, required_scope: "write:payments")]
      stacks << AgentAdmit::Middleware.new(->(_env) { flunk }, scope_for: "write:payments") if index < 5
      stacks.each do |stack|
        stack.instance_variable_set(:@client, client_for(refusal))
        status, headers, _body = response = stack.call(env_for)
        assert_equal expected[index], status
        assert_equal({ "content-type" => "application/json" }, headers)
        refute_predicate headers, :frozen?
        assert_kind_of String, error_of(response)["error"]
      end
    end
  end

  def test_the_limit_must_be_a_positive_integer
    [0, -1, 1.5, "10", nil].each do |value|
      assert_raises(ArgumentError) do
        AgentAdmit::Middleware.new(->(_env) {}, action_summary: "Pay", max_body_bytes: value)
      end
    end
  end

  def test_a_body_that_cannot_be_read_whole_fails_locally
    failing = Object.new
    failing.define_singleton_method(:read) { |*_args| raise IOError, "closed stream" }
    stalled = Object.new
    stalled.define_singleton_method(:read) { |*_args| "" }
    stalled.define_singleton_method(:eof?) { false }
    odd = Object.new
    odd.define_singleton_method(:read) { |*_args| 42 }
    cases = [
      env_for(body: "short", length: "50"),                 # cut short
      env_for(body: "longer than said", length: "3"),       # more than declared
      env_for(body: "x", length: "abc"),                    # not a length
      env_for(input: failing, length: nil),
      env_for(input: stalled, length: nil),
      env_for(input: odd, length: nil),
      env_for(input: StringIO.new("".b), length: "12")      # already consumed, not rewindable here
    ]
    cases.each_with_index do |env, index|
      requests = []
      middleware, seen = build(ok, requests, scope_for: "write:payments", action_summary: "Pay")
      response = middleware.call(env.dup)
      assert_equal 400, response[0], "summary-only case #{index}"
      assert_equal "invalid_request", error_of(response)["error"]
      assert_empty requests
      assert_empty seen

      middleware, seen = build(ok, requests, scope_for: "write:payments", action_money: ->(_e) {})
      response = middleware.call(env.dup)
      assert_equal 500, response[0], "money case #{index}"
      assert_equal "server_error", error_of(response)["error"]
      assert_empty requests
      assert_empty seen
    end
  end

  def test_a_parsed_form_without_raw_bytes_is_refused_on_a_money_route_only
    form = { "rack.request.form_hash" => { "amount" => "50.00" } }
    requests = []
    called = false
    middleware, seen = build(ok, requests, scope_for: "write:payments",
                                           action_money: ->(_e) { called = true; nil })
    response = middleware.call(env_for(body: "", length: nil, extra: form))
    assert_equal 500, response[0]
    refute called
    assert_empty requests
    assert_empty seen

    # Summary-only: verified as before 1.16.0, with the summary and no digest.
    middleware, seen = build(ok, requests, scope_for: "write:payments", action_summary: "Pay")
    response = middleware.call(env_for(body: "", length: nil, extra: form))
    assert_equal 200, response[0]
    assert_equal "Pay", sent(requests)["action_summary"]
    refute sent(requests).key?("request_digest")
    assert_equal 1, seen.length

    # No body at all on a money route is fine (an empty POST, a GET).
    middleware, = build(ok, requests, scope_for: "write:payments",
                                      action_money: { amount: "50.00", currency: "USD" })
    assert_equal 200, middleware.call(env_for(body: "", length: "0"))[0]
    assert_equal 200, middleware.call(env_for(input: nil, length: nil,
                                              extra: { "rack.request.form_hash" => {} }))[0]
  end

  def test_a_stream_that_cannot_be_rewound_is_read_once_in_pieces
    pieces = PAYLOAD.b.scan(/.{1,7}/m)
    reads = 0
    input = Object.new
    input.define_singleton_method(:read) do |*_args|
      reads += 1
      pieces.shift
    end
    requests = []
    middleware, seen = build(ok, requests, scope_for: "write:payments",
                                           action_summary: ->(env) { env["rack.input"].read[0, 12] },
                                           action_money: money_option)
    env = env_for(input: input, length: PAYLOAD.bytesize.to_s)
    assert_equal 200, middleware.call(env)[0]
    assert_equal "sha256:#{Digest::SHA256.hexdigest(PAYLOAD)}", sent(requests)["request_digest"]
    assert_equal "50.00", sent(requests)["action_amount"]
    assert_equal PAYLOAD, seen.first[:body], "the app reads the bytes that were digested"
    assert_empty pieces
    refute_same input, env["rack.input"]
  end

  # A pipe answers to rewind and raises Errno::ESPIPE when it is called.
  def test_a_pipe_is_read_when_the_length_can_prove_it_whole
    length = PAYLOAD.bytesize.to_s
    [[0, length, true], [5, length, false], [0, nil, false]].each do |consumed, declared, accepted|
      [[{ action_money: money_option }, 500], [{ action_summary: "Pay" }, 400]].each do |option, refused|
        reader, writer = IO.pipe
        writer.write(PAYLOAD)
        writer.close
        assert_raises(Errno::ESPIPE) { reader.rewind }
        reader.read(consumed)
        requests = []
        middleware, seen = build(ok, requests, scope_for: "write:payments", **option)
        response = middleware.call(env_for(input: reader, length: declared))
        name = [consumed, declared, option.keys].inspect
        if accepted
          assert_equal 200, response[0], name
          assert_equal "sha256:#{Digest::SHA256.hexdigest(PAYLOAD)}", sent(requests)["request_digest"]
          assert_equal PAYLOAD, seen.first[:body]
        else
          assert_equal refused, response[0], name
          assert_empty requests, name
          assert_empty seen, name
        end
      ensure
        reader&.close
      end
    end
  end

  def test_a_stream_that_raises_stop_iteration_is_not_a_whole_body
    [[{ action_money: money_option }, 500], [{ action_summary: "Pay" }, 400]].each do |option, refused|
      pieces = ["{\"part\":"]
      input = Object.new
      input.define_singleton_method(:read) { |*_args| pieces.shift || raise(StopIteration) }
      requests = []
      middleware, seen = build(ok, requests, scope_for: "write:payments", **option)
      assert_equal refused, middleware.call(env_for(input: input, length: nil))[0]
      assert_empty requests
      assert_empty seen
    end
  end

  def test_a_stream_that_does_not_implement_rewind_or_read_is_unreadable
    [[{ action_money: money_option }, 500], [{ action_summary: "Pay" }, 400]].each do |option, refused|
      %i[rewind read].each do |missing|
        input = StringIO.new(PAYLOAD)
        holder = Object.new
        holder.define_singleton_method(:rewind) { missing == :rewind ? raise(NotImplementedError) : input.rewind }
        holder.define_singleton_method(:read) { |*args| missing == :read ? raise(NotImplementedError) : input.read(*args) }
        requests = []
        middleware, seen = build(ok, requests, scope_for: "write:payments", **option)
        assert_equal refused, middleware.call(env_for(input: holder, length: PAYLOAD.bytesize.to_s))[0], missing
        assert_empty requests
        assert_empty seen
      end
    end
  end

  def test_a_body_object_without_read_is_unreadable_and_no_body_is_none
    asked = 0
    [[{ action_money: ->(_) { asked += 1; { amount: "50.00", currency: "USD" } } }, 500],
     [{ action_summary: ->(_) { asked += 1; "Pay" } }, 400]].each do |option, refused|
      requests = []
      middleware, seen = build(ok, requests, scope_for: "write:payments", **option)
      assert_equal refused, middleware.call(env_for(input: Object.new, length: nil))[0]
      assert_equal 0, asked
      assert_empty requests
      assert_empty seen
    end
    requests = []
    middleware, = build(ok, requests, scope_for: "write:payments", action_summary: "Pay")
    bare = env_for(input: Object.new, length: nil)
    bare["rack.input"] = nil
    assert_equal 200, middleware.call(bare)[0]
    assert_equal 1, requests.length
  end

  def test_a_reader_cannot_alter_the_bytes_for_the_next_one
    requests = []
    tamper = lambda do |env|
      env["rack.input"].string << "tampered" rescue nil
      env["rack.input"].read
      "Pay"
    end
    middleware, seen = build(ok, requests, scope_for: "write:payments",
                                           action_summary: tamper, action_money: money_option)
    assert_equal 200, middleware.call(env_for(body: PAYLOAD))[0]
    assert_equal PAYLOAD, seen.first[:body]
    assert_equal "sha256:#{Digest::SHA256.hexdigest(PAYLOAD)}", sent(requests)["request_digest"]
  end

  def test_a_route_without_summary_or_money_does_not_touch_the_body
    reads = 0
    input = Object.new
    input.define_singleton_method(:read) { |*_args| reads += 1; nil }
    app = ->(env) { [200, {}, [env["rack.input"].equal?(input).to_s]] }
    middleware = AgentAdmit::Middleware.new(app, scope_for: "read:orders")
    middleware.instance_variable_set(:@client, client_for(ok))
    response = middleware.call(env_for(input: input, length: "999999999999"))
    assert_equal 200, response[0]
    assert_equal ["true"], response[2]
    assert_equal 0, reads
  end

  def test_a_client_whose_verify_predates_the_keyword_still_decides_calls_without_money
    legacy = Class.new(AgentAdmit::IntrospectionClient) do
      attr_reader :calls

      def verify(token, scope_used: nil, endpoint: nil, method: nil, consent_first: false,
                 action_attestation_id: nil, request_digest: nil, action_summary: nil)
        (@calls ||= []) << scope_used
        super
      end
    end.new(config)
    fake_http = Object.new
    response = ok
    fake_http.define_singleton_method(:request) { |_request| response }
    legacy.define_singleton_method(:build_http) { |_uri| fake_http }
    middleware = AgentAdmit::Middleware.new(->(_env) { [200, {}, ["ok"]] },
                                            scope_for: "write:payments", action_money: ->(_env) {})
    middleware.instance_variable_set(:@client, legacy)
    assert_equal 200, middleware.call(env_for(body: PAYLOAD))[0]
    assert_equal ["write:payments"], legacy.calls
  end
end

class ActionMoneyRequestStateTest < Minitest::Test
  include ActionMoneyHelpers

  STALE = {
    "agentadmit.auth_type" => "agent", "agentadmit.user_id" => "old_user",
    "agentadmit.scopes" => ["admin:all"], "agentadmit.connection_id" => "old_conn",
    "agentadmit.agent_label" => "Old", "agentadmit.presence" => { "verified" => true },
    "agentadmit.audit_row_id" => "old_row", "agentadmit.consumed_receipt" => { "x" => 1 },
    "agentadmit.action_confirmation" => { "action_session_id" => "old", "consumed" => true },
    "agentadmit.scope_used" => "admin:all", "agentadmit.action_money_sent" => true,
    "agentadmit.action_money_error" => RuntimeError.new("old"),
    "agentadmit.consent" => { "granted" => true }, "agentadmit.caller_class" => "external_agent",
    "agentadmit.consent_binding" => Digest::SHA256.hexdigest("ag_at_other")
  }.freeze

  def test_callables_of_a_later_pass_read_nothing_of_an_earlier_one
    seen_by = {}
    snapshot = ->(env) { env.select { |key, _| key.start_with?("agentadmit.") } }
    middleware, = build(ok, [],
                        scope_for: ->(env) { seen_by[:scope] = snapshot.call(env); "write:payments" },
                        action_summary: ->(env) { seen_by[:summary] = snapshot.call(env); "Pay" },
                        action_money: ->(env) { seen_by[:money] = snapshot.call(env); nil })
    assert_equal 200, middleware.call(env_for(body: "{}", extra: STALE.dup))[0]
    seen_by.each { |hook, state| assert_empty state, "#{hook} read #{state.keys}" }
  end

  def test_a_refused_pass_leaves_nothing_of_an_earlier_one
    refusals = [
      FakeResponse.new("401", {}, "{}"),
      FakeResponse.new("503", {}, "{}"),
      ok("active" => false, "error" => "token_revoked"),
      ok(active("error" => "insufficient_scope"))
    ]
    refusals.each do |refusal|
      middleware, seen = build(refusal, [], scope_for: "write:payments")
      env = env_for(extra: STALE.dup)
      response = middleware.call(env)
      assert_includes [401, 403, 502], response[0]
      assert_empty seen
      assert_empty env.keys.grep(/\Aagentadmit\./), "status #{response[0]}"
    end
  end

  def test_an_accepted_pass_holds_only_its_own_values
    middleware, seen = build(ok, [], scope_for: "write:payments")
    middleware.call(env_for(extra: STALE.dup))
    env = seen.first[:env]
    assert_equal "user_1", env["agentadmit.user_id"]
    assert_equal "row_1", env["agentadmit.audit_row_id"]
    assert_equal "write:payments", env["agentadmit.scope_used"]
    %w[agentadmit.consumed_receipt agentadmit.action_confirmation agentadmit.action_money_sent
       agentadmit.action_money_error agentadmit.consent agentadmit.caller_class
       agentadmit.consent_binding].each { |key| refute env.key?(key), key }
  end

  def test_a_pass_without_a_token_removes_what_an_agent_call_left
    middleware, seen = build(ok, [], scope_for: "write:payments")
    middleware.call(env_for(token: nil, extra: STALE.dup))
    assert_empty seen.first[:env].keys.grep(/\Aagentadmit\./)

    # A decision CallerConsent made for a person or in-app AI stays.
    human = { "agentadmit.auth_type" => "user", "agentadmit.caller_class" => "human_session",
              "agentadmit.consent" => { "granted" => true } }
    middleware.call(env_for(token: nil, extra: human.dup))
    assert_equal human, seen.last[:env].select { |key, _| key.start_with?("agentadmit.") }
  end

  def consent_stack(responses, requests, **middleware_options)
    seen = []
    app = ->(env) { seen << env.dup; [200, {}, ["ok"]] }
    inner = AgentAdmit::Middleware.new(app, **middleware_options)
    inner.instance_variable_set(:@client, client_for(responses, requests))
    # The supported composition: consent only outside, the scope inside.
    outer = AgentAdmit::CallerConsent.new(inner)
    outer.instance_variable_set(:@client, client_for(responses, requests))
    [outer, inner, seen]
  end

  def test_a_consent_verdict_stays_only_for_the_token_it_was_decided_for
    requests = []
    outer, inner, seen = consent_stack(ok, requests, scope_for: "write:payments")
    assert_equal 200, outer.call(env_for)[0]
    env = seen.first
    assert_equal({ "granted" => true }, env["agentadmit.consent"])
    assert_equal "external_agent", env["agentadmit.caller_class"]
    assert env.key?("agentadmit.consent_binding")
    assert_equal "row_1", env["agentadmit.audit_row_id"]
    assert_equal 2, requests.length

    # The same env reaches the scope middleware again under another token.
    carried = env.select { |key, _| key.start_with?("agentadmit.") }
    read_by_hook = nil
    inner.instance_variable_set(:@scope_for, lambda { |e|
      read_by_hook = e.select { |key, _| key.start_with?("agentadmit.") }
      "write:payments"
    })
    assert_equal 200, inner.call(env_for(token: "ag_at_changed", extra: carried))[0]
    assert_empty read_by_hook
    %w[agentadmit.consent agentadmit.caller_class agentadmit.consent_binding].each do |key|
      refute seen.last.key?(key), key
    end
  end

  def test_consent_outside_and_money_inside_stage_and_spend_one_ceremony
    block = { "action_session_id" => "asess_a", "action_session_url" => "https://agentadmit.com/x",
              "expires_at" => "2026-12-24T00:00:00Z", "scope" => "write:payments" }.merge(money)
    challenge = ok(active("error" => "confirmation_required", "confirmation" => block))
    accepted = ok(active("action_confirmation" => { "action_session_id" => "asess_a",
                                                    "consumed" => true }))
    outer_requests = []
    inner_requests = []
    seen = []
    inner = AgentAdmit::Middleware.new(->(env) { seen << env.dup; [200, {}, ["ok"]] },
                                       scope_for: "write:payments",
                                       action_money: ->(_env) { money })
    inner.instance_variable_set(:@client, client_for([challenge, accepted], inner_requests))
    outer = AgentAdmit::CallerConsent.new(inner)
    outer.instance_variable_set(:@client, client_for(ok, outer_requests))

    first = outer.call(env_for(body: "{}"))
    assert_equal 403, first[0]
    assert_equal "50.00", error_of(first)["confirmation"]["amount"]
    assert_empty seen

    retry_env = env_for(body: "{}", extra: { "HTTP_X_AGENTADMIT_ACTION_ATTESTATION" => "asess_a" })
    assert_equal 200, outer.call(retry_env)[0]
    outer_requests.each do |request|
      body = JSON.parse(request.body)
      refute body.key?("scope_used"), "the consent-only verify names no scope, so it stages and spends nothing"
      assert_empty body.keys.grep(/action_(amount|currency|payee)|request_digest/)
    end
    inner_requests.each do |request|
      body = JSON.parse(request.body)
      assert_equal "write:payments", body["scope_used"]
      assert_equal "50.00", body["action_amount"]
      assert_equal "sha256:#{Digest::SHA256.hexdigest('{}')}", body["request_digest"]
    end
    assert_equal "asess_a", JSON.parse(inner_requests.last.body)["action_attestation_id"]
    assert_equal({ "action_session_id" => "asess_a", "consumed" => true },
                 seen.first["agentadmit.action_confirmation"])
    assert_equal({ "granted" => true }, seen.first["agentadmit.consent"])
  end

  def two_middlewares(requests, configured_outside:)
    seen = []
    app = ->(env) { seen << env.dup; [200, {}, ["ok"]] }
    accepted = ok(active("action_confirmation" => { "action_session_id" => "asess_a",
                                                    "consumed" => true }))
    options = { scope_for: "write:payments", action_money: ->(_env) { money } }
    inner = AgentAdmit::Middleware.new(app, **(configured_outside ? {} : options))
    outer = AgentAdmit::Middleware.new(inner, **(configured_outside ? options : {}))
    [inner, outer].each { |m| m.instance_variable_set(:@client, client_for(accepted, requests)) }
    [outer, inner, seen]
  end

  def test_a_middleware_without_options_passes_on_a_call_already_verified
    requests = []
    outer, inner, seen = two_middlewares(requests, configured_outside: true)
    assert_equal 200, outer.call(env_for(body: "{}"))[0]
    assert_equal 1, requests.length, "one verify"
    env = seen.first
    assert_equal true, env["agentadmit.action_money_sent"]
    assert_equal "write:payments", env["agentadmit.scope_used"]
    assert_equal({ "action_session_id" => "asess_a", "consumed" => true },
                 env["agentadmit.action_confirmation"])

    # Not the same call: another token, another path or another method is verified.
    carried = env.select { |key, _| key.start_with?("agentadmit.") }
    [{ token: "ag_at_changed" }, { extra: carried.merge("PATH_INFO" => "/api/other") },
     { extra: carried.merge("REQUEST_METHOD" => "DELETE") }].each do |change|
      before = requests.length
      extra = carried.merge(change[:extra] || {})
      assert_equal 200, inner.call(env_for(token: change[:token] || TOKEN, extra: extra))[0]
      assert_equal before + 1, requests.length, change.inspect
      refute seen.last.key?("agentadmit.action_money_sent"), change.inspect
    end
  end

  def test_a_verified_call_ends_when_its_middleware_returns
    plain_requests = []
    kept = []
    app = ->(env) { kept << env.dup; [200, {}, ["ok"]] }
    plain = AgentAdmit::Middleware.new(app)
    plain.instance_variable_set(:@client, client_for(ok, plain_requests))
    configured = AgentAdmit::Middleware.new(plain, scope_for: "write:payments")
    consent = AgentAdmit::CallerConsent.new(plain)
    [configured, consent].each_with_index do |outer, index|
      requests = []
      outer.instance_variable_set(:@client, client_for(ok, requests))
      env = env_for(body: "{}")
      2.times { assert_equal 200, outer.call(env)[0] }
      assert_equal 2, requests.length, "each call of the outer middleware verifies"
      assert_equal index * 2, plain_requests.length, "nested: passed on"
      refute env.key?("agentadmit.verified_call")

      # The same env, and a copy kept from inside the call, reach the plain one later.
      assert_equal 200, plain.call(env)[0]
      assert kept[-2].key?("agentadmit.verified_call")
      assert_equal 200, plain.call(kept[-2])[0]
      assert_equal index * 2 + 2, plain_requests.length
    end
  end

  # A layer between the two middlewares that calls its app twice.
  def test_a_retry_inside_one_call_does_not_run_a_confirmed_action_twice
    confirmation = { "action_confirmation" => { "action_session_id" => "asess_a", "consumed" => true } }
    [[confirmation, true], [{}, false]].each do |extra, confirmed|
      [AgentAdmit::Middleware, AgentAdmit::CallerConsent].each do |kind|
        [:itself, :dup].each do |copy|
          runs = []
          answers = []
          plain_requests = []
          # Two plain middlewares, built anew for each attempt.
          plain = lambda do |env|
            [1, 2].reduce(->(e) { runs << e.dup; [200, {}, ["ok"]] }) do |app, _|
              AgentAdmit::Middleware.new(app).tap do |m|
                m.instance_variable_set(:@client, client_for(ok(active("consent" => { "granted" => true })), plain_requests))
              end
            end.call(env)
          end
          left = nil
          retrying = lambda do |env|
            3.times { answers << plain.call(left = env.public_send(copy)) }
            left = left.dup
            answers.last
          end
          options = kind == AgentAdmit::Middleware ? { scope_for: "write:payments" } : { required_scope: "write:payments" }
          outer = kind.new(retrying, **options)
          outer.instance_variable_set(:@client, client_for(ok(active(extra))))
          outer.call(env_for(body: "{}"))

          assert_equal 200, answers.first[0]
          assert_equal "write:payments", runs.first["agentadmit.scope_used"]
          refute_includes runs.first.inspect, "aa_test_key"
          if confirmed
            assert_equal 1, runs.length, "one confirmation, one run"
            assert_equal 500, answers.last[0]
            assert_equal "server_error", error_of(answers.last)["error"]
            assert_empty plain_requests
            assert_equal ["agentadmit.verified_call"],
                         left.keys.grep(/\Aagentadmit\./) - ["agentadmit.consent_binding"]
          else
            assert_equal 200, answers.last[0]
            assert_equal 2, plain_requests.length, "verified again each time"
            refute runs.last.key?("agentadmit.scope_used")
          end
        end
      end
    end
  end

  def test_a_retry_between_two_plain_middlewares_does_not_run_a_confirmed_action_twice
    runs = 0
    requests = []
    accepted = ok(active("action_confirmation" => { "action_session_id" => "asess_a", "consumed" => true }))
    second = AgentAdmit::Middleware.new(->(_env) { runs += 1; [200, {}, ["ok"]] })
    first = AgentAdmit::Middleware.new(lambda { |env|
      second.call(env)
      assert_equal "agent", env["agentadmit.auth_type"]
      # The first dispatch is over: the refusal leaves no results.
      second.call(env).tap { refute env.key?("agentadmit.auth_type") }
    })
    outer = AgentAdmit::Middleware.new(first, scope_for: "write:payments")
    [second, first].each { |m| m.instance_variable_set(:@client, client_for(ok, requests)) }
    outer.instance_variable_set(:@client, client_for(accepted))
    assert_equal 500, outer.call(env_for)[0]
    assert_equal 1, runs
    assert_empty requests
  end

  # A layer that starts a second attempt while the first one is in the app.
  def test_an_overlapping_attempt_does_not_run_a_confirmed_action_twice
    confirmation = { "action_confirmation" => { "action_session_id" => "asess_a", "consumed" => true } }
    [[confirmation, true], [{}, false]].each do |extra, confirmed|
      [AgentAdmit::Middleware, AgentAdmit::CallerConsent].product([1, 2], %i[itself dup]).each do |kind, plains, copy|
        name = [kind, plains, copy, confirmed].inspect
        entered = Queue.new
        release = Queue.new
        runs = Queue.new
        plain_requests = []
        app = lambda do |env|
          first = runs.empty?
          runs << 1
          if first
            entered << true
            release.pop
          end
          [200, {}, [env["agentadmit.auth_type"].to_s, env["agentadmit.scope_used"].to_s]]
        end
        plain = (1..plains).reduce(app) do |inside, _|
          AgentAdmit::Middleware.new(inside).tap do |m|
            m.instance_variable_set(:@client, client_for(ok, plain_requests))
          end
        end
        second = nil
        overlapping = lambda do |env|
          first = Thread.new { plain.call(env) }
          Timeout.timeout(5, nil, "#{name}: the first attempt never reached the app") { entered.pop }
          # Copied now, while the first attempt is in the app.
          attempt = env.public_send(copy)
          second = plain.call(attempt)
          release << true
          first.value
        ensure
          release << true
          first&.join(5)
        end
        options = kind == AgentAdmit::Middleware ? { scope_for: "write:payments" } : { required_scope: "write:payments" }
        outer = kind.new(overlapping, **options)
        outer.instance_variable_set(:@client, client_for(ok(active(extra))))
        answer = outer.call(env_for(body: "{}"))

        assert_equal [200, {}, ["agent", "write:payments"]], answer, "#{name}: the first run keeps its results"
        if confirmed
          assert_equal 1, runs.size, name
          assert_equal 500, second[0], name
          assert_equal "server_error", error_of(second)["error"]
          assert_empty plain_requests, name
        else
          assert_equal 2, runs.size, name
          assert_equal 200, second[0], name
          refute_empty plain_requests, "#{name}: verified again"
        end
        assert_nil Thread.current[AgentAdmit::RequestState::HAND_OFF]
      end
    end
  end

  # Every way two attempts can meet on one env: with or without an outer
  # middleware, a plain or a configured one attempted twice, the env copied
  # once between two plain ones. The first app reads its own results and its
  # own body before and after the second attempt.
  def test_an_overlapping_attempt_leaves_the_running_app_its_results_and_body
    payload = '{"invoice":"inv_1"}'
    second_answer = active("audit_row_id" => "row_2", "scopes" => ["read:other"])
    refused = active("error" => "bound_exceeded")
    [second_answer, refused].product([false, true]).each do |answer, copied_late|
      %i[configured consent between_plains no_token].each do |shape|
        entered = Queue.new
        release = Queue.new
        runs = Queue.new
        rest = []
        read = nil
        app = lambda do |env|
          first = runs.empty?
          runs << 1
          unless first
            rest << env["rack.input"].read
            next [200, {}, ["second"]]
          end

          keys = env.select { |key, _| key.start_with?("agentadmit.") }
          head = env["rack.input"].read(5)
          entered << true
          release.pop
          read = [keys == env.select { |key, _| key.start_with?("agentadmit.") }, keys["agentadmit.audit_row_id"],
                  head + env["rack.input"].read]
          [200, {}, ["first"]]
        end
        options = { scope_for: "write:payments", action_money: ->(_env) { money } }
        target, stack =
          case shape
          when :between_plains
            inner = AgentAdmit::Middleware.new(app)
            inner.instance_variable_set(:@client, client_for(ok(answer)))
            [inner, ->(layer) { AgentAdmit::Middleware.new(AgentAdmit::Middleware.new(layer), **options) }]
          when :consent
            [AgentAdmit::CallerConsent.new(app), ->(layer) { layer }]
          else
            [AgentAdmit::Middleware.new(app, **options), ->(layer) { layer }]
          end
        accepted = ok(active("action_confirmation" => { "action_session_id" => "asess_a", "consumed" => true }))
        unless shape == :between_plains
          target.instance_variable_set(:@client, client_for([accepted, ok(answer)]))
        end
        overlapping = lambda do |env|
          first_env = env = env.dup
          second = Thread.new do
            Timeout.timeout(5) { entered.pop }
            # Copied now, while the first app is in the middle of the body.
            env = env.dup if copied_late
            env["HTTP_AUTHORIZATION"] = nil if shape == :no_token
            2.times { target.call(env) }
          ensure
            release << true
          end
          target.call(first_env).tap { second.value }
        end
        outer = stack.call(overlapping)
        outer.instance_variable_set(:@client, client_for(accepted)) if shape == :between_plains
        name = [shape, answer["error"], copied_late].inspect
        assert_equal ["first"], outer.call(env_for(body: payload))[2], name
        assert_equal [true, "row_1", payload], read, name
        # The app of a second attempt read a body too: the whole one behind a
        # configured middleware, otherwise from where the first reader stood.
        next if rest.empty?

        assert_equal(shape == :configured ? payload : payload[5..], rest.first, name)
      end
    end
  end

  def test_an_env_stays_in_use_after_a_middleware_further_in_returned
    inner = AgentAdmit::Middleware.new(->(_env) { [200, {}, ["ok"]] }, scope_for: "write:payments")
    inner.instance_variable_set(:@client, client_for([ok, ok(active("audit_row_id" => "row_2"))]))
    outer = AgentAdmit::CallerConsent.new(lambda { |env|
      inner.call(env)
      before = env.dup
      answer = Thread.new { inner.call(env) }.value
      assert_equal before, env
      answer
    })
    outer.instance_variable_set(:@client, client_for(ok))
    assert_equal 200, outer.call(env_for)[0]
  end

  def test_every_pass_reads_a_body_in_memory_from_the_same_place_on_its_own
    [true, false].each do |agent|
      env = env_for(body: "abcd\u00e9")
      env["rack.input"] = shared = StringIO.new("abcd\u00e9".dup, "r")
      shared.set_encoding(Encoding::BINARY)
      shared.read(2)
      AgentAdmit::RequestState.on_own_env(env, agent: agent) do |own|
        assert_same env, own
        text = own["rack.input"].read
        assert_equal "cd\u00e9".b, text
        assert_equal Encoding::BINARY, text.encoding
      end
      assert_equal 2, shared.pos
    end
  end

  def test_an_action_money_error_the_callable_raises_itself_is_kept_for_the_app
    raised = nil
    option = lambda { |_env|
      begin
        AgentAdmit::ActionMoney.new(amount: 5, currency: "USD")
      rescue StandardError => e
        raised = e
        raise
      end
    }
    middleware = AgentAdmit::Middleware.new(->(_env) { flunk }, scope_for: "write:payments", action_money: option)
    env = env_for(body: "{}")
    assert_equal 500, middleware.call(env)[0]
    assert_kind_of AgentAdmit::ActionMoneyOptionError, raised
    assert_same raised, env["agentadmit.action_money_error"]
  end

  # The app of a passed-on call sends a request of its own through the stack
  # before it goes on.
  def test_a_request_made_inside_a_passed_on_call_does_not_use_up_its_hand_off
    accepted = ok(active("action_confirmation" => { "action_session_id" => "asess_a", "consumed" => true }))
    runs = 0
    stack = lambda do |app|
      AgentAdmit::Middleware.new(AgentAdmit::Middleware.new(app), scope_for: "write:payments").tap do |m|
        m.instance_variable_set(:@client, client_for(accepted))
      end
    end
    last = AgentAdmit::Middleware.new(->(_env) { runs += 1; [200, {}, ["ok"]] })
    outer = stack.call(lambda { |env|
      assert_equal 200, stack.call(->(_env) { [200, {}, []] }).call(env_for)[0]
      last.call(env)
    })
    assert_equal 200, outer.call(env_for)[0]
    assert_equal 1, runs
  end

  # A request without a token that ends does not end another fiber's use.
  def test_an_env_stays_with_the_agent_call_when_a_pass_without_a_token_ends
    env = env_for
    state = AgentAdmit::RequestState
    agent_call = Fiber.new { state.on_own_env(env, agent: true) { Fiber.yield } }
    state.on_own_env(env, agent: false) { agent_call.resume }
    state.on_own_env(env, agent: true) { |own| refute_same env, own }
    agent_call.resume
    state.on_own_env(env, agent: true) { |own| assert_same env, own }
  end

  # A person's request is handled on the env it came with, on any fiber.
  def test_a_request_without_an_agent_token_keeps_its_env
    env = env_for(token: nil)
    seen = nil
    inner = AgentAdmit::Middleware.new(->(e) { seen = e; [200, {}, []] })
    outer = AgentAdmit::CallerConsent.new(->(e) { Thread.new { inner.call(e) }.value })
    outer.call(env)
    assert_same env, seen
    outer = AgentAdmit::CallerConsent.new(inner)
    outer.instance_variable_set(:@client, client_for(ok))
    env = env_for
    2.times do
      outer.call(env)
      assert_same env, seen, "one fiber, one env"
    end
    Thread.new { outer.call(env) }.join
    assert_same env, seen, "the env is free again after the call"
  end

  # The app moves to another fiber between two middlewares without options.
  def test_a_confirmed_call_that_changes_fiber_between_two_plain_middlewares_is_refused
    runs = 0
    accepted = ok(active("action_confirmation" => { "action_session_id" => "asess_a", "consumed" => true }))
    second = AgentAdmit::Middleware.new(->(_env) { runs += 1; [200, {}, ["ok"]] })
    first = AgentAdmit::Middleware.new(->(env) { Fiber.new { second.call(env) }.resume })
    outer = AgentAdmit::Middleware.new(first, scope_for: "write:payments")
    outer.instance_variable_set(:@client, client_for(accepted))
    assert_equal 500, outer.call(env_for)[0]
    assert_equal 0, runs
  end

  # A middleware further in that verified again: its own record counts.
  def test_a_hand_off_belongs_to_the_record_it_was_made_from
    state = AgentAdmit::RequestState
    env = env_for
    state.during_verified_call(env, TOKEN, confirmed: false) do
      assert_equal :pass_on, state.take_verified_call(env, TOKEN, report: false).first
      state.during_passed_call(env, TOKEN) do
        state.during_verified_call(env, TOKEN, confirmed: true) do
          assert_equal :pass_on, state.take_verified_call(env, TOKEN, report: false).first
          assert_equal :refuse, state.take_verified_call(env, TOKEN, report: false).first
        end
      end
    end
  end

  def test_a_record_ends_only_itself
    state = AgentAdmit::RequestState
    env = env_for
    other = state::TokenRecord.new(TOKEN)
    state.during_consent(env, TOKEN) { env["agentadmit.consent_binding"] = other }
    assert_same other, env["agentadmit.consent_binding"]
    assert other.live?
  end

  def test_a_hand_off_ends_when_the_app_raises
    raising = AgentAdmit::Middleware.new(->(_env) { raise "app" })
    answers = []
    layer = lambda do |env|
      assert_raises(RuntimeError) { raising.call(env) }
      assert_nil Thread.current[AgentAdmit::RequestState::HAND_OFF]
      answers << raising.call(env)
      # The first attempt is over: the refusal leaves no results.
      refute env.key?("agentadmit.auth_type")
      answers.last
    end
    outer = AgentAdmit::Middleware.new(layer, scope_for: "write:payments")
    outer.instance_variable_set(:@client, client_for(
      ok(active("action_confirmation" => { "action_session_id" => "asess_a", "consumed" => true }))
    ))
    assert_equal 500, outer.call(env_for)[0]
  end

  def test_a_verdict_does_not_outlive_the_caller_consent_that_decided_it
    kept = nil
    outer = AgentAdmit::CallerConsent.new(->(env) { kept = env.dup; [200, {}, ["ok"]] })
    outer.instance_variable_set(:@client, client_for(ok))
    env = env_for
    outer.call(env)
    assert kept.key?("agentadmit.consent_binding")
    refute env.key?("agentadmit.consent_binding")
    [env, kept].each do |later|
      requests = []
      read_by_hook = nil
      middleware, seen = build(ok(active("consent" => nil)), requests, scope_for: lambda { |e|
        read_by_hook = e.keys.grep(/\Aagentadmit\./)
        "write:payments"
      })
      assert_equal 200, middleware.call(later)[0]
      assert_empty read_by_hook
      refute sent(requests).key?("consent_first")
      refute seen.first[:env].key?("agentadmit.consent")
      refute seen.first[:env].key?("agentadmit.caller_class")
    end
  end

  def test_the_declared_scope_is_the_one_that_was_sent
    scope = +"write:payments"
    requests = []
    middleware, seen = build(ok, requests, scope_for: ->(_env) { scope }, action_money: ->(_env) { money })
    client = middleware.instance_variable_get(:@client)
    http = client.send(:build_http, nil)
    client.define_singleton_method(:build_http) do |_uri|
      wrapped = Object.new
      wrapped.define_singleton_method(:request) { |r| scope.replace("delete:records"); http.request(r) }
      wrapped
    end
    assert_equal 200, middleware.call(env_for(body: "{}"))[0]
    assert_equal "write:payments", sent(requests)["scope_used"]
    assert_equal "write:payments", seen.first[:env]["agentadmit.scope_used"]

    required = +"write:payments"
    published = nil
    consent = AgentAdmit::CallerConsent.new(->(e) { published = e["agentadmit.scope_used"]; [200, {}, []] },
                                            required_scope: required)
    consent.instance_variable_set(:@client, client_for(ok))
    required.replace("delete:records")
    consent.call(env_for)
    assert_equal "write:payments", published
  end

  def test_a_plain_middleware_called_twice_on_one_env_verifies_twice
    requests = []
    middleware, _seen = build(ok, requests)
    env = env_for(body: "{}")
    2.times { middleware.call(env) }
    assert_equal 2, requests.length
  end

  def test_a_verified_call_ends_when_the_app_raises_and_keeps_its_own_strings
    kept = nil
    path = +"/api/payments"
    method = +"POST"
    raising = AgentAdmit::Middleware.new(->(env) { kept = env.dup; raise "app" }, scope_for: "a:b")
    raising.instance_variable_set(:@client, client_for(ok))
    env = env_for(extra: { "PATH_INFO" => path, "REQUEST_METHOD" => method })
    assert_raises(RuntimeError) { raising.call(env) }
    refute env.key?("agentadmit.verified_call")
    state = AgentAdmit::RequestState
    assert_equal :verify, state.take_verified_call(kept, TOKEN, report: false).first

    state.during_verified_call(env, TOKEN, confirmed: true) do
      assert_equal :verify, state.take_verified_call(env, "ag_at_other", report: false).first, "another token"
      path << "/other"
      assert_equal :verify, state.take_verified_call(env, TOKEN, report: false).first, "the path was changed in place"
      path.replace("/api/payments")
      method.replace("DELETE")
      assert_equal :verify, state.take_verified_call(env, TOKEN, report: false).first, "the method was changed in place"
      method.replace("POST")
      assert_equal :pass_on, state.take_verified_call(env, TOKEN, report: false).first
    end
  end

  def test_a_later_consent_denial_refuses_the_call
    [{ "granted" => false }, { "granted" => true, "source" => "newer" }].each do |verdict|
      outer_requests = []
      inner_requests = []
      seen = []
      inner = AgentAdmit::Middleware.new(->(env) { seen << env.dup; [200, {}, ["ok"]] },
                                         scope_for: "write:payments", action_money: ->(_env) { money })
      inner.instance_variable_set(:@client, client_for(ok(active("consent" => verdict)), inner_requests))
      outer = AgentAdmit::CallerConsent.new(inner)
      outer.instance_variable_set(:@client, client_for(ok, outer_requests))
      env = env_for(body: "{}")
      response = outer.call(env)
      assert_equal true, sent(inner_requests)["consent_first"]
      if verdict["granted"]
        assert_equal 200, response[0]
        assert_equal verdict, seen.first["agentadmit.consent"]
      else
        assert_equal 403, response[0]
        assert_equal "consent_not_granted", error_of(response)["error"]
        assert_empty seen
        assert_empty env.keys.grep(/\Aagentadmit\./)
      end
    end
  end

  # A layer inside CallerConsent that calls the middleware again.
  def test_a_retry_after_a_refusal_still_asks_for_consent
    denied = ok(active("consent" => { "granted" => false }))
    unknown = ok(active("consent" => nil))
    granted = ok(active("consent" => { "granted" => true, "source" => "newer" }))
    limited = FakeResponse.new("429", { "Retry-After" => "0" }, "{}")
    # Three: the first try and its two automatic retries.
    firsts = { "a 502" => [FakeResponse.new("503", {}, "{}"), {}],
               "a rate limit" => [[limited] * 3, {}],
               "another token" => [granted, { "HTTP_AUTHORIZATION" => "Bearer ag_at_changed" }],
               "no token" => [nil, { "HTTP_AUTHORIZATION" => nil }] }
    cases = { denied => 403, unknown => 503, granted => 200 }.to_a.product(firsts.to_a, %i[itself dup])
    cases.each do |(second, status), (name, (first, change)), copy|
      requests = []
      runs = []
      read_by_hook = nil
      inner = AgentAdmit::Middleware.new(->(env) { runs << env.dup; [200, {}, ["ok"]] },
                                         scope_for: ->(env) { read_by_hook = env["agentadmit.consent"]; "write:payments" })
      inner.instance_variable_set(:@client, client_for([first, second].flatten(1).compact, requests))
      layer = lambda do |env|
        original = env["HTTP_AUTHORIZATION"]
        # Each attempt on the env itself, or on its own copy of it.
        attempt = env.public_send(copy).merge!(change)
        if name == "a rate limit"
          assert_raises(AgentAdmit::RateLimitError) { inner.call(attempt) }
          assert_empty runs, name
          assert_equal 3, requests.length, name
        else
          inner.call(attempt)
        end
        runs.clear
        env["HTTP_AUTHORIZATION"] = original
        response = inner.call(env.public_send(copy))
        assert_nil read_by_hook, "no callable reads the verdict from before the refusal"
        response
      end
      outer = AgentAdmit::CallerConsent.new(layer)
      outer.instance_variable_set(:@client, client_for(ok))
      env = env_for
      assert_equal status, outer.call(env)[0], "#{name}, then #{status}"
      assert_equal true, sent(requests)["consent_first"], name
      refute sent(requests, 0).key?("consent_first"), name if name == "another token"
      assert_equal status == 200 ? 1 : 0, runs.length, name
      refute env.key?("agentadmit.consent_binding")
      next unless status == 200

      assert_equal "newer", runs.first["agentadmit.consent"]["source"]
      assert_equal "external_agent", runs.first["agentadmit.caller_class"]
    end
  end

  # Two attempts at once: the one that waited in verify gets an answer
  # without a verdict after the other one was denied.
  def test_a_waiting_attempt_does_not_run_on_the_verdict_from_before
    runs = 0
    app = ->(_env) { runs += 1; [200, {}, ["ok"]] }
    denied = AgentAdmit::Middleware.new(app, scope_for: "write:payments")
    denied.instance_variable_set(:@client, client_for(ok(active("consent" => { "granted" => false }))))
    waiting = AgentAdmit::Middleware.new(app, scope_for: "write:payments")
    client = client_for(ok(active("consent" => nil)))
    waiting.instance_variable_set(:@client, client)
    statuses = {}
    outer = AgentAdmit::CallerConsent.new(lambda do |env|
      other = env.dup
      verify = client.method(:verify)
      client.define_singleton_method(:verify) do |*args, **options|
        statuses[:denied] = denied.call(other)[0]
        verify.call(*args, **options)
      end
      waiting.call(env.dup).tap { |response| statuses[:waiting] = response[0] }
    end)
    outer.instance_variable_set(:@client, client_for(ok))
    outer.call(env_for)
    assert_equal({ denied: 403, waiting: 503 }, statuses)
    assert_equal 0, runs
  end

  def test_an_answer_without_a_verdict_and_a_refusal_leave_no_verdict
    [nil, { "granted" => "false" }, []].each do |verdict|
      outer, inner, seen = consent_stack(ok, [], scope_for: "write:payments")
      inner.instance_variable_set(:@client, client_for(ok(active("consent" => verdict))))
      env = env_for
      response = outer.call(env)
      assert_equal 503, response[0]
      assert_equal "consent_unavailable", error_of(response)["error"]
      assert_empty seen
      assert_empty env.keys.grep(/\Aagentadmit\./)
    end
    [[FakeResponse.new("401", {}, "{}"), 401, "invalid_token"],
     [FakeResponse.new("503", {}, "{}"), 502, "introspection_failed"],
     [ok(active("error" => "consent_unavailable")), 403, "consent_unavailable"]].each do |refusal, status, error|
      outer, inner, seen = consent_stack(ok, [], scope_for: "write:payments")
      inner.instance_variable_set(:@client, client_for(refusal))
      env = env_for
      response = outer.call(env)
      assert_equal [status, error], [response[0], error_of(response)["error"]]
      assert_empty seen
      assert_empty env.keys.grep(/\Aagentadmit\./)
    end
  end

  def test_a_middleware_without_a_carried_verdict_does_not_decide_consent
    requests = []
    middleware, seen = build(ok(active("consent" => { "granted" => false })), requests, scope_for: "write:payments")
    assert_equal 200, middleware.call(env_for)[0]
    refute sent(requests).key?("consent_first")
    refute seen.first[:env].key?("agentadmit.consent")
  end

  def test_the_configured_middleware_decides_when_it_runs_second
    requests = []
    outer, _inner, seen = two_middlewares(requests, configured_outside: false)
    assert_equal 200, outer.call(env_for(body: "{}"))[0]
    assert_equal 2, requests.length
    refute JSON.parse(requests.first.body).key?("scope_used")
    assert_equal "50.00", JSON.parse(requests.last.body)["action_amount"]
    assert_equal true, seen.first["agentadmit.action_money_sent"]
    assert_equal "write:payments", seen.first["agentadmit.scope_used"]
  end

  def test_scope_for_runs_after_the_bounded_read_and_gets_the_same_bytes
    ran = false
    reading_scope = lambda do |env|
      ran = true
      env["rack.input"].read
      "write:payments"
    end
    middleware, seen = build(ok, [], scope_for: reading_scope, max_body_bytes: 16,
                                     action_money: ->(_env) { money })
    assert_equal 413, middleware.call(env_for(body: "x" * 17))[0]
    assert_equal 413, middleware.call(env_for(body: "x" * 17, length: nil))[0]
    refute ran, "no callable runs for a body over the limit"
    assert_empty seen

    # A one-shot stream without a length: the scope callable reads it to its
    # end and the digest, the money option and the app still get every byte.
    pieces = ['{"a":', "1}"]
    input = Object.new
    input.define_singleton_method(:read) { |*_args| pieces.shift }
    requests = []
    read_by = {}
    middleware, seen = build(
      ok, requests,
      scope_for: ->(env) { read_by[:scope] = env["rack.input"].read; "write:payments" },
      action_summary: ->(env) { read_by[:summary] = env["rack.input"].read; "Pay" },
      action_money: ->(env) { read_by[:money] = env["rack.input"].read; money }
    )
    assert_equal 200, middleware.call(env_for(input: input, length: nil))[0]
    assert_equal "sha256:#{Digest::SHA256.hexdigest('{"a":1}')}", sent(requests)["request_digest"]
    assert_equal({ scope: '{"a":1}', summary: '{"a":1}', money: '{"a":1}' }, read_by)
    assert_equal '{"a":1}', seen.first[:body]
  end

  def test_a_cached_copy_of_the_body_that_is_not_the_bytes_read_is_refused_on_a_money_route
    called = false
    requests = []
    cached = { "RAW_POST_DATA" => '{"amount":"50.00"}' }
    middleware, seen = build(ok, requests, scope_for: "write:payments",
                                           action_money: ->(_e) { called = true; money })
    response = middleware.call(env_for(body: "", length: nil, extra: cached))
    assert_equal 500, response[0]
    assert_equal "server_error", error_of(response)["error"]
    refute called
    assert_empty requests
    assert_empty seen
    assert_equal 500, middleware.call(env_for(body: '{"amount":"60.00"}', extra: cached))[0]
    assert_equal 200, middleware.call(env_for(body: '{"amount":"50.00"}', extra: cached))[0]

    # Summary-only: as before 1.16.0.
    middleware, = build(ok, requests, scope_for: "write:payments", action_summary: "Pay")
    assert_equal 200, middleware.call(env_for(body: "", length: nil, extra: cached))[0]
  end

  def test_caller_consent_alone_publishes_the_row_and_binding_of_its_own_verify
    seen = []
    consent = AgentAdmit::CallerConsent.new(->(env) { seen << env.dup; [200, {}, []] },
                                            required_scope: "write:payments")
    consent.instance_variable_set(:@client, client_for(ok))
    assert_equal 200, consent.call(env_for(extra: STALE.dup))[0]
    assert_equal "row_1", seen.first["agentadmit.audit_row_id"]
    assert seen.first.key?("agentadmit.consent_binding")
    assert_equal "write:payments", seen.first["agentadmit.scope_used"]
    assert_equal "user_1", seen.first["agentadmit.user_id"]
    %w[agentadmit.consumed_receipt agentadmit.action_confirmation
       agentadmit.action_money_sent agentadmit.action_money_error].each do |key|
      refute seen.first.key?(key), key
    end
  end

  def test_caller_consent_clears_before_its_own_callables_and_classifies_by_the_token
    seen_by = {}
    snapshot = ->(env) { env.select { |key, _| key.start_with?("agentadmit.") } }
    app = ->(env) { [200, {}, [env["agentadmit.caller_class"]]] }
    consent = AgentAdmit::CallerConsent.new(
      app,
      classify_non_agent: ->(env) { seen_by[:classify] = snapshot.call(env); "in_app_ai" },
      resolve_data_owner_id: ->(env) { seen_by[:owner] = snapshot.call(env); "user_1" }
    )
    consent.instance_variable_set(:@client, client_for(ok("granted" => true)))
    response = consent.call(env_for(token: nil, extra: STALE.dup))
    assert_equal 200, response[0]
    assert_equal ["in_app_ai"], response[2]
    assert_empty seen_by[:classify]
    assert_equal({ "agentadmit.caller_class" => "in_app_ai" }, seen_by[:owner])
  end

  def test_an_override_cannot_unclassify_a_token_or_invent_an_agent
    always_human = Class.new(AgentAdmit::CallerConsent) do
      def classify_caller(_env)
        "human_session"
      end
    end
    requests = []
    ran = []
    consent = always_human.new(->(env) { ran << env["agentadmit.auth_type"]; [200, {}, []] })
    consent.instance_variable_set(:@client, client_for(ok, requests))
    assert_equal 200, consent.call(env_for)[0]
    assert_equal 1, requests.length, "a request with an agent token is verified"
    assert_equal ["agent"], ran

    always_agent = Class.new(AgentAdmit::CallerConsent) do
      def classify_caller(_env)
        "external_agent"
      end
    end
    consent = always_agent.new(->(_env) { ran << :ran; [200, {}, []] })
    consent.instance_variable_set(:@client, client_for(ok, requests))
    response = consent.call(env_for(token: nil))
    assert_equal 500, response[0]
    assert_equal "server_error", error_of(response)["error"]
    assert_equal 1, requests.length
    refute_includes ran, :ran

    # The override still decides between the two classes a tokenless request can have.
    assert_equal 200, always_human.new(->(_env) { [200, {}, []] }).call(env_for(token: nil))[0]
  end
end

# The Rails concern, loaded against a minimal ActiveSupport::Concern stand-in.
module ActionMoneyFakeConcern
  def self.extended(base)
    base.instance_variable_set(:@_included_block, nil)
  end
end

class ActionMoneyScopeEnforcementTest < Minitest::Test
  include ActionMoneyHelpers

  Request = Struct.new(:env)

  def controller_for(env)
    unless defined?(AgentAdmit::ScopeEnforcement)
      stubbed = !defined?(ActiveSupport)
      if stubbed
        Object.const_set(:ActiveSupport, Module.new)
        ActiveSupport.const_set(:Concern, ActionMoneyFakeConcern)
      end
      require_relative "../lib/agentadmit/scope_enforcement"
      Object.send(:remove_const, :ActiveSupport) if stubbed
    end
    klass = Class.new do
      include AgentAdmit::ScopeEnforcement
      attr_reader :request, :rendered

      def initialize(env)
        @request = Request.new(env)
        @rendered = []
      end

      def render(**options)
        @rendered << options
      end
    end
    klass.new(env)
  end

  def agent_env(extra = {})
    { "agentadmit.auth_type" => "agent",
      "agentadmit.scopes" => %w[write:payments delete:records] }.merge(extra)
  end

  def test_money_reported_under_another_scope_refuses_the_action
    %i[require_scope! require_scope_if_agent!].each do |gate|
      controller = controller_for(agent_env("agentadmit.action_money_sent" => true,
                                            "agentadmit.scope_used" => "delete:records"))
      controller.send(gate, "write:payments")
      assert_equal 1, controller.rendered.length, gate
      assert_equal :internal_server_error, controller.rendered.first[:status]
      assert_equal "server_error", controller.rendered.first[:json][:error]

      controller = controller_for(agent_env("agentadmit.action_money_sent" => true))
      controller.send(gate, "write:payments")
      assert_equal :internal_server_error, controller.rendered.first[:status], "no declared scope"
    end
  end

  # A Rails route that also takes "/api/payments.json": the middleware's map
  # knows the literal path only, and the action's own line is what refuses.
  def test_an_action_refuses_a_call_whose_scope_or_money_was_not_declared
    scopes = { "/api/payments" => "write:payments" }
    options = { scope_for: ->(env) { scopes[env["PATH_INFO"]] },
                action_money: ->(env) { scopes[env["PATH_INFO"]] ? money : nil } }
    { "/api/payments" => 0, "/api/payments.json" => 1, "/api/payments/" => 1 }.each do |path, refusals|
      %i[require_scope! require_scope_if_agent!].each do |gate|
        [{ declared: true }, { money: true }].each do |keywords|
          middleware, seen = build(ok, [], **options)
          assert_equal 200, middleware.call(env_for(body: "{}", extra: { "PATH_INFO" => path }))[0]
          controller = controller_for(seen.first[:env])
          controller.send(gate, "write:payments", **keywords)
          assert_equal refusals, controller.rendered.length, "#{path} #{gate} #{keywords}"
          next if refusals.zero?

          assert_equal :internal_server_error, controller.rendered.first[:status]
          assert_equal "server_error", controller.rendered.first[:json][:error]
        end
      end
    end
  end

  def test_money_and_declared_are_told_apart_and_people_pass
    env = agent_env("agentadmit.scope_used" => "write:payments")
    controller = controller_for(env)
    controller.send(:require_scope!, "write:payments", declared: true)
    assert_empty controller.rendered
    controller.send(:require_scope!, "write:payments", money: true)
    assert_equal :internal_server_error, controller.rendered.first[:status]

    person = controller_for("agentadmit.auth_type" => "user")
    person.send(:require_scope_if_agent!, "write:payments", money: true, declared: true)
    assert_empty person.rendered
    person.send(:require_scope!, "write:payments", money: true)
    assert_equal :unauthorized, person.rendered.first[:status]

    other = controller_for(agent_env("agentadmit.scope_used" => "delete:records"))
    other.send(:require_scope!, "write:payments", declared: true)
    assert_equal :internal_server_error, other.rendered.first[:status]
  end

  def test_the_declared_scope_or_a_call_without_money_passes_as_before
    %i[require_scope! require_scope_if_agent!].each do |gate|
      controller = controller_for(agent_env("agentadmit.action_money_sent" => true,
                                            "agentadmit.scope_used" => "write:payments"))
      controller.send(gate, "write:payments")
      assert_empty controller.rendered, gate

      controller = controller_for(agent_env("agentadmit.scope_used" => "delete:records"))
      controller.send(gate, "write:payments")
      assert_empty controller.rendered, gate

      controller = controller_for(agent_env("agentadmit.scope_used" => "write:payments"))
      controller.send(gate, "read:orders")
      assert_equal :forbidden, controller.rendered.first[:status]
    end
  end
end
