# frozen_string_literal: true

# CallerConsent alone and in front of Middleware (1.16.0): one verify per
# call, one outcome report per verified call, a named scope group always
# asked for, and nothing shared with any other call.

require "timeout"
require "minitest/autorun"
require "json"
require "stringio"
require_relative "../lib/agentadmit"

class ConsentGateOutcomeTest < Minitest::Test
  FakeResponse = Struct.new(:code, :headers, :body) do
    def [](name)
      headers[name]
    end
  end

  SCOPE = "write:x"
  GRANTED = { "granted" => true, "source" => "setting" }.freeze
  DENIED = { "granted" => false, "source" => "setting" }.freeze

  # The hosted service: what it answers and what it was asked.
  class Hosted
    attr_accessor :inline, :refuse, :user, :group, :group_status, :outcome_status, :confirmation
    attr_reader :verifies, :checks, :outcomes

    def initialize
      @inline = GRANTED
      @user = "u1"
      @group = GRANTED
      @group_status = 200
      @outcome_status = 201
      @verifies = []
      @checks = []
      @outcomes = []
    end

    def request(req)
      body = JSON.parse(req.body)
      case req.path
      when %r{/consent/check\z}
        @checks << body
        reply(@group_status, @group)
      when %r{/audit/(.+)/outcome\z}
        @outcomes << "#{Regexp.last_match(1)} #{body['outcome']} #{body['status_class']}"
        reply(@outcome_status, { "outcome_row_id" => "o1", "outcome" => body["outcome"] })
      else
        @verifies << body
        answer = { "active" => true, "user_id" => @user, "connection_id" => "c1",
                   "scopes" => [SCOPE, "other:x"], "audit_row_id" => "row-#{@verifies.length}" }
        answer["consent"] = @inline if @inline
        answer["error"] = "insufficient_scope" if @refuse && body["scope_used"] == @refuse
        answer["action_confirmation"] = @confirmation if @confirmation
        reply(200, answer)
      end
    end

    def reply(status, body)
      FakeResponse.new(status.to_s, {}, body.is_a?(String) ? body : JSON.generate(body))
    end
  end

  def setup
    @config = AgentAdmit::Config.new
    @config.app_id = "app_test"
    @config.api_key = "aa_test_key"
    AgentAdmit.configuration = @config
    @hosted = Hosted.new
  end

  def teardown
    AgentAdmit.configuration = nil
  end

  def wire(middleware)
    hosted = @hosted
    client = AgentAdmit::IntrospectionClient.new(@config)
    client.define_singleton_method(:build_http) { |_uri| hosted }
    middleware.instance_variable_set(:@client, client)
    middleware
  end

  def consent(app, **options)
    wire(AgentAdmit::CallerConsent.new(app, **{ required_scope: SCOPE }.merge(options)))
  end

  def scope(app, **options)
    wire(AgentAdmit::Middleware.new(app, **{ scope_for: SCOPE }.merge(options)))
  end

  def answer(status)
    ->(_env) { [status, {}, []] }
  end

  def env(authorization = "Bearer ag_at_one", extra = {})
    { "PATH_INFO" => "/x", "REQUEST_METHOD" => "POST", "HTTP_AUTHORIZATION" => authorization }.merge(extra)
  end

  # --- the report -----------------------------------------------------------

  def test_both_middlewares_report_the_status
    { 200 => "executed 2xx", 302 => "executed 3xx", 404 => "failed 4xx", 499 => "failed 4xx",
      500 => "unknown 5xx", 599 => "unknown 5xx" }.each do |status, expected|
      setup
      assert_equal status, consent(answer(status), report_outcome: true).call(env)[0]
      scope(answer(status), report_outcome: true).call(env)
      assert_equal ["row-1 #{expected}", "row-2 #{expected}"], @hosted.outcomes
    end
  end

  def test_the_option_is_off_unless_asked_for
    consent(answer(200)).call(env)
    assert_empty @hosted.outcomes
  end

  def test_an_exception_or_no_response_is_not_reported
    assert_raises(RuntimeError) { consent(->(_) { raise "x" }, report_outcome: true).call(env) }
    assert_silent do
      assert_nil consent(->(_) {}, report_outcome: true).call(env)
      assert_equal [200], consent(->(_) { [200] }, report_outcome: true).call(env)
    end
    assert_empty @hosted.outcomes
  end

  def test_a_call_without_an_audit_row_reports_nothing_and_says_nothing
    @hosted.define_singleton_method(:reply) do |status, body|
      super(status, body.is_a?(Hash) ? body.reject { |key, _| key == "audit_row_id" } : body)
    end
    assert_silent { assert_equal 200, consent(answer(200), report_outcome: true).call(env)[0] }
    assert_empty @hosted.outcomes
  end

  def test_a_refused_call_and_a_persons_call_are_not_reported
    @hosted.inline = DENIED
    assert_equal 403, consent(answer(200), report_outcome: true).call(env)[0]
    consent(scope(answer(200), report_outcome: true), report_outcome: true).call(env("Bearer session"))
    assert_empty @hosted.outcomes
  end

  def test_a_failed_report_is_a_warning_and_changes_nothing
    @hosted.outcome_status = 302
    status = nil
    _, err = capture_io { status = consent(answer(201), report_outcome: true).call(env)[0] }
    assert_equal 201, status
    assert_match(/Outcome report failed/, err)
  end

  # --- one verify, one report -----------------------------------------------

  def test_both_middlewares_verify_and_report_once
    [[true, true, 1], [true, false, 1], [false, true, 1], [false, false, 0]].each do |outer, inner, reports|
      setup
      app = scope(answer(200), report_outcome: inner)
      # Between them the one without options, as the Railtie mounts it.
      plain = wire(AgentAdmit::Middleware.new(app))
      consent(plain, report_outcome: outer).call(env)
      assert_equal 1, @hosted.verifies.length
      assert_equal ["row-1 executed 2xx"] * reports, @hosted.outcomes
    end
  end

  def test_the_app_reads_the_consent_gates_values_behind_both
    seen = nil
    app = scope(->(e) { seen = e.dup; [200, {}, []] })
    consent(app).call(env)
    assert_equal ["agent", "u1", SCOPE, "row-1", "external_agent", GRANTED],
                 seen.values_at("agentadmit.auth_type", "agentadmit.user_id", "agentadmit.scope_used",
                                "agentadmit.audit_row_id", "agentadmit.caller_class", "agentadmit.consent")
  end

  def test_the_scope_callable_reads_nothing_of_the_consent_gates_call
    seen = nil
    app = scope(answer(200), scope_for: ->(e) { seen = e.keys; SCOPE })
    consent(app).call(env)
    assert_equal ["agentadmit.consent_binding"], seen.grep(/\Aagentadmit/)
    assert_equal 1, @hosted.verifies.length
  end

  def test_a_middleware_that_names_no_scope_goes_by_the_consent_gates_call
    [nil, "", ->(_) {}].each do |none|
      setup
      consent(scope(answer(200), scope_for: none, report_outcome: true)).call(env)
      assert_equal 1, @hosted.verifies.length
      assert_equal ["row-1 executed 2xx"], @hosted.outcomes
    end
  end

  def test_another_scope_is_another_call_with_its_own_report
    app = scope(answer(200), scope_for: "other:x", report_outcome: true)
    consent(app, report_outcome: true).call(env)
    assert_equal [SCOPE, "other:x"], @hosted.verifies.map { |v| v["scope_used"] }
    assert_equal ["row-2 executed 2xx", "row-1 executed 2xx"], @hosted.outcomes
  end

  def test_a_refusal_behind_the_reporting_gate_is_its_failed_call
    refusing = scope(answer(200), scope_for: "delete:x", report_outcome: true)
    @hosted.refuse = "delete:x"
    assert_equal 403, consent(refusing, report_outcome: true).call(env)[0]
    assert_equal ["row-1 failed 4xx"], @hosted.outcomes
  end

  def test_a_503_behind_the_reporting_gate_is_unknown
    # The second verify, for another scope, names no verdict: nothing runs on it.
    ran = false
    inner = scope(->(_) { ran = true; [200, {}, []] }, scope_for: "other:x", report_outcome: true)
    blind = ->(e) { @hosted.inline = nil; inner.call(e) }
    assert_equal 503, consent(blind, report_outcome: true).call(env)[0]
    assert_equal [SCOPE, "other:x"], @hosted.verifies.map { |v| v["scope_used"] }
    refute ran
    assert_equal ["row-1 unknown 5xx"], @hosted.outcomes
  end

  def test_a_consent_gate_without_a_scope_does_not_answer_for_one
    consent(scope(answer(200)), required_scope: nil).call(env)
    assert_equal 2, @hosted.verifies.length
  end

  def test_a_route_with_a_summary_or_money_is_verified_by_its_own_middleware
    [{ action_summary: "Pay Alex" }, { action_money: { "amount" => "1.00", "currency" => "USD" } }].each do |more|
      setup
      app = scope(answer(200), **more)
      consent(app).call(env("Bearer ag_at_one", "rack.input" => StringIO.new("")))
      assert_equal 2, @hosted.verifies.length
    end
  end

  def test_nothing_else_goes_by_the_consent_gates_call
    { "HTTP_AUTHORIZATION" => "Bearer ag_at_two", "REQUEST_METHOD" => "DELETE", "PATH_INFO" => "/y",
      "HTTP_X_AGENTADMIT_ACTION_ATTESTATION" => "att_1" }.each do |key, value|
      setup
      # A scoped one, and one without options as the Railtie mounts it.
      [scope(answer(200)), wire(AgentAdmit::Middleware.new(answer(200)))].each_with_index do |app, index|
        consent(->(e) { app.call(e.merge(key => value)) }).call(env)
        assert_equal 2 * (index + 1), @hosted.verifies.length, key
      end
    end
  end

  def test_a_call_that_is_over_answers_for_nothing
    kept = nil
    app = scope(answer(200))
    consent(->(e) { kept = e.dup; [200, {}, []] }).call(env)
    app.call(kept)
    assert_equal 2, @hosted.verifies.length
    assert_raises(RuntimeError) { consent(->(e) { kept = e.dup; raise "x" }).call(env) }
    app.call(kept)
    assert_equal 4, @hosted.verifies.length
  end

  def test_what_the_app_raises_leaves_both_middlewares_as_it_is
    [AgentAdmit::IntrospectionError, AgentAdmit::InvalidTokenError].each do |kind|
      app = scope(->(_) { raise kind, "the app's own" }, report_outcome: true)
      assert_equal "the app's own", assert_raises(kind) { consent(app, report_outcome: true).call(env) }.message
    end
    assert_equal [2, []], [@hosted.verifies.length, @hosted.outcomes]
  end

  def test_a_middleware_behind_a_middleware_still_verifies
    scope(scope(answer(200))).call(env)
    assert_equal 2, @hosted.verifies.length
  end

  def test_a_second_attempt_is_verified_again_and_a_confirmed_one_refused
    [nil, { "action_session_id" => "a", "consumed" => true }].each do |confirmation|
      setup
      @hosted.confirmation = confirmation
      runs = 0
      app = scope(->(_) { runs += 1; [200, {}, []] }, report_outcome: true)
      answers = []
      consent(->(e) { 2.times { answers << app.call(e)[0] }; [200, {}, []] }).call(env)
      if confirmation
        assert_equal [[200, 500], 1, 1], [answers, runs, @hosted.verifies.length]
        assert_equal ["row-1 executed 2xx"], @hosted.outcomes
      else
        assert_equal [[200, 200], 2, 2], [answers, runs, @hosted.verifies.length]
        assert_equal ["row-1 executed 2xx", "row-2 executed 2xx"], @hosted.outcomes
      end
    end
  end

  # The retry layer directly behind the gate, and behind one more reporter.
  def in_front_of(retrying, &check)
    [consent(retrying, report_outcome: true),
     consent(scope(retrying, report_outcome: true), report_outcome: true)].each do |stack|
      @hosted.verifies.clear
      @hosted.outcomes.clear
      check.call(stack)
    end
  end

  def test_each_attempt_of_a_retry_reports_its_own_answer
    said = nil
    app = scope(->(_) { [said.shift, {}, []] }, report_outcome: true)
    in_front_of(->(e) { first = app.call(e); first[0] == 503 ? app.call(e) : first }) do |stack|
      said = [503, 200]
      assert_equal 200, stack.call(env)[0]
      assert_equal ["row-1 unknown 5xx", "row-2 executed 2xx"], @hosted.outcomes
    end
  end

  # Two attempts at once, the first held at `entered << true; release.pop`.
  # Yields the entry signal, the release and the stack's outer middleware.
  def hedged(stack, outer:, entered:, release:)
    slow = nil
    hedging = lambda do |e|
      slow = Thread.new { stack.call(e) }
      Timeout.timeout(5) { entered.pop }
      stack.call(e)
    end
    answer = consent(hedging, report_outcome: outer).call(env)[0]
    release << true
    [answer, Timeout.timeout(5) { slow.value }[0]]
  ensure
    release << true
    slow&.join(5)
  end

  def test_an_attempt_that_ends_after_the_gate_reports_its_own_answer
    [[true, false], [false, true], [true, true]].each do |outer, inner|
      @hosted.outcomes.clear
      @hosted.verifies.clear
      entered = Queue.new
      release = Queue.new
      runs = 0
      app = lambda do |_|
        next [200, {}, []] if (runs += 1) > 1

        entered << true
        release.pop
        [503, {}, []]
      end
      stack = scope(app, report_outcome: inner)
      assert_equal [200, 503], hedged(stack, outer: outer, entered: entered, release: release)
      assert_equal 2, @hosted.verifies.length
      own = inner ? ["row-2 executed 2xx"] : []
      assert_equal ["row-1 unknown 5xx", *own], @hosted.outcomes.sort, [outer, inner].inspect
    end
  end

  # The same, held between taking the call and running the app for it.
  def test_an_attempt_held_right_after_it_took_the_call_is_its_only_reporter
    state = AgentAdmit::RequestState
    take = state.method(:take_verified_call)
    second = ["row-2 executed 2xx"]
    [[->(app) { scope(app, report_outcome: true) }, second], [->(app) { scope(app) }, []],
     [->(app) { wire(AgentAdmit::Middleware.new(app)) }, []]].each do |inner, own|
      @hosted.outcomes.clear
      @hosted.verifies.clear
      entered = Queue.new
      release = Queue.new
      slow = nil
      app = ->(_) { [Thread.current.equal?(slow) ? 503 : 200, {}, []] }
      state.define_singleton_method(:take_verified_call) do |*args, **options|
        taken = take.call(*args, **options)
        if slow.nil?
          slow = Thread.current
          entered << true
          release.pop
        end
        taken
      end
      begin
        assert_equal [200, 503], hedged(inner.call(app), outer: true, entered: entered, release: release)
      ensure
        state.define_singleton_method(:take_verified_call, take)
      end
      assert_equal 2, @hosted.verifies.length
      assert_equal ["row-1 unknown 5xx", *own], @hosted.outcomes.sort
    end
  end

  # An attempt that comes to take the call when the run that decides its
  # report is over: the call is not good for a second one.
  def test_a_call_whose_report_is_decided_is_not_taken
    state = AgentAdmit::RequestState
    [[false, :verify], [true, :refuse]].each do |confirmed, expected|
      e = env
      verify = state::ConsentedVerify.new(e, scope: SCOPE, audit_row_id: "row-1")
      place = verify.enter(report: true)
      record = state::VerifiedCall.new(e, "ag_at_x", confirmed: confirmed, consented: verify)
      assert verify.reports?(place)
      assert_equal [expected], record.take(e, "ag_at_x", report: true)
      assert_nil verify.enter(report: true)
    end
  end

  def test_a_status_changed_afterwards_is_not_the_one_reported
    app = scope(answer(503))
    consent(->(e) { app.call(e).tap { |response| response[0] = 200 } }, report_outcome: true).call(env)
    assert_equal ["row-1 unknown 5xx"], @hosted.outcomes
  end

  def test_the_gate_alone_reports_its_own_run_too
    # Also when the one that goes by the call is the Railtie's, without options.
    [->(app) { scope(app) }, ->(app) { wire(AgentAdmit::Middleware.new(app)) }].each do |inner|
      @hosted.outcomes.clear
      @hosted.verifies.clear
      said = [503, 200]
      app = inner.call(->(_) { [said.shift, {}, []] })
      retrying = ->(e) { first = app.call(e); first[0] == 503 ? app.call(e) : first }
      assert_equal 200, consent(retrying, report_outcome: true).call(env)[0]
      assert_equal [2, ["row-1 unknown 5xx"]], [@hosted.verifies.length, @hosted.outcomes]
    end
  end

  def test_an_attempt_that_raised_is_not_reported_by_the_answer_of_the_next
    said = nil
    app = scope(->(_) { said.shift.call }, report_outcome: true)
    retrying = lambda do |e|
      app.call(e)
    rescue RuntimeError
      app.call(e)
    end
    in_front_of(retrying) do |stack|
      said = [-> { raise "x" }, -> { [200, {}, []] }]
      assert_equal 200, stack.call(env)[0]
      assert_equal ["row-2 executed 2xx"], @hosted.outcomes
    end
  end

  # --- the scope group ------------------------------------------------------

  def test_a_confirmed_call_the_group_refuses_never_reaches_the_app
    @hosted.confirmation = { "action_session_id" => "a", "consumed" => true }
    @hosted.group = DENIED
    gate = consent(scope(->(_) { flunk }), scope_group: "money", report_outcome: true)
    assert_equal 403, gate.call(env)[0]
    assert_equal [1, 1, []], [@hosted.verifies.length, @hosted.checks.length, @hosted.outcomes]
  end

  # The recipe for a confirm-each-time route: the group is asked for before
  # the scope is declared.
  def test_a_group_refusal_comes_before_the_inner_middlewares_scope
    @hosted.group = DENIED
    app = scope(->(_) { flunk }, action_summary: "Pay Alex")
    assert_equal 403, consent(app, required_scope: nil, scope_group: "money").call(env)[0]
    assert_equal [nil], @hosted.verifies.map { |v| v["scope_used"] }
  end

  def test_a_named_group_is_asked_for_after_an_inline_grant
    [
      [GRANTED, GRANTED, 200, 204, 1], [GRANTED, DENIED, 200, 403, 1],
      [GRANTED, { "granted" => "true" }, 200, 503, 1], [GRANTED, {}, 200, 503, 1], [GRANTED, [], 200, 503, 1],
      [GRANTED, "null", 200, 503, 1], [GRANTED, GRANTED, 302, 503, 1], [GRANTED, GRANTED, 500, 503, 1],
      [DENIED, GRANTED, 200, 403, 0], [nil, GRANTED, 200, 204, 1], [nil, DENIED, 200, 403, 1]
    ].each do |inline, group, group_status, status, checks|
      setup
      @hosted.inline = inline
      @hosted.group = group
      @hosted.group_status = group_status
      name = [inline, group, group_status].inspect
      assert_equal status, consent(answer(204), scope_group: "money").call(env)[0], name
      assert_equal checks, @hosted.checks.length, name
      next unless checks == 1

      assert_equal({ "app_user_id" => "u1", "caller_class" => "external_agent", "scope_group" => "money" },
                   @hosted.checks[0])
    end
  end

  def test_without_a_group_the_inline_grant_is_enough
    [nil, "", " "].each { |none| assert_equal 204, consent(answer(204), scope_group: none).call(env)[0] }
    assert_empty @hosted.checks
  end

  def test_a_group_without_an_owner_is_refused
    @hosted.user = ""
    assert_equal 503, consent(answer(204), scope_group: "money").call(env)[0]
    assert_empty @hosted.checks
  end

  def test_an_answer_without_a_verdict_is_no_answer_for_the_other_classes_either
    @hosted.group = {}
    %w[in_app_ai human_session].each do |cls|
      gate = consent(answer(204), classify_non_agent: ->(_) { cls }, resolve_data_owner_id: ->(_) { "u1" }, gate_human: true)
      assert_equal 503, gate.call(env("Bearer session"))[0]
    end
  end

  # --- the credential and the class -----------------------------------------

  def test_an_agent_token_is_seen_however_it_is_spaced
    ["bearer ag_at_one", "Bearer  ag_at_one", "Bearer \t ag_at_one ", "Bearer\tag_at_one"].each do |authorization|
      setup
      seen = nil
      app = ->(e) { seen = e["agentadmit.auth_type"]; [200, {}, []] }
      consent(scope(app)).call(env(authorization))
      assert_equal ["agent", 1], [seen, @hosted.verifies.length]
      scope(app).call(env(authorization))
      assert_equal %w[ag_at_one ag_at_one], @hosted.verifies.map { |v| v["token"] }
    end
  end

  def test_an_unknown_class_is_a_person_and_logged_once
    said = "human_session"
    seen = nil
    gate = consent(->(e) { seen = e["agentadmit.caller_class"]; [200, {}, []] },
                   classify_non_agent: ->(_) { said }, resolve_data_owner_id: ->(_) { "u1" })
    assert_silent do
      %w[human_session in_app_ai].each do |known|
        said = known
        gate.call(env("Bearer session"))
        assert_equal known, seen
      end
    end
    _, err = capture_io do
      ["robot", nil].each do |unknown|
        said = unknown
        assert_equal 200, gate.call(env("Bearer session"))[0]
        assert_equal "human_session", seen
      end
    end
    assert_equal 1, err.lines.length
    assert_match(/classify_non_agent/, err)
    refute_match(/robot/, err)
  end
end
