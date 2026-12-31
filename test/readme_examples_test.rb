# frozen_string_literal: true

# The README's payment route, run as printed on a small stand-in for a Rails
# controller: `use ... only:` as a middleware stack in front of the action,
# `before_action`, `render`. The code under test is the README's own.

require "minitest/autorun"
require "json"
require "stringio"
module ActiveSupport
  module Concern; end
end unless defined?(ActiveSupport::Concern)
require_relative "../lib/agentadmit"
require_relative "../lib/agentadmit/scope_enforcement"

class ReadmeExamplesTest < Minitest::Test
  README = File.read(File.expand_path("../README.md", __dir__))
  Answer = Struct.new(:code, :body) do
    def [](_name) = nil
  end

  class Controller
    include AgentAdmit::ScopeEnforcement

    attr_reader :request, :answer

    class << self
      attr_accessor :ran

      def stack = (@stack ||= [])
      def filters = (@filters ||= [])
      def use(middleware, only:, **options) = stack << [middleware, options, only]
      def before_action(filter, only:) = filters << [filter, only]

      # `only:` as Rails reads it: one action or a list.
      def for_action?(only, action) = Array(only).include?(action)

      def dispatch(action, env, hosted)
        run = ->(e) { new(e).process(action) }
        mounted = stack.select { |_, _, only| for_action?(only, action) }
        app = mounted.reverse.reduce(run) do |inside, (middleware, options, _only)|
          middleware.new(inside, **options).tap do |m|
            client = AgentAdmit::IntrospectionClient.new
            client.define_singleton_method(:build_http) { |_uri| hosted }
            m.instance_variable_set(:@client, client)
          end
        end
        app.call(env)
      end
    end

    def initialize(env)
      @request = Struct.new(:env).new(env)
    end

    def render(json:, status:) = @answer = [{ unauthorized: 401, forbidden: 403 }.fetch(status, 500), {}, [JSON.generate(json)]]

    def process(action)
      self.class.filters.each do |filter, only|
        next unless self.class.for_action?(only, action)

        instance_exec(&filter)
        return answer if answer
      end
      self.class.ran = request.env["rack.input"].read
      [201, {}, []]
    end
  end

  # What the hosted service was asked, and its answer.
  class Hosted
    attr_reader :verifies

    def initialize(consent)
      @consent = consent
      @verifies = []
    end

    def request(req)
      @verifies << JSON.parse(req.body)
      Answer.new("200", JSON.generate(
        "active" => true, "user_id" => "u1", "connection_id" => "c1", "scopes" => ["write:payments"],
        "consent" => { "caller_class" => "external_agent", "granted" => @consent, "source" => "setting" },
        "audit_row_id" => "row-#{@verifies.length}"
      ))
    end
  end

  BODY = '{"invoice":"1042","amount_text":"50.00","currency":"USD","payee_name":"Alex Rivera"}'

  def setup
    AgentAdmit.configuration = AgentAdmit::Config.new.tap do |config|
      config.app_id = "app_test"
      config.api_key = "aa_test_key"
    end
  end

  def teardown
    AgentAdmit.configuration = nil
  end

  # The printed classes, in a module of their own.
  def payments_controller(leave_out: nil, change: nil)
    code = README[/```ruby\n(# app\/lib\/confirm_hooks\.rb.*?)```/m, 1]
    code = code.sub(leave_out) { "" } if leave_out
    code = code.sub(*change) if change
    space = Module.new
    space.const_set(:ApplicationController, Class.new(Controller))
    space.module_eval(code, "README.md")
    space.const_get(:PaymentsController)
  end

  def pay(controller, consent: true)
    hosted = Hosted.new(consent)
    env = { "PATH_INFO" => "/api/payments", "REQUEST_METHOD" => "POST", "HTTP_AUTHORIZATION" => "Bearer ag_at_one",
            "CONTENT_LENGTH" => BODY.bytesize.to_s, "rack.input" => StringIO.new(BODY) }
    [controller.dispatch(:create, env, hosted)[0], hosted.verifies, controller.ran]
  end

  def test_the_payment_route_checks_consent_and_keeps_the_money
    status, verifies, ran = pay(payments_controller)
    assert_equal [201, BODY], [status, ran]
    assert_equal [nil, "write:payments"], verifies.map { |v| v["scope_used"] }
    assert_equal [true, true], verifies.map { |v| v["consent_first"] }
    assert_equal ["Pay invoice 1042", "50.00", "USD", "Alex Rivera"],
                 verifies.last.values_at("action_summary", "action_amount", "action_currency", "action_payee")
  end

  def test_an_owner_who_switched_agents_off_is_asked_first
    status, verifies, ran = pay(payments_controller, consent: false)
    assert_equal [403, 1, nil], [status, verifies.length, ran]
  end

  # What the denial above rests on: a consent gate for another action is none here.
  def test_the_denial_comes_from_the_consent_gate_of_this_action
    moved = payments_controller(change: ["CallerConsent, only: :create", "CallerConsent, only: :update"])
    assert_equal 201, pay(moved, consent: false)[0]
  end

  def test_the_action_refuses_a_call_without_the_money_middleware
    status, _verifies, ran = pay(payments_controller(leave_out: /^  use AgentAdmit::Middleware.*?:create\n/m))
    assert_equal [500, nil], [status, ran]
  end
end
