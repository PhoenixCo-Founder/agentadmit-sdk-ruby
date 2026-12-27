# frozen_string_literal: true

module AgentAdmit
  ##
  # The amount, currency and payee your app reports for a confirm-each-time
  # action that moves money (SDK 1.16.0). The SDK sends them as
  # `action_amount`, `action_currency` and `action_payee` on the verify call,
  # exactly as given: nothing is trimmed, re-cased, rounded or converted. The
  # hosted confirmation page shows them as reported by your app, and the
  # user's passkey signs them with the rest of the action.
  #
  # The amount is the one your app reports. AgentAdmit does not see the
  # request, and the fields decide nothing: whether a call needs a
  # confirmation is still the mark on the scope.
  #
  #   AgentAdmit::ActionMoney.new(amount: "50.00", currency: "USD", payee: "Alex Rivera")
  #
  # A middleware option and IntrospectionClient#verify also take a Hash with
  # the same three keys (String or Symbol). {.from} is the one reader of such
  # a value.
  #
  class ActionMoney
    KEYS = %w[amount currency payee].freeze

    # @return [String] decimal string in the currency's own number of decimals
    attr_reader :amount
    # @return [String] ISO 4217 code in capitals
    attr_reader :currency
    # @return [String, nil] the payee as your app names it, or nil
    attr_reader :payee

    ##
    # @raise [ActionMoneyOptionError] when amount or currency is not a
    #   non-empty String of valid UTF-8 text, or payee is neither nil nor
    #   such a String
    #
    def initialize(amount:, currency:, payee: nil)
      @amount   = self.class.send(:text_for, amount, required: true)
      @currency = self.class.send(:text_for, currency, required: true)
      @payee    = self.class.send(:text_for, payee, required: false)
      freeze
    end

    ##
    # Read what an app gave as action money. Only nil means "no money".
    #
    #  - nil                     -> nil
    #  - an ActionMoney          -> that object
    #  - a Hash with `amount` and `currency` as non-empty Strings, an
    #    optional `payee` String (or nil), and no other key -> an ActionMoney
    #  - anything else           -> ActionMoneyOptionError (unusable_value)
    #
    # Keys may be Strings or Symbols; the same field under both is refused.
    # Nothing is converted: a number, a BigDecimal or a Symbol value is
    # refused, never turned into a String.
    #
    # @param value [Object]
    # @return [ActionMoney, nil]
    # @raise [ActionMoneyOptionError]
    #
    def self.from(value)
      # Identity and class checks from the outside: a value of the app's own
      # may answer nil? or is_a? itself, or (BasicObject) not have them.
      return nil if nil.equal?(value)

      begin
        return value if ActionMoney === value && value.instance_of?(ActionMoney)
        raise ActionMoneyOptionError.new(:unusable_value) unless Hash === value

        fields = {}
        value.each_pair do |key, member|
          name = key.is_a?(Symbol) ? key.name : key
          unless name.is_a?(String) && KEYS.include?(name) && !fields.key?(name)
            raise ActionMoneyOptionError.new(:unusable_value)
          end

          fields[name] = member
        end
        new(amount: fields["amount"], currency: fields["currency"], payee: fields["payee"])
      rescue ActionMoneyOptionError, SignalException, SystemExit, NoMemoryError
        raise
      rescue Exception => e # rubocop:disable Lint/RescueException
        # A Hash-like object of the app's own that raises while it is read.
        raise ActionMoneyOptionError.new(:unusable_value, app_error: e), cause: nil
      end
    end

    ##
    # The verify-body members: `action_amount`, `action_currency`, and
    # `action_payee` only when there is a payee.
    #
    # @return [Hash{String => String}]
    #
    def to_verify_fields
      fields = { "action_amount" => amount, "action_currency" => currency }
      fields["action_payee"] = payee unless payee.nil?
      fields
    end

    def ==(other)
      other.instance_of?(ActionMoney) &&
        amount == other.amount && currency == other.currency && payee == other.payee
    end
    alias eql? ==

    def hash
      [amount, currency, payee].hash
    end

    ##
    # A frozen UTF-8 copy of +value+ with the same bytes, or nil when the
    # value is not text the SDK can send as it is: not a String, bytes that
    # are not valid UTF-8, or a String in another encoding that is not plain
    # ASCII (sending it would mean converting it).
    #
    # @param value [Object]
    # @return [String, nil]
    #
    def self.wire_text(value)
      return nil unless String === value

      text = String.new(value)
      case text.encoding
      when Encoding::UTF_8, Encoding::US_ASCII, Encoding::ASCII_8BIT
        text.force_encoding(Encoding::UTF_8)
        return nil unless text.valid_encoding?
      else
        return nil unless text.ascii_only?

        text.force_encoding(Encoding::UTF_8)
      end
      text.freeze
    end

    def self.text_for(value, required:)
      if nil.equal?(value)
        raise ActionMoneyOptionError.new(:unusable_value), cause: nil if required

        return nil
      end

      text = wire_text(value)
      raise ActionMoneyOptionError.new(:unusable_value), cause: nil if text.nil? || text.empty?

      text
    end
    private_class_method :text_for
  end
end
