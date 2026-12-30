# frozen_string_literal: true

require "json"

module Microsandbox
  SandboxEvent = Data.define(:version, :sandbox, :run_id, :timestamp_ms, :cursor,
                             :category, :kind, :outcome, :details, :labels) do
    def self.from_hash(value)
      new(version: value.fetch("version"), sandbox: value.fetch("sandbox"),
          run_id: value["run_id"], timestamp_ms: value.fetch("timestamp_ms"),
          cursor: value.fetch("cursor"), category: value.fetch("category"),
          kind: value.fetch("kind"), outcome: value.fetch("outcome"),
          details: value.fetch("details"), labels: value["labels"])
    end
  end

  class EventStream
    include Enumerable

    def next
      raw = _next_json
      raw ? SandboxEvent.from_hash(JSON.parse(raw)) : nil
    end

    def each
      return enum_for(:each) unless block_given?

      begin
        while (event = self.next)
          yield event
        end
      ensure
        close
      end
    end
  end
end
