# frozen_string_literal: true

require "test/unit"
require "securerandom"
require_relative "../lib/microsandbox"

class MicrosandboxIntegrationTest < Test::Unit::TestCase
  IMAGE = ENV.fetch("MSB_RUBY_TEST_IMAGE", "alpine")

  def setup
    omit("set MSB_RUBY_INTEGRATION=1 on a KVM/WHP/Apple Virtualization host") unless ENV["MSB_RUBY_INTEGRATION"] == "1"
    @names = []
  end

  def teardown
    @names&.each do |name|
      begin
        handle = Microsandbox::Sandbox.get(name)
        handle.stop if handle.status == :running
        handle.destroy
      rescue Microsandbox::Error
        nil
      end
    end
  end

  def test_network_none_blocks_egress
    sandbox = create_sandbox("net-none", network: :none)
    output = sandbox.shell("wget -qO- --timeout=5 https://example.com >/dev/null 2>&1")

    assert_false output.success?
  ensure
    sandbox&.stop
  end

  def test_recorded_network_events_include_dns_decisions
    omit("event recording requires Linux or macOS") if Gem.win_platform?
    sandbox = create_sandbox(
      "events",
      record_event_filters: [{ category: :network, kind: :dns, outcomes: [:denied] }],
      network: { allowed_hosts: ["example.com"], allowed_ports: [443] }
    )
    host = "denied.example.invalid"
    assert_false sandbox.exec("nslookup", ["-type=A", host]).success?

    events = sandbox.event_stream(categories: ["network"])
    event = events.find { |entry| entry.kind == "dns" && entry.details["destination"] == host }

    assert_not_nil event
    assert_equal "network", event.category
    assert_equal "denied", event.outcome
    assert_operator event.run_id, :>, 0
    assert_nil events.next
  ensure
    sandbox&.stop
  end

  def test_network_allowlist_allows_one_host_and_denies_another
    sandbox = create_sandbox(
      "net-allowlist",
      # Strict hostname policy requires inspection of HTTPS authority.
      intercept_tls: true,
      network: { allowed_hosts: ["example.com"], allowed_ports: [443] }
    )

    allowed = sandbox.shell("wget -O- --timeout=10 https://example.com")
    denied = sandbox.shell("wget -qO- --timeout=5 https://www.iana.org >/dev/null 2>&1")

    assert_true allowed.success?, "allowed request failed: #{allowed.stderr}"
    assert_false denied.success?
  ensure
    sandbox&.stop
  end

  # A second independent upstream separates general allowlist behavior from
  # the example.com TLS failure retained by the original scenario.
  def test_network_allowlist_reference_endpoint
    sandbox = create_sandbox(
      "net-reference",
      intercept_tls: true,
      network: { allowed_hosts: ["httpbingo.org"], allowed_ports: [443] }
    )
    allowed = sandbox.shell("wget -O- --timeout=10 https://httpbingo.org/get")
    denied = sandbox.shell("wget -qO- --timeout=5 https://www.iana.org >/dev/null 2>&1")

    assert_true allowed.success?, "allowed request failed: #{allowed.stderr}"
    assert_false denied.success?
  ensure
    sandbox&.stop
  end

  def test_strict_hostname_allowlist_rejects_opaque_https
    sandbox = create_sandbox(
      "net-strict-opaque",
      network: { allowed_hosts: ["example.com"], allowed_ports: [443] }
    )
    output = sandbox.shell("wget -O- --timeout=10 https://example.com")
    assert_false output.success?, "strict policy unexpectedly allowed uninspected HTTPS"
  ensure
    sandbox&.stop
  end

  def test_tls_proxy_substitutes_secret_without_exposing_plaintext_in_guest
    secret = "ruby-secret-#{SecureRandom.hex(8)}"
    sandbox = create_sandbox(
      "secret",
      network: { allowed_hosts: ["httpbingo.org"], allowed_ports: [443] },
      secrets: [{ env: "API_KEY", value: secret, allowed_host: "httpbingo.org" }]
    )

    guest_env = sandbox.shell('printf "%s" "$API_KEY"')
    response = sandbox.shell(
      'for attempt in 1 2 3; do wget -qO- --timeout=15 --header="Authorization: Bearer $API_KEY" https://httpbingo.org/headers && break; sleep 1; done'
    )

    assert_not_include guest_env.stdout, secret
    assert_include response.stdout, secret
    assert_not_include response.stdout, "MSB_API_KEY"
  ensure
    sandbox&.stop
  end

  def test_sandbox_wide_secret_passthrough_is_persisted
    sandbox = create_sandbox(
      "secret-passthrough",
      allow_secret_placeholders_for: ["api.anthropic.com"],
      secrets: [{ env: "API_KEY", value: "test-value", allowed_host: "api.example.com" }]
    )

    policy = sandbox.config.fetch("spec").fetch("network").fetch("secrets")
    assert_equal [{ "exact" => "api.anthropic.com" }], policy.fetch("passthrough_hosts")
    entry = policy.fetch("secrets").first
    assert_equal [{ "exact" => "api.example.com" }], entry.fetch("allowed_hosts")
  end

  def test_grouped_secret_defaults_are_persisted
    sandbox = create_sandbox(
      "secret-defaults",
      allow_secret_placeholders_for: ["legacy.example"],
      secret_defaults: {
        allow_placeholders_for: ["api.anthropic.com"],
        violation_action: :block_and_terminate
      },
      secrets: [{ env: "API_KEY", value: "test-value", allowed_host: "api.example.com" }]
    )

    policy = sandbox.config.fetch("spec").fetch("network").fetch("secrets")
    assert_equal [{ "exact" => "legacy.example" }, { "exact" => "api.anthropic.com" }], policy.fetch("passthrough_hosts")
    assert_equal "block-and-terminate", policy.fetch("violation_action")
    assert_equal [{ "exact" => "api.example.com" }], policy.fetch("secrets").first.fetch("allowed_hosts")
  end

  def test_gc_stops_owned_sandbox_and_detach_keeps_it_running
    owned_name = unique_name("gc-owned")
    @names << owned_name
    owned = Microsandbox::Sandbox.create(owned_name, image: IMAGE, cpus: 1, memory: 256, replace: true)
    owned = nil

    GC.start(full_mark: true, immediate_sweep: true)
    assert_eventually("owned sandbox to stop after GC") do
      Microsandbox::Sandbox.get(owned_name).status != :running
    end

    detached_name = unique_name("gc-detached")
    @names << detached_name
    detached = Microsandbox::Sandbox.create(detached_name, image: IMAGE, cpus: 1, memory: 256, replace: true)
    detached.detach
    detached = nil
    GC.start(full_mark: true, immediate_sweep: true)

    assert_equal :running, Microsandbox::Sandbox.get(detached_name).status
  end

  def test_blocking_native_calls_release_the_gvl
    sandbox = create_sandbox("gvl")
    stop_worker = false
    ticks = 0
    worker = Thread.new do
      until stop_worker
        ticks += 1
        Thread.pass
      end
    end

    sandbox.shell("sleep 1")
    stop_worker = true
    worker.join

    assert_operator ticks, :>, 100
  ensure
    stop_worker = true
    worker&.join
    sandbox&.stop
  end

  def test_ssh_exec_accepts_inactivity_timeout
    sandbox = create_sandbox("ssh-timeout")

    output = sandbox.ssh_exec("printf ruby-ssh", inactivity_timeout: 0)

    assert_equal "ruby-ssh", output.fetch("stdout")
    assert_true output.fetch("success")
  ensure
    sandbox&.stop
  end

  def test_exec_timeout_raises_typed_error
    sandbox = create_sandbox("exec-timeout")

    error = assert_raise(Microsandbox::ExecTimeoutError) { sandbox.exec("sleep", ["30"], timeout: 0.5) }

    assert_true Microsandbox::Error === error
    assert_equal "exec-timeout", error.code
  ensure
    sandbox&.stop
  end

  def test_missing_guest_path_raises_filesystem_error
    sandbox = create_sandbox("fs-missing")

    error = assert_raise(Microsandbox::FilesystemError) { sandbox.fs.read("/does-not-exist-#{SecureRandom.hex(4)}") }

    assert_true Microsandbox::Error === error
    assert_equal "filesystem-error", error.code
  ensure
    sandbox&.stop
  end

  def test_missing_volume_raises_volume_not_found_error
    error = assert_raise(Microsandbox::VolumeNotFoundError) { Microsandbox::Volume.get(unique_name("missing-volume")) }

    assert_true Microsandbox::Error === error
    assert_equal "volume-not-found", error.code
  end

  def test_removing_running_sandbox_raises_sandbox_still_running_error
    sandbox = create_sandbox("remove-running")
    handle = Microsandbox::Sandbox.get(@names.last)

    error = assert_raise(Microsandbox::SandboxStillRunningError) { Microsandbox::Sandbox.remove(handle.name) }

    assert_true Microsandbox::Error === error
    assert_equal "sandbox-still-running", error.code
  ensure
    sandbox&.stop
  end

  def test_assert_eventually_enforces_timeout
    started_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)

    assert_raise(Test::Unit::AssertionFailedError) do
      assert_eventually("condition that remains false", timeout: 0.02) { false }
    end

    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started_at
    assert_operator elapsed, :<, 1
  end

  def test_explicit_stop_timeout_preserves_running_sandbox
    sandbox = create_sandbox("stop-timeout")
    handle = Microsandbox::Sandbox.get(sandbox.name)

    [sandbox, handle].each do |receiver|
      [-1, Float::INFINITY, Float::NAN].each do |timeout|
        assert_raise(ArgumentError) { receiver.stop_with_timeout(timeout) }
      end
      assert_raise(TypeError) { receiver.stop_with_timeout(nil) }
      error = assert_raise(Microsandbox::StopTimeoutError) { receiver.stop_with_timeout(0) }
      assert_true Microsandbox::Error === error
      assert_equal "stop-timeout", error.code
      assert_match(/timed out/, error.message)
      assert_equal :running, Microsandbox::Sandbox.get(sandbox.name).status
    end

    # Omitted timeout uses the unbounded Rust stop, not a hidden default deadline.
    sandbox.stop
    assert_equal :stopped, Microsandbox::Sandbox.get(sandbox.name).status
  ensure
    sandbox&.kill
  end

  private

  def create_sandbox(label, **options)
    name = unique_name(label)
    @names << name
    Microsandbox::Sandbox.create(
      name,
      image: IMAGE,
      cpus: 1,
      memory: 256,
      replace: true,
      **options
    )
  end

  def unique_name(label)
    "ruby-#{label}-#{Process.pid}-#{SecureRandom.hex(4)}"
  end

  def assert_eventually(message, timeout: 10)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      begin
        value = yield
        return assert_true(value) if value
      rescue Microsandbox::Error
        return assert_true(true)
      end

      break if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep 0.1
    end

    flunk("timed out waiting for #{message}")
  end
end
