# frozen_string_literal: true

require "fileutils"
require "open3"
require "tmpdir"
require "test/unit"
require_relative "ruby-release"

class RubyReleaseTest < Test::Unit::TestCase
  VERSION = "0.8.4"
  PLATFORMS = %w[x86_64-linux-gnu aarch64-linux-gnu arm64-darwin x64-mingw-ucrt].freeze

  def setup
    @directory = Dir.mktmpdir("ruby-release-test")
    @gems = File.join(@directory, "gems")
    FileUtils.mkdir_p(@gems)
  end

  def teardown
    FileUtils.remove_entry(@directory)
  end

  def build_gem(
    platform: "ruby",
    version: VERSION,
    name: "microsandbox",
    lock_version: version,
    missing_abi: nil,
    dlext: nil,
    mfa_required: "true",
    destination: @gems
  )
    spec = Gem::Specification.new do |gem|
      gem.name = name
      gem.version = version
      gem.summary = "Release validation fixture"
      gem.authors = ["Microsandbox"]
      gem.license = "Apache-2.0"
      gem.homepage = "https://github.com/superradcompany/microsandbox"
      gem.platform = platform
      gem.metadata["rubygems_mfa_required"] = mfa_required if mfa_required
    end
    files = { "lib/microsandbox.rb" => "# fixture\n" }
    if platform == "ruby"
      spec.extensions = ["ext/microsandbox/extconf.rb"]
      spec.add_runtime_dependency "rb_sys", "~> 0.9"
      files[spec.extensions.first] = "# fixture\n"
      files["ext/microsandbox/Cargo.toml"] = "microsandbox_core = { package = \"microsandbox\", version = \"=#{version}\" }\n"
      files["ext/microsandbox/Cargo.lock"] = <<~TOML
        [[package]]
        name = "microsandbox"
        version = "#{lock_version}"
        source = "registry+https://github.com/rust-lang/crates.io-index"
        checksum = "#{'a' * 64}"
      TOML
    else
      spec.required_ruby_version = [">= 3.3", "< 4.1.dev"]
      spec.required_rubygems_version = ">= 3.3.11"
      ext = dlext || (platform.include?("darwin") ? "bundle" : "so")
      %w[3.3 3.4 4.0].each do |abi|
        files["lib/microsandbox/#{abi}/microsandbox.#{ext}"] = "fixture binary" unless abi == missing_abi
      end
    end
    spec.files = files.keys
    build_directory = Dir.mktmpdir("build", @directory)
    FileUtils.mkdir_p(destination)
    Dir.chdir(build_directory) do
      files.each do |path, contents|
        FileUtils.mkdir_p(File.dirname(path))
        File.write(path, contents)
      end
      capture_output do
        built = Gem::Package.build(spec)
        FileUtils.mv(built, destination)
      end
    end
    File.join(destination, spec.file_name)
  end

  def test_accepts_source_and_all_platform_gems
    build_gem
    PLATFORMS.each { |platform| build_gem(platform: platform) }
    result = RubyRelease.validate(@gems, VERSION, ["ruby", *PLATFORMS])
    assert_equal(["ruby", *PLATFORMS].sort, result.map { |gem| gem.fetch("platform") }.sort)
    assert(result.all? { |gem| gem.fetch("sha256").match?(/\A[a-f0-9]{64}\z/) })
  end

  def test_rejects_wrong_native_extension_for_platform
    build_gem(platform: "arm64-darwin", dlext: "so")
    assert_raise_message(/expected one native binary for Ruby 3.3/) do
      RubyRelease.validate(@gems, VERSION, ["arm64-darwin"])
    end
  end

  def test_rejects_bundle_extension_on_linux
    build_gem(platform: "x86_64-linux-gnu", dlext: "bundle")
    assert_raise_message(/expected one native binary for Ruby 3.3/) do
      RubyRelease.validate(@gems, VERSION, ["x86_64-linux-gnu"])
    end
  end

  def test_rejects_missing_mfa_metadata
    build_gem(mfa_required: nil)
    assert_raise_message(/must require RubyGems MFA/) { RubyRelease.validate(@gems, VERSION, ["ruby"]) }
  end

  def test_rejects_incomplete_batch
    build_gem
    assert_raise_message(/expected gem platforms/) { RubyRelease.validate(@gems, VERSION, ["ruby", "arm64-darwin"]) }
  end

  def test_rejects_unexpected_platform
    build_gem
    build_gem(platform: "arm64-darwin")
    assert_raise_message(/expected gem platforms/) { RubyRelease.validate(@gems, VERSION, ["ruby"]) }
  end

  def test_rejects_wrong_release_version
    build_gem(version: "0.8.3")
    assert_raise_message(/wrong gem version/) { RubyRelease.validate(@gems, VERSION, ["ruby"]) }
  end

  def test_rejects_wrong_gem_name
    build_gem(name: "unrelated")
    assert_raise_message(/unexpected gem name/) { RubyRelease.validate(@gems, VERSION, ["ruby"]) }
  end

  def test_rejects_stale_registry_lock
    build_gem(lock_version: "0.8.3")
    assert_raise_message(/must lock the matching published Rust SDK/) { RubyRelease.validate(@gems, VERSION, ["ruby"]) }
  end

  def test_rejects_missing_ruby_abi
    build_gem(platform: "arm64-darwin", missing_abi: "3.4")
    assert_raise_message(/expected one native binary for Ruby 3.4/) do
      RubyRelease.validate(@gems, VERSION, ["arm64-darwin"])
    end
  end

  def test_rejects_renamed_artifact
    path = build_gem
    FileUtils.mv(path, File.join(@gems, "renamed.gem"))
    assert_raise_message(/misnamed gem/) { RubyRelease.validate(@gems, VERSION, ["ruby"]) }
  end

  def test_rejects_corrupt_archive
    path = build_gem
    File.write(path, "not a gem")
    assert_raise(Gem::Package::FormatError) { RubyRelease.validate(@gems, VERSION, ["ruby"]) }
  end

  def test_collect_copies_isolated_platform_artifacts
    source = File.join(@directory, "downloads")
    destination = File.join(@directory, "collected")
    PLATFORMS.each do |platform|
      build_gem(platform: platform, destination: File.join(source, "ruby-sdk-#{platform}"))
    end

    collected = RubyRelease.collect(source, destination, VERSION, PLATFORMS)
    assert_equal(PLATFORMS.sort, collected.map { |gem| gem.fetch("platform") }.sort)
    assert_equal(4, Dir[File.join(destination, "*.gem")].length)
    validated = RubyRelease.validate(destination, VERSION, PLATFORMS)
    assert_equal(collected.map { |g| g["sha256"] }.sort, validated.map { |g| g["sha256"] }.sort)
  end

  def test_collect_rejects_missing_or_extra_directory
    source = File.join(@directory, "downloads")
    destination = File.join(@directory, "collected")
    PLATFORMS.first(3).each do |platform|
      build_gem(platform: platform, destination: File.join(source, "ruby-sdk-#{platform}"))
    end

    assert_raise_message(/expected isolated ruby-sdk directories/) do
      RubyRelease.collect(source, destination, VERSION, PLATFORMS)
    end
    assert_false(Dir.exist?(destination))
  end

  def test_collect_rejects_mismatched_platform_in_directory
    source = File.join(@directory, "downloads")
    destination = File.join(@directory, "collected")
    build_gem(platform: "x86_64-linux-gnu", destination: File.join(source, "ruby-sdk-arm64-darwin"))

    assert_raise_message(/expected platform arm64-darwin/) do
      RubyRelease.collect(source, destination, VERSION, ["arm64-darwin"])
    end
    assert_false(Dir.exist?(destination))
  end

  def test_collect_rejects_nonempty_destination
    source = File.join(@directory, "downloads")
    destination = File.join(@directory, "collected")
    FileUtils.mkdir_p(destination)
    File.write(File.join(destination, "stale.gem"), "x")
    build_gem(platform: "arm64-darwin", destination: File.join(source, "ruby-sdk-arm64-darwin"))

    assert_raise_message(/output directory must be empty/) do
      RubyRelease.collect(source, destination, VERSION, ["arm64-darwin"])
    end
  end

  def test_retry_only_skips_same_version_platform_and_checksum
    build_gem
    build_gem(platform: "arm64-darwin")
    gems = RubyRelease.validate(@gems, VERSION, ["ruby", "arm64-darwin"])
    source = gems.find { |gem| gem.fetch("platform") == "ruby" }
    existing = [{ "number" => VERSION, "platform" => "ruby", "sha" => source.fetch("sha256") }]
    capture_output do
      assert_equal(["arm64-darwin"], RubyRelease.pending(gems, existing).map { |gem| gem.fetch("platform") })
    end
  end

  def test_retry_rejects_different_published_artifact
    build_gem
    gems = RubyRelease.validate(@gems, VERSION, ["ruby"])
    existing = [{ "number" => VERSION, "platform" => "ruby", "sha" => "different" }]
    assert_raise_message(/published checksum differs/) { RubyRelease.pending(gems, existing) }
  end

  def test_push_order_pushes_platform_gems_before_source
    build_gem
    PLATFORMS.each { |platform| build_gem(platform: platform) }
    gems = RubyRelease.validate(@gems, VERSION, ["ruby", *PLATFORMS])
    ordered = RubyRelease.push_order(gems).map { |gem| gem.fetch("platform") }
    assert_equal("ruby", ordered.last)
    assert_equal(PLATFORMS.sort, ordered[0...-1])
  end

  def test_wait_for_index_retries_until_all_gems_visible
    build_gem
    build_gem(platform: "arm64-darwin")
    gems = RubyRelease.validate(@gems, VERSION, ["ruby", "arm64-darwin"])
    responses = [
      [{ "number" => VERSION, "platform" => "arm64-darwin", "sha" => gems.find { |g| g["platform"] == "arm64-darwin" }["sha256"] }],
      gems.map { |g| { "number" => g["version"], "platform" => g["platform"], "sha" => g["sha256"] } }
    ]
    calls = 0
    capture_output do
      RubyRelease.wait_for_index(gems, attempts: 3, delay: 0, fetcher: -> { responses[(calls += 1) - 1] })
    end
    assert_equal(2, calls)
  end

  def test_wait_for_index_rejects_checksum_mismatch
    build_gem
    gems = RubyRelease.validate(@gems, VERSION, ["ruby"])
    fetcher = -> { [{ "number" => VERSION, "platform" => "ruby", "sha" => "0" * 64 }] }
    assert_raise_message(/published checksum differs/) do
      RubyRelease.wait_for_index(gems, attempts: 2, delay: 0, fetcher: fetcher)
    end
  end

  def test_prerelease_tag_version_uses_rubygems_normalization
    build_gem(version: "0.9.0-rc.1")
    build_gem(platform: "arm64-darwin", version: "0.9.0-rc.1")
    result = RubyRelease.validate(@gems, "0.9.0-rc.1", ["ruby", "arm64-darwin"])
    assert_equal(%w[0.9.0.pre.rc.1 0.9.0.pre.rc.1], result.map { |gem| gem.fetch("version") })
  end

  def test_authorized_publish_accepts_tag_push_and_main_recovery
    assert_true(
      RubyRelease.authorized_publish?(
        VERSION,
        { "GITHUB_EVENT_NAME" => "push", "GITHUB_REF" => "refs/tags/v#{VERSION}" }
      )
    )
    assert_true(
      RubyRelease.authorized_publish?(
        VERSION,
        {
          "GITHUB_EVENT_NAME" => "workflow_dispatch",
          "GITHUB_REF" => "refs/heads/main",
          "MSB_RELEASE_PUBLISH" => "true",
          "MSB_RELEASE_TAG" => "v#{VERSION}"
        }
      )
    )
    assert_false(
      RubyRelease.authorized_publish?(
        VERSION,
        {
          "GITHUB_EVENT_NAME" => "workflow_dispatch",
          "GITHUB_REF" => "refs/heads/feature",
          "MSB_RELEASE_PUBLISH" => "true",
          "MSB_RELEASE_TAG" => "v#{VERSION}"
        }
      )
    )
    assert_false(
      RubyRelease.authorized_publish?(
        VERSION,
        {
          "GITHUB_EVENT_NAME" => "workflow_dispatch",
          "GITHUB_REF" => "refs/heads/main",
          "MSB_RELEASE_PUBLISH" => "false",
          "MSB_RELEASE_TAG" => "v#{VERSION}"
        }
      )
    )
  end

  def test_manual_run_cannot_publish_without_validated_recovery_context
    build_gem
    output, status = Open3.capture2e(
      { "GITHUB_EVENT_NAME" => "workflow_dispatch", "GITHUB_REF" => "refs/tags/v#{VERSION}", "MSB_RELEASE_PUBLISH" => "false" },
      RbConfig.ruby, File.join(__dir__, "ruby-release.rb"), "publish", @gems, VERSION, "ruby"
    )
    assert_false(status.success?)
    assert_match(/requires a matching version tag push or validated main recovery/, output)
  end

  def test_different_release_tag_cannot_publish
    build_gem
    output, status = Open3.capture2e(
      { "GITHUB_EVENT_NAME" => "push", "GITHUB_REF" => "refs/tags/v0.8.3" },
      RbConfig.ruby, File.join(__dir__, "ruby-release.rb"), "publish", @gems, VERSION, "ruby"
    )
    assert_false(status.success?)
    assert_match(/requires a matching version tag push or validated main recovery/, output)
  end
end
