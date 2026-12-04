# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "net/http"
require "rubygems/package"
require "uri"
require "zlib"

# Collect, validate, and publish RubyGems archives. Every check inspects the
# actual built .gem archives rather than the checkout gemspec, because these
# are the exact files transferred through Actions and uploaded to RubyGems.org.
module RubyRelease
  GEM_NAME = "microsandbox"
  RUBY_ABIS = %w[3.3 3.4 4.0].freeze
  RUBYGEMS_HOST = "https://rubygems.org"
  VERSIONS_API_URL = "#{RUBYGEMS_HOST}/api/v1/versions/#{GEM_NAME}.json".freeze
  PLATFORM_DLEXT = {
    "arm64-darwin" => "bundle",
    "x86_64-linux-gnu" => "so",
    "aarch64-linux-gnu" => "so",
    "x64-mingw-ucrt" => "so"
  }.freeze

  module_function

  def collect(source, destination, version, platforms)
    if Dir.exist?(destination) && !(Dir.children(destination)).empty?
      raise "output directory must be empty: #{destination}"
    end
    raise "source directory does not exist: #{source}" unless Dir.exist?(source)

    expected_version = Gem::Version.new(version)
    expected_dirs = platforms.map { |platform| "ruby-sdk-#{platform}" }.sort
    actual_dirs = Dir.children(source).sort
    unless actual_dirs == expected_dirs
      raise "expected isolated ruby-sdk directories #{expected_dirs.inspect}, got #{actual_dirs.inspect}"
    end

    selected = []
    seen_names = {}
    platforms.sort.each do |platform|
      dir = File.join(source, "ruby-sdk-#{platform}")
      raise "expected directory for #{platform}: #{dir}" unless Dir.exist?(dir)

      files = Dir[File.join(dir, "*.gem")].sort
      raise "expected one gem in #{dir}, found #{files.length}" unless files.length == 1

      meta = validate_package(files.first, expected_version)
      unless meta.fetch("platform") == platform
        raise "expected platform #{platform} in #{dir}, got #{meta.fetch('platform')}"
      end

      filename = File.basename(files.first)
      raise "duplicate gem filename: #{filename}" if seen_names.key?(filename)

      seen_names[filename] = true
      selected << meta
    end

    # Copy only after every archive passes validation so consumers never see a
    # partially accepted release set.
    FileUtils.mkdir_p(destination)
    selected.map do |meta|
      target = File.join(destination, File.basename(meta.fetch("path")))
      FileUtils.cp(meta.fetch("path"), target)
      meta.merge("path" => target)
    end
  end

  def validate(directory, version, platforms)
    expected_version = Gem::Version.new(version)
    files = Dir[File.join(directory, "*.gem")].sort
    gems = files.map { |path| validate_package(path, expected_version) }
    actual = gems.map { |gem| gem.fetch("platform") }.sort
    raise "expected gem platforms #{platforms.sort.inspect}, got #{actual.inspect}" unless actual == platforms.sort

    gems
  end

  def validate_package(path, expected_version)
    package = Gem::Package.new(path)
    package.verify
    spec = package.spec
    raise "unexpected gem name: #{spec.name}" unless spec.name == GEM_NAME
    raise "wrong gem version: #{spec.version}, expected #{expected_version}" unless spec.version == expected_version
    raise "misnamed gem: #{path}" unless File.basename(path) == spec.file_name

    # Reading contents also verifies that every declared payload file exists.
    contents = package.contents
    raise "gem file list differs from its payload: #{path}" unless contents.sort == spec.files.sort
    raise "missing Ruby loader: #{path}" unless contents.include?("lib/microsandbox.rb")
    unless spec.metadata["rubygems_mfa_required"] == "true"
      raise "gem must require RubyGems MFA: #{path}"
    end

    if spec.platform == Gem::Platform::RUBY
      validate_source(package)
    else
      validate_platform(package)
    end

    {
      "path" => path,
      "platform" => spec.platform.to_s,
      "version" => spec.version.to_s,
      "sha256" => Digest::SHA256.file(path).hexdigest
    }
  end

  def payload_file(package, name)
    # Read through RubyGems' archive API without extracting untrusted paths.
    result = nil
    File.open(package.gem.path, "rb") do |file|
      Gem::Package::TarReader.new(file) do |outer|
        outer.each do |entry|
          next unless entry.full_name == "data.tar.gz"

          Zlib::GzipReader.wrap(entry) do |gzip|
            Gem::Package::TarReader.new(gzip) do |inner|
              inner.each { |item| result = item.read if item.full_name == name }
            end
          end
        end
      end
    end
    raise "missing payload file: #{name}" unless result

    result
  end

  def validate_source(package)
    spec = package.spec
    raise "source gem must compile the extension" unless spec.extensions == ["ext/microsandbox/extconf.rb"]
    raise "source gem must depend on rb_sys" unless spec.runtime_dependencies.any? { |dep| dep.name == "rb_sys" }
    raise "native binaries in source gem" if spec.files.any? { |path| path.end_with?(".so", ".bundle", ".dll") }
    raise "workspace build backups in source gem" if spec.files.any? { |path| path.end_with?(".orig") }

    cargo = payload_file(package, "ext/microsandbox/Cargo.toml")
    pin = cargo[/package = "microsandbox", version = "=([^"]+)"/, 1]
    raise "source gem Rust SDK pin differs from gem version" unless pin && Gem::Version.new(pin) == spec.version

    lock = payload_file(package, "ext/microsandbox/Cargo.lock")
    core = lock.split(/^\[\[package\]\]$/).select { |item| item.match?(/^name = "microsandbox"$/) }
    unless core.length == 1 && core.first.include?("version = \"#{pin}\"") &&
           core.first.include?('source = "registry+https://github.com/rust-lang/crates.io-index"') &&
           core.first.match?(/^checksum = "[a-f0-9]{64}"$/)
      raise "source gem must lock the matching published Rust SDK, without a workspace patch"
    end
  end

  def validate_platform(package)
    spec = package.spec
    platform = spec.platform.to_s
    raise "platform gem declares a build extension" unless spec.extensions.empty?
    raise "platform gem depends on rb_sys" if spec.runtime_dependencies.any? { |dep| dep.name == "rb_sys" }
    raise "platform gem contains Rust sources" if spec.files.any? { |path| path.start_with?("ext/") }

    expected = Gem::Requirement.new([">= 3.3", "< 4.1.dev"])
    raise "wrong Ruby ABI requirement" unless spec.required_ruby_version == expected
    unless spec.required_rubygems_version == Gem::Requirement.new(">= 3.3.11")
      raise "platform gem must require RubyGems >= 3.3.11"
    end

    dlext = PLATFORM_DLEXT[platform] || "(?:so|bundle)"
    ext_pattern = PLATFORM_DLEXT.key?(platform) ? Regexp.escape(dlext) : dlext
    RUBY_ABIS.each do |abi|
      binaries = spec.files.grep(%r{\Alib/microsandbox/#{Regexp.escape(abi)}/microsandbox\.#{ext_pattern}\z})
      raise "expected one native binary for Ruby #{abi}" unless binaries.length == 1
      raise "empty native binary for Ruby #{abi}" if payload_file(package, binaries.first).empty?
    end
  end

  def authorized_publish?(version, env = ENV)
    event = env["GITHUB_EVENT_NAME"]
    ref = env["GITHUB_REF"]
    tag = "v#{version}"
    return true if event == "push" && ref == "refs/tags/#{tag}"

    event == "workflow_dispatch" &&
      ref == "refs/heads/main" &&
      env["MSB_RELEASE_PUBLISH"] == "true" &&
      env["MSB_RELEASE_TAG"] == tag
  end

  def published_versions(attempts: 6, delay: 5)
    uri = URI(VERSIONS_API_URL)
    last_error = nil
    attempts.times do |attempt|
      begin
        response = Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 15, read_timeout: 30) do |http|
          http.get(uri.request_uri)
        end
        return JSON.parse(response.body) if response.is_a?(Net::HTTPSuccess)

        code = response.code.to_i
        raise "RubyGems version lookup failed: HTTP #{code}" unless code == 429 || code >= 500

        last_error = "HTTP #{code}"
      rescue Timeout::Error, SocketError, SystemCallError, IOError, OpenSSL::SSL::SSLError => error
        last_error = error.message
      end
      sleep(delay) if attempt + 1 < attempts
    end
    raise "RubyGems version lookup failed after #{attempts} attempts: #{last_error}"
  end

  def pending(gems, versions)
    # Check the whole batch before pushing anything. A rerun may safely skip
    # identical uploads, but must never silently accept a different artifact.
    gems.reject do |gem|
      existing = versions.find do |item|
        item.fetch("number") == gem.fetch("version") && item.fetch("platform") == gem.fetch("platform")
      end
      next false unless existing

      unless existing.fetch("sha") == gem.fetch("sha256")
        raise "published checksum differs for #{File.basename(gem.fetch('path'))}; inspect the release before retrying"
      end

      puts "Already published: #{File.basename(gem.fetch('path'))}"
      true
    end
  end

  def push_order(gems)
    # Upload precompiled platform gems before the ruby source fallback so users
    # on supported platforms do not briefly resolve the source gem mid-push.
    platform_gems, source_gems = gems.partition { |gem| gem.fetch("platform") != "ruby" }
    platform_gems.sort_by { |gem| gem.fetch("platform") } + source_gems
  end

  def wait_for_index(gems, attempts: 20, delay: 10, fetcher: method(:published_versions))
    attempts.times do |attempt|
      versions = fetcher.call
      missing = []
      gems.each do |gem|
        existing = versions.find do |item|
          item.fetch("number") == gem.fetch("version") && item.fetch("platform") == gem.fetch("platform")
        end
        if existing.nil?
          missing << "#{gem.fetch('version')}-#{gem.fetch('platform')}"
        elsif existing.fetch("sha") != gem.fetch("sha256")
          raise "published checksum differs for #{File.basename(gem.fetch('path'))}; inspect the release"
        end
      end
      return if missing.empty?

      if attempt + 1 < attempts
        puts "Waiting for RubyGems to index #{missing.join(', ')} (#{attempt + 1}/#{attempts})"
        $stdout.flush
        sleep(delay)
      end
    end
    raise "RubyGems did not index all gems after #{attempts} checks"
  end
end

if $PROGRAM_NAME == __FILE__
  command = ARGV.shift
  case command
  when "collect"
    source, destination, version, *platforms = ARGV
    unless source && destination && version && !platforms.empty?
      abort "usage: ruby ruby-release.rb collect SOURCE DESTINATION VERSION PLATFORM..."
    end
    gems = RubyRelease.collect(source, destination, version, platforms)
    puts JSON.pretty_generate({ "gems" => gems })
  when "validate", "publish"
    directory, version, *platforms = ARGV
    unless directory && version && !platforms.empty?
      abort "usage: ruby ruby-release.rb #{command} DIRECTORY VERSION PLATFORM..."
    end
    gems = RubyRelease.validate(directory, version, platforms)
    if command == "publish"
      # Defense in depth: PRs and ordinary manual dispatches must never publish.
      unless RubyRelease.authorized_publish?(version)
        abort "RubyGems publication requires a matching version tag push or validated main recovery"
      end
      to_push = RubyRelease.push_order(RubyRelease.pending(gems, RubyRelease.published_versions))
      to_push.each do |gem|
        system("gem", "push", gem.fetch("path"), "--host", RubyRelease::RUBYGEMS_HOST, exception: true)
      end
      RubyRelease.wait_for_index(gems)
    else
      puts JSON.pretty_generate({ "gems" => gems })
    end
  else
    abort "usage: ruby ruby-release.rb {collect|validate|publish} ..."
  end
end
