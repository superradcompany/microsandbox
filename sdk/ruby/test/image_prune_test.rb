# frozen_string_literal: true

require "open3"
require "rbconfig"
require "test/unit"
require "tmpdir"

class ImagePruneTest < Test::Unit::TestCase
  def test_prune_supports_dangling_only_and_rejects_unknown_keywords
    Dir.mktmpdir("msb-ruby-image-prune-") do |home|
      # A subprocess isolates native configuration from other tests and the user's home.
      env = ENV.keys.grep(/^MSB_/).to_h { |key| [key, nil] }
      env["MSB_HOME"] = home
      library = File.expand_path("../lib/microsandbox", __dir__)
      script = <<~RUBY
        require #{library.inspect}
        default_report = Microsandbox::Image.prune
        raise "default prune removed references" unless default_report.fetch("image_refs_removed") == 0
        dangling_report = Microsandbox::Image.prune(dangling_only: true)
        raise "dangling prune removed references" unless dangling_report.fetch("image_refs_removed") == 0
        begin
          Microsandbox::Image.prune(unknown: true)
          raise "accepted unknown keyword"
        rescue ArgumentError
        end
      RUBY
      output, status = Open3.capture2e(env, RbConfig.ruby, "-I", File.expand_path("../lib", __dir__), "-e", script)
      assert_predicate status, :success?, output
    end
  end
end
