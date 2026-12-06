# frozen_string_literal: true

require "test/unit"
require_relative "../lib/microsandbox"

class ImagePruneTest < Test::Unit::TestCase
  def test_prune_accepts_dangling_only_keyword
    report = Microsandbox::Image.prune(dangling_only: true)
    assert_equal 0, report["image_refs_removed"]
  end

  def test_prune_rejects_unknown_keywords
    assert_raise(ArgumentError) do
      Microsandbox::Image.prune(unknown: true)
    end
  end
end
