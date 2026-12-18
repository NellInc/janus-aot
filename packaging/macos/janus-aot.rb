# JANUS-AOT Sprint 90: Staged Homebrew Tap Formula (Pre-Launch Dry-Run; Do Not Publish Until Sprint 100 Go)
class JanusAot < Formula
  include Language::Python::Virtualenv

  desc "Clean-room Apache-2.0 universal AOT binary recompiler across 33 CPU ISAs"
  homepage "https://janusrecomp.org"
  url "https://github.com/NellInc/janus-aot/archive/refs/tags/v1.0.0-rc1.tar.gz"
  sha256 "REPLACE_WITH_RELEASE_TARBALL_SHA256"
  license "Apache-2.0"

  depends_on "python@3.12"

  def install
    virtualenv_install_with_resources
  end

  test do
    output = shell_output("#{bin}/janus-aot catalog")
    assert_match "pi32v2", output
  end
end
