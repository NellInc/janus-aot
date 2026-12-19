class JanusAot < Formula
  desc "Clean-room universal AOT kernel driver, firmware, and userland binary recompiler"
  homepage "https://janusrecomp.org"
  version "1.6.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/NellInc/janus-aot/releases/download/v1.6.0/janus-aot-macos-arm64", using: :nounzip
      sha256 "24a4c18d8caa05a450600cf9b964993713080c02032be7e6c865628bb7a48100"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/NellInc/janus-aot/releases/download/v1.6.0/janus-aot-linux-x86_64", using: :nounzip
      sha256 "51e09a83991f49be4ad8471b7a40bacd6d1fca1bb2338d9801669a872f15ea54"
    end
  end

  def install
    if OS.mac?
      bin.install "janus-aot-macos-arm64" => "janus-aot"
    else
      bin.install "janus-aot-linux-x86_64" => "janus-aot"
    end
  end

  test do
    assert_match "JANUS-AOT", shell_output("#{bin}/janus-aot --help")
    out = shell_output("#{bin}/janus-aot catalog")
    assert_match "\"targets\"", out
  end
end
