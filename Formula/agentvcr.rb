# Homebrew formula template for agentvcr.
# After cutting a GitHub Release tag (e.g. v0.3.0), replace the placeholder
# SHA256 strings below with the values from SHA256SUMS.txt in the release assets.
class Agentvcr < Formula
  desc "Deterministic MCP flight recorder, offline replayer, fault injector, and trajectory differ"
  homepage "https://github.com/brixtonpham/agentvcr"
  version "0.3.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/brixtonpham/agentvcr/releases/download/v#{version}/agentvcr-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_AARCH64_APPLE_DARWIN_SHA256"
    else
      url "https://github.com/brixtonpham/agentvcr/releases/download/v#{version}/agentvcr-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_X86_64_APPLE_DARWIN_SHA256"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/brixtonpham/agentvcr/releases/download/v#{version}/agentvcr-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_AARCH64_UNKNOWN_LINUX_GNU_SHA256"
    else
      url "https://github.com/brixtonpham/agentvcr/releases/download/v#{version}/agentvcr-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_X86_64_UNKNOWN_LINUX_GNU_SHA256"
    end
  end

  def install
    bin.install "agentvcr"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/agentvcr --version")
  end
end
