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
      sha256 "195dbf923a6eeeb78c6f46931e0e3de088399547e8b6531b30f09820879077d0"
    else
      url "https://github.com/brixtonpham/agentvcr/releases/download/v#{version}/agentvcr-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "bb65e334f4344d13a427841df64851aa8b8c990e1abf47e3d763fd4173c934be"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/brixtonpham/agentvcr/releases/download/v#{version}/agentvcr-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "d6889da5213edc008d6b15a9fdb9b5d7ce0234a9c20042b82a6617b2766a627d"
    else
      url "https://github.com/brixtonpham/agentvcr/releases/download/v#{version}/agentvcr-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "e7c507f975a35afe2a775d31af6982343ac20b45831a0ee32d1a8ef4edf6dda8"
    end
  end

  def install
    bin.install "agentvcr"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/agentvcr --version")
  end
end
