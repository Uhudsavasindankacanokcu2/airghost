class Airghost < Formula
  desc "Local network, smart-home, and camera privacy x-ray"
  homepage "https://github.com/Uhudsavasindankacanokcu2/airghost"
  version "1.1.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/airghost/releases/download/v#{version}/airghost_#{version}_darwin_arm64.tar.gz"
      sha256 "5be15150afb014ea88eef06f0d25fbf8a64ef971b5d9e77bb79693d40bc259d3"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/airghost/releases/download/v#{version}/airghost_#{version}_darwin_amd64.tar.gz"
      sha256 "7fa6df980ab935d7cc3b29535001fe4113cda55ebfe4a04801e8d506aa61b9d5"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/airghost/releases/download/v#{version}/airghost_#{version}_linux_arm64.tar.gz"
      sha256 "85bb208b777be4e7413db320ae30e305769c5da8b46ac600ae47234b5b89b1d8"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/airghost/releases/download/v#{version}/airghost_#{version}_linux_amd64.tar.gz"
      sha256 "7b4a28f824f445a6bbb1a1b0fc616ed8c22421aa87519639d41a74ed5d80fe03"
    end
  end

  def install
    bin.install "airghost"
  end

  test do
    assert_match "airbnb", shell_output("#{bin}/airghost test")
  end
end
