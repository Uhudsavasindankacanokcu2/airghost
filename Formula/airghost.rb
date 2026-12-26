class Airghost < Formula
  desc "Local network, smart-home, and camera privacy x-ray"
  homepage "https://github.com/Uhudsavasindankacanokcu2/airghost"
  version "1.2.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/airghost/releases/download/v#{version}/airghost_#{version}_darwin_arm64.tar.gz"
      sha256 "f953e594b07fdfc5dd41cbed940af525bd3a7cebfec77f7643c3961bb7914ea9"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/airghost/releases/download/v#{version}/airghost_#{version}_darwin_amd64.tar.gz"
      sha256 "badf80174d913758bd8f609f33b3cc588fed9c7eaa05df782dc775a7fee9462c"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/airghost/releases/download/v#{version}/airghost_#{version}_linux_arm64.tar.gz"
      sha256 "dcdcd4f39b21edfd048576aa489957638d717f82eae944a753f27915d7679d75"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/airghost/releases/download/v#{version}/airghost_#{version}_linux_amd64.tar.gz"
      sha256 "4e66ffba2b3928f72a75b025ce36cb4b368be92f21915b1df558ec1018d499bf"
    end
  end

  def install
    bin.install "airghost"
  end

  test do
    assert_match "airbnb", shell_output("#{bin}/airghost test")
  end
end
