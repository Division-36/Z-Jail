class Zjail < Formula
  desc "Multi-layer sandbox for native code execution on Linux"
  homepage "https://division-36.github.io/Z-Jail/"
  url "https://github.com/Division-36/Z-Jail/archive/refs/tags/v1.2.0.tar.gz"
  sha256 "ffe970771bb4afc95a0d9bde06e69d08012e3bc9600f1aaf457e110d8ca9314c"
  license "MIT"

  depends_on "make" => :build
  depends_on :linux

  def install
    system "make"
    bin.install "z_jail"
    man1.install "man/z_jail.1"
  end

  test do
    assert_match "Z-Jail/1.2.0", shell_output("#{bin}/z_jail --version")
  end
end
