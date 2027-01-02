class Zjail < Formula
  desc "Multi-layer sandbox for native code execution on Linux"
  homepage "https://division-36.github.io/Z-Jail/"
  url "https://github.com/Division-36/Z-Jail/archive/refs/tags/v1.3.0.tar.gz"
  sha256 "f6a1015b198750cb8259bfd2ce0a39cf77ca2420f41a0bf991ce10855a952e15"
  license "MIT"

  depends_on "make" => :build
  depends_on :linux

  def install
    system "make"
    bin.install "z_jail"
    man1.install "man/z_jail.1"
  end

  test do
    assert_match "Z-Jail/1.3.0", shell_output("#{bin}/z_jail --version")
  end
end
