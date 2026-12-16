class Zjail < Formula
  desc "Multi-layer sandbox for native code execution on Linux"
  homepage "https://github.com/Division-36/Z-Jail"
  url "https://github.com/Division-36/Z-Jail/archive/refs/tags/v1.2.0.tar.gz"
  # Set from the signed release tarball at release time.
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"
  license "MIT"

  depends_on "make" => :build

  def install
    system "make"
    bin.install "z_jail"
    man1.install "man/z_jail.1"
  end

  test do
    assert_match "Z-Jail/1.2.0", shell_output("#{bin}/z_jail --version")
  end
end
