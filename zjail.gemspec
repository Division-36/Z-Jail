# frozen_string_literal: true

Gem::Specification.new do |spec|
  spec.name = "zjail"
  spec.version = File.read(File.expand_path("VERSION", __dir__)).strip
  spec.authors = ["Ziad Salah"]
  spec.email = ["zs.01117875692@gmail.com"]
  spec.summary = "Ruby interface for Z-Jail, a multi-layer Linux sandbox for native code"
  spec.description = "Runs native targets inside Z-Jail's seven-layer sandbox " \
                     "(namespaces, pivot_root, capability drop, seccomp-BPF) " \
                     "and returns the parsed audit result. The sandbox binary " \
                     "ships inside the gem for Linux x86_64."
  spec.homepage = "https://github.com/Division-36/Z-Jail"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.0"
  spec.platform = Gem::Platform.new(%w[x86_64 linux gnu])
  spec.files = %w[lib/zjail.rb lib/zjail/z_jail exe/zjail README.md LICENSE VERSION]
  spec.bindir = "exe"
  spec.executables = ["zjail"]
end
