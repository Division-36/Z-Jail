# frozen_string_literal: true

require "json"
require "open3"
require "pathname"

# Ruby interface for Z-Jail. The sandbox binary ships inside the gem
# (lib/zjail/z_jail on Linux x86_64); Zjail.run executes a target inside
# the sandbox and returns a Result parsed from the audit record.
module Zjail
  VERSION = "1.2.0"

  Result = Struct.new(:exit_code, :verdict, :duration_ns, :fingerprint,
                      :stdout, :stderr, keyword_init: true)

  class << self
    def binary_path
      env = ENV["ZJAIL_BINARY"]
      return env if env && !env.empty?

      bundled = File.expand_path("zjail/z_jail", __dir__)
      return bundled if File.executable?(bundled)

      found = ENV.fetch("PATH", "").split(File::PATH_SEPARATOR)
                  .map { |d| File.join(d, "z_jail") }
                  .find { |p| File.executable?(p) }
      return found if found

      raise Errno::ENOENT, "z_jail binary not found (expected lib/zjail/z_jail in the gem or z_jail on PATH)"
    end

    def run(root, argv, dynamic: false, seccomp: false, profile_auto: false,
            timeout_sec: nil, as_mb: nil, self_hash: nil, audit_anchor: nil,
            quiet: false, no_audit: false, env: nil, chdir: nil)
      cmd = [binary_path, "--root=#{root}"]
      if dynamic
        cmd << "--dynamic"
      elsif profile_auto
        cmd << "--profile=auto"
      elsif seccomp
        cmd << "--seccomp-enforce"
      end
      cmd << "--timeout-sec=#{timeout_sec}" if timeout_sec
      cmd << "--as-mb=#{as_mb}" if as_mb
      cmd << "--self-hash=#{self_hash}" if self_hash
      cmd << "--audit-anchor=#{audit_anchor}" if audit_anchor
      cmd << "--quiet" if quiet
      cmd << "--no-audit" if no_audit
      cmd << "--"
      cmd.concat(argv.map(&:to_s))

      run_env = {}
      (env || {}).each { |k, v| run_env[k.to_s] = v.to_s }
      stdout, stderr, status = Open3.capture3(run_env, *cmd, chdir: chdir || Dir.pwd)

      verdict = duration_ns = fingerprint = nil
      unless no_audit || argv.nil? || argv.empty?
        audit_path = Pathname.new(chdir || Dir.pwd) +
                     "build/audits/#{File.basename(argv[0].to_s)}.audit.json"
        begin
          rec = JSON.parse(audit_path.read.lines.last.to_s)
          verdict = rec["verdict"]
          duration_ns = rec["duration_ns"]
          fingerprint = rec["content_fingerprint"]
        rescue StandardError
          # No readable record (e.g. refused pre-launch): fields stay nil.
        end
      end

      Result.new(exit_code: status.exitstatus, verdict: verdict,
                 duration_ns: duration_ns, fingerprint: fingerprint,
                 stdout: stdout, stderr: stderr)
    end
  end
end
