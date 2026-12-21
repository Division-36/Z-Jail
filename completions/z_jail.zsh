#compdef z_jail
_arguments \
  '--root=[sandbox root filesystem]:directory:_files -/' \
  '--seccomp-enforce[enable seccomp-BPF]' \
  '--dynamic[dynamic-v1 profile for dynamically linked targets]' \
  '--profile=[select profile from target PT_INTERP]:auto:(auto)' \
  '--timeout-sec=[CPU time limit in seconds]:seconds:' \
  '--as-mb=[address-space limit in MiB]:megabytes:' \
  '--self-hash=[verify binary integrity]:hash:' \
  '--audit-anchor=[external anchor command for the audit chain tip]:command:_command_names -e' \
  '--quiet[suppress audit output]' \
  '--no-audit[disable audit file creation]' \
  '--verbose[enable debug logging]' \
  '--version[show build ID]' \
  '--help[show usage]'
