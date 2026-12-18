complete -c z_jail -l root -d 'Sandbox root filesystem' -r
complete -c z_jail -l seccomp-enforce -d 'Enable seccomp-BPF'
complete -c z_jail -l dynamic -d 'Dynamic profile for dynamically linked targets'
complete -c z_jail -l profile -d 'Select profile from target (auto)' -r
complete -c z_jail -l timeout-sec -d 'CPU time limit in seconds' -r
complete -c z_jail -l as-mb -d 'Address-space limit in MiB' -r
complete -c z_jail -l self-hash -d 'Verify binary integrity'
complete -c z_jail -l audit-anchor -d 'External anchor command for the audit chain tip' -r
complete -c z_jail -l quiet -d 'Suppress audit output'
complete -c z_jail -l no-audit -d 'Disable audit file creation'
complete -c z_jail -l verbose -d 'Enable debug logging'
complete -c z_jail -l version -d 'Show version'
complete -c z_jail -l help -d 'Show usage'
