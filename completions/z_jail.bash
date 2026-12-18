_z_jail() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    local prev="${COMP_WORDS[COMP_CWORD-1]}"
    case "$prev" in
        --root) COMPREPLY=($(compgen -d -- "$cur")) ;;
        *) COMPREPLY=($(compgen -W "--root= --root --seccomp-enforce --dynamic --profile= --profile --timeout-sec= --timeout-sec --as-mb= --as-mb --self-hash= --self-hash --audit-anchor= --audit-anchor --quiet --no-audit --verbose --version --help" -- "$cur")) ;;
    esac
}
complete -F _z_jail z_jail
