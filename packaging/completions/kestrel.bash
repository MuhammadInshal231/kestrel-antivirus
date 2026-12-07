_kestrel_completions() {
    local cur prev cmds
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    cmds="scan status quarantine behavior protection allowlist logs update report doctor version"

    if [[ ${COMP_CWORD} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "${cmds}" -- "${cur}") )
        return 0
    fi

    case "${COMP_WORDS[1]}" in
        quarantine) COMPREPLY=( $(compgen -W "list inspect restore delete" -- "${cur}") ) ;;
        behavior) COMPREPLY=( $(compgen -W "status alerts canary mode" -- "${cur}") ) ;;
        protection) COMPREPLY=( $(compgen -W "on off" -- "${cur}") ) ;;
        logs) COMPREPLY=( $(compgen -W "verify ack" -- "${cur}") ) ;;
        update) COMPREPLY=( $(compgen -W "import rollback create" -- "${cur}") ) ;;
        report) COMPREPLY=( $(compgen -W "--format --output" -- "${cur}") ) ;;
    esac
}
complete -F _kestrel_completions kestrel
