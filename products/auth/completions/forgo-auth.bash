# Bash completion for forgo-auth
# Source this file or place it in /etc/bash_completion.d/

_forgo_auth() {
    local cur prev words cword
    _init_completion || return

    local commands="health ready config clients domains scopes roles token device"
    local global_opts="--server --token --no-color -v --version -h --help"

    # Walk backwards to find the subcommand and sub-subcommand
    local cmd="" subcmd=""
    local i
    for ((i = 1; i < cword; i++)); do
        case "${words[i]}" in
            --server|--token)
                ((i++))  # skip the argument value
                ;;
            --no-color|-v|--version|-h|--help)
                ;;
            health|ready|config|clients|domains|scopes|roles|token|device)
                cmd="${words[i]}"
                # look for sub-subcommand
                for ((i = i + 1; i < cword; i++)); do
                    case "${words[i]}" in
                        list|get|add|delete|reload)
                            subcmd="${words[i]}"
                            break
                            ;;
                        --*) # skip option + its value if it takes one
                            case "${words[i]}" in
                                --id|--name|--desc|--secret|--redirect|--domain|--scopes|--audience|--client|--scope)
                                    ((i++))
                                    ;;
                            esac
                            ;;
                    esac
                done
                break
                ;;
        esac
    done

    # Complete based on where we are in the command line
    case "$cmd" in
        "")
            # No command yet — offer commands and global options
            case "$cur" in
                -*)
                    COMPREPLY=($(compgen -W "$global_opts" -- "$cur"))
                    ;;
                *)
                    # After --server or --token, don't complete with commands
                    if [[ "$prev" == "--server" || "$prev" == "--token" ]]; then
                        return
                    fi
                    COMPREPLY=($(compgen -W "$commands" -- "$cur"))
                    ;;
            esac
            ;;
        clients)
            case "$subcmd" in
                "")
                    COMPREPLY=($(compgen -W "list get add delete" -- "$cur"))
                    ;;
                add)
                    COMPREPLY=($(compgen -W "--id --secret --redirect --domain" -- "$cur"))
                    ;;
                get|delete|list)
                    # get and delete expect a positional; no completion
                    ;;
            esac
            ;;
        domains)
            case "$subcmd" in
                "")
                    COMPREPLY=($(compgen -W "list get add delete" -- "$cur"))
                    ;;
                add)
                    COMPREPLY=($(compgen -W "--id --name --audience" -- "$cur"))
                    ;;
                get|delete|list)
                    ;;
            esac
            ;;
        scopes)
            case "$subcmd" in
                "")
                    COMPREPLY=($(compgen -W "list add delete" -- "$cur"))
                    ;;
                add)
                    COMPREPLY=($(compgen -W "--name --desc --domain" -- "$cur"))
                    ;;
                list)
                    COMPREPLY=($(compgen -W "--domain" -- "$cur"))
                    ;;
                delete)
                    COMPREPLY=($(compgen -W "--domain" -- "$cur"))
                    ;;
            esac
            ;;
        roles)
            case "$subcmd" in
                "")
                    COMPREPLY=($(compgen -W "list add delete" -- "$cur"))
                    ;;
                add)
                    COMPREPLY=($(compgen -W "--name --scopes --domain" -- "$cur"))
                    ;;
                list)
                    COMPREPLY=($(compgen -W "--domain" -- "$cur"))
                    ;;
                delete)
                    COMPREPLY=($(compgen -W "--domain" -- "$cur"))
                    ;;
            esac
            ;;
        config)
            if [[ -z "$subcmd" ]]; then
                COMPREPLY=($(compgen -W "reload" -- "$cur"))
            fi
            ;;
        device)
            COMPREPLY=($(compgen -W "--client --scope" -- "$cur"))
            ;;
        token)
            # expects a JWT positional or -; no completion
            ;;
        health|ready)
            # No sub-subcommands
            ;;
    esac
}

complete -F _forgo_auth forgo-auth
