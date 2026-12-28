#compdef forgo-auth
# Zsh completion for forgo-auth
# Place this file in a directory listed in $fpath, or source it directly.

_forgo_auth_clients() {
    local -a subcmds
    subcmds=(
        'list:List all clients'
        'get:Get a client by ID'
        'add:Add a new client'
        'delete:Delete a client by ID'
    )
    _describe -t subcmds 'clients subcommand' subcmds
}

_forgo_auth_domains() {
    local -a subcmds
    subcmds=(
        'list:List all domains'
        'get:Get a domain by ID'
        'add:Add a new domain'
        'delete:Delete a domain by ID'
    )
    _describe -t subcmds 'domains subcommand' subcmds
}

_forgo_auth_scopes() {
    local -a subcmds
    subcmds=(
        'list:List scopes in a domain'
        'add:Add a new scope'
        'delete:Delete a scope by name'
    )
    _describe -t subcmds 'scopes subcommand' subcmds
}

_forgo_auth_roles() {
    local -a subcmds
    subcmds=(
        'list:List roles in a domain'
        'add:Add a new role'
        'delete:Delete a role by name'
    )
    _describe -t subcmds 'roles subcommand' subcmds
}

_forgo_auth() {
    local context state state_descr line
    typeset -A opt_args

    _arguments -C \
        '--server[Server URL]:url: ' \
        '--token[Admin bearer token]:token: ' \
        '--no-color[Disable colored output]' \
        '(-h --help)'{-h,--help}'[Show help]' \
        '(-v --version)'{-v,--version}'[Show version]' \
        '1:command:->cmd' \
        '*::arg:->args'

    case $state in
        cmd)
            local -a commands
            commands=(
                'health:Check server health'
                'ready:Check server readiness'
                'config:Server configuration'
                'clients:Manage OAuth clients'
                'domains:Manage domains'
                'scopes:Manage scopes (domain-scoped)'
                'roles:Manage roles (domain-scoped)'
                'token:Decode and inspect JWT'
                'device:Device authorization flow'
            )
            _describe -t commands 'forgo-auth command' commands
            ;;
        args)
            case ${line[1]} in
                clients)
                    local curcontext="$curcontext"
                    _arguments -C \
                        '1:subcommand:_forgo_auth_clients' \
                        '*::subarg:->clients_sub'
                    case $state in
                        clients_sub)
                            case ${line[1]} in
                                get)
                                    _arguments '1:client_id: '
                                    ;;
                                delete)
                                    _arguments '1:client_id: '
                                    ;;
                                add)
                                    _arguments \
                                        '--id[Client ID]:id: ' \
                                        '--secret[Client secret]:secret: ' \
                                        '--redirect[Redirect URI]:uri: ' \
                                        '--domain[Domain ID]:domain: '
                                    ;;
                            esac
                            ;;
                    esac
                    ;;
                domains)
                    local curcontext="$curcontext"
                    _arguments -C \
                        '1:subcommand:_forgo_auth_domains' \
                        '*::subarg:->domains_sub'
                    case $state in
                        domains_sub)
                            case ${line[1]} in
                                get)
                                    _arguments '1:domain_id: '
                                    ;;
                                delete)
                                    _arguments '1:domain_id: '
                                    ;;
                                add)
                                    _arguments \
                                        '--id[Domain ID]:id: ' \
                                        '--name[Display name]:name: ' \
                                        '--audience[Audience URL]:url: '
                                    ;;
                            esac
                            ;;
                    esac
                    ;;
                scopes)
                    local curcontext="$curcontext"
                    _arguments -C \
                        '1:subcommand:_forgo_auth_scopes' \
                        '*::subarg:->scopes_sub'
                    case $state in
                        scopes_sub)
                            case ${line[1]} in
                                list)
                                    _arguments \
                                        '--domain[Domain ID]:domain: '
                                    ;;
                                delete)
                                    _arguments \
                                        '1:name: ' \
                                        '--domain[Domain ID]:domain: '
                                    ;;
                                add)
                                    _arguments \
                                        '--name[Scope name]:name: ' \
                                        '--desc[Scope description]:description: ' \
                                        '--domain[Domain ID]:domain: '
                                    ;;
                            esac
                            ;;
                    esac
                    ;;
                roles)
                    local curcontext="$curcontext"
                    _arguments -C \
                        '1:subcommand:_forgo_auth_roles' \
                        '*::subarg:->roles_sub'
                    case $state in
                        roles_sub)
                            case ${line[1]} in
                                list)
                                    _arguments \
                                        '--domain[Domain ID]:domain: '
                                    ;;
                                delete)
                                    _arguments \
                                        '1:name: ' \
                                        '--domain[Domain ID]:domain: '
                                    ;;
                                add)
                                    _arguments \
                                        '--name[Role name]:name: ' \
                                        '--scopes[Space-separated scopes]:scopes: ' \
                                        '--domain[Domain ID]:domain: '
                                    ;;
                            esac
                            ;;
                    esac
                    ;;
                config)
                    local -a config_cmds
                    config_cmds=('reload:Reload server configuration')
                    _describe -t config_cmds 'config subcommand' config_cmds
                    ;;
                token)
                    _arguments '1:jwt:_files'
                    ;;
                device)
                    _arguments \
                        '--client[Client ID]:client: ' \
                        '--scope[Scope]:scope: '
                    ;;
                health|ready)
                    # No further arguments
                    ;;
            esac
            ;;
    esac
}

_forgo_auth "$@"
