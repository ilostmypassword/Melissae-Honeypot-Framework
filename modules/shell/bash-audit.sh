
# shellcheck shell=bash
if [[ $- == *i* ]] && [ -z "${__audit_from+x}" ]; then
    __audit_from=${SSH_CLIENT%% *}
    [ -n "$__audit_from" ] || __audit_from=$(LC_ALL=C who -m 2>/dev/null | sed -n 's/.*(\(.*\)).*/\1/p')
    __audit_user=$(id -un 2>/dev/null)
    __audit_last=
    __audit_cmd() {
        local entry num cmd
        HISTCONTROL=; HISTIGNORE=
        entry=$(HISTTIMEFORMAT='' builtin history 1)
        if [[ $entry =~ ^\ *([0-9]+)\*?\ +(.*)$ ]]; then
            num=${BASH_REMATCH[1]}; cmd=${BASH_REMATCH[2]}
        else
            num=0; cmd=
        fi
        if [ -z "$__audit_last" ]; then __audit_last=$num; return; fi
        [ "$num" != "$__audit_last" ] || return
        __audit_last=$num
        cmd=${cmd//$'\n'/ }; cmd=${cmd//$'\r'/ }
        [ -n "$cmd" ] && logger -p local6.info -t bash -- "${__audit_from:-unknown} | ${__audit_user:-unknown} | $cmd"
    }
    PROMPT_COMMAND="__audit_cmd${PROMPT_COMMAND:+; $PROMPT_COMMAND}"
fi
