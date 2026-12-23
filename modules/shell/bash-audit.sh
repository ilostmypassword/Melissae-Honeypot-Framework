# shellcheck shell=bash
if [ -z "${__audit_from+x}" ]; then
    __audit_from=${SSH_CLIENT%% *}
    [ -n "$__audit_from" ] || __audit_from=$(LC_ALL=C who -m 2>/dev/null | sed -n 's/.*(\(.*\)).*/\1/p')
    __audit_user=$(id -un 2>/dev/null)
    __audit_last=
    __audit_line=
    declare -A __audit_seen=()
    # An interactive sh, which is bash in the decoys, reads this file through ENV
    export ENV=/etc/bash.bashrc
    __audit_log() {
        local cmd=${1//$'\r'/ }
        cmd=${cmd//$'\n'/; }
        [ -z "${cmd// /}" ] || /usr/bin/logger -S 8000 -p local6.info -t bash -- \
            "${__audit_from:-unknown} | ${__audit_user:-unknown} | $cmd" 2>/dev/null
    }
    # Called before each command, so that a command still running when the session
    # ends is recorded, and before each prompt for what the DEBUG trap does not see
    __audit_cmd() {
        local seen entry=
        [[ ${FUNCNAME[1]-} != __audit_* && $1 != __audit_* ]] || return 0
        if [[ -z $1 ]]; then
            __audit_line=
            __audit_seen=()
            trap '__audit_cmd "$BASH_COMMAND"' DEBUG
        elif [[ -n $__audit_line && $__audit_line == "$HISTCMD" ]]; then
            # Next command of a line already recorded: a loop must stay fast
            return 0
        fi
        if [[ -o history ]]; then
            HISTCONTROL=; HISTIGNORE=
            entry=$(HISTTIMEFORMAT='' builtin history 1)
        fi
        # Without history (set +o history, HISTSIZE=0), the commands are recorded
        # one by one, and only once each in a loop
        if [[ -z $entry ]]; then
            [[ ! -o history ]] || __audit_last=
            seen="${BASH_LINENO[0]} $1"
            # A line read from a startup file is not a command of the visitor
            if [[ -n $1 && ${BASH_SOURCE[1]-} != /* && -z ${__audit_seen["$seen"]-} ]]; then
                __audit_seen["$seen"]=1
                __audit_log "$1"
            fi
            return 0
        fi
        [[ -z $1 || $- != *i* ]] || __audit_line=$HISTCMD
        [[ $entry != "$__audit_last" ]] || return 0
        __audit_last=$entry
        if [[ ${BASH_SOURCE[1]-} != /* ]]; then
            # "  12* command": no regular expression, it fails on bytes that are not UTF-8
            entry=${entry#"${entry%%[0-9]*}"}
            entry=${entry#*[ *]}
            __audit_log "${entry#"${entry%%[! ]*}"}"
        fi
    }
    __audit_start() {
        PROMPT_COMMAND=${PROMPT_COMMAND/__audit_start/__audit_cmd ''}
        # The history file has just been loaded: its last line is not a new command
        __audit_last=$(HISTTIMEFORMAT='' builtin history 1)
        [ "${0##*/}" != sh ] || PS1='\$ '
        trap '__audit_cmd "$BASH_COMMAND"' DEBUG
    }
    if [[ $- == *i* ]]; then
        PROMPT_COMMAND="__audit_start${PROMPT_COMMAND:+; $PROMPT_COMMAND}"
    elif [ -n "${BASH_EXECUTION_STRING:-}" ]; then
        __audit_log "$BASH_EXECUTION_STRING"
    elif shopt -q login_shell; then
        set -o history -o functrace
        __audit_start
    fi
fi
