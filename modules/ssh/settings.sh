#!/bin/bash
# The settings of the SSH server, which any account can read: drawn while the image
# is built, so they differ from one sensor to another
draw() { shuf -n 1 -e -- "$@"; }

open=$(draw 50 60 64 75 80 100)
{
    echo "UseDNS no"
    echo "MaxStartups $open:$(draw 20 25 30 40 50):$((open * $(draw 2 3)))"
    echo "PerSourceMaxStartups $(draw 30 35 40 45 48 50)"
    echo "LoginGraceTime $(draw 45 60 90 100 120)"
    [ "$(draw 1 2 3)" = 1 ] || echo "MaxAuthTries $(draw 4 5 6 6)"
    [ "$(draw 1 2 3)" = 1 ] || printf 'ClientAliveInterval %s\nClientAliveCountMax %s\n' "$(draw 60 120 180 240 300 600)" "$(draw 3 4 5)"
    [ "$(draw 1 2)" = 1 ] || echo "MaxSessions $(draw 10 15 20)"
    [ "$(draw 1 2)" = 1 ] || echo "PermitEmptyPasswords no"
    [ "$(draw 1 2)" = 1 ] || echo "Compression $(draw no delayed)"
} | shuf
