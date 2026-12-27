#!/bin/bash
# Compiles what a decoy starts with. Each sensor builds its own images: the names and
# the sizes, which a visitor can see, are drawn here and differ from one to another
set -eu
sources=$(dirname "$0")

draw() { shuf -n 1 -e -- "$@"; }

mkdir -p /out/lib
gcc -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong -static -s -o /out/init "$sources/init.c"
head -c "$(shuf -i 1-80000 -n 1)" /dev/urandom >> /out/init
chmod 0700 /out/init

if [ "${1:-}" = library ]; then
    name=lib$(draw sock peer inet host port conn addr rt sys io ev mux link nss)$(draw aux core util map tab ext x io cfg wrap ops).so.$(draw 0 1 2 3)
    gcc -O2 -Wall -Wextra -Werror -shared -fPIC -s "-Wl,-soname,$name" -o "/out/lib/$name" "$sources/proxyproto.c"
    head -c "$(shuf -i 1-9000 -n 1)" /dev/urandom >> "/out/lib/$name"
fi
