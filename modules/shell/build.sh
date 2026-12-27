#!/bin/bash
# Usage: build.sh <sources of bash>. The program, and the log channel that it was given, go to /out
set -eu
here=$(cd "$(dirname "$0")" && pwd)
channel=$(shuf -i 1-6 -n 1)
cd "$1"
patch -p1 < "$here/bash.patch"
cp "$here/record.c" "$here/record.h" .
# local1 to local6, at the 'info' level
sed "s/__PRIORITY__/$(((16 + channel) * 8 + 6))/" "$here/texts.txt" | bash "$here/texts.sh" > texts.h
debian/rules before-build bash-configure
make -C build-bash -j"$(nproc)" bash
bash "$here/finish.sh" build-bash/bash /out/bash
echo "local$channel" > /out/channel
