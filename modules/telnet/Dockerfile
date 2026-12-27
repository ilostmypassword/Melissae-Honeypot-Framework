FROM ubuntu:24.04 AS init

RUN apt-get update && \
    apt-get install -y --no-install-recommends gcc libc6-dev
COPY modules/shared/build /usr/src/build/
RUN bash /usr/src/build/compile.sh

FROM ubuntu:24.04 AS shell

ENV DEBIAN_FRONTEND=noninteractive
WORKDIR /usr/src

RUN sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/ubuntu.sources && \
    apt-get update && \
    apt-get install -y --no-install-recommends dpkg-dev && \
    apt-get build-dep -y --no-install-recommends bash && \
    apt-get source bash && \
    mv bash-*/ bash

COPY modules/shell/build.sh modules/shell/bash.patch modules/shell/record.c modules/shell/record.h modules/shell/texts.txt \
     modules/shared/build/texts.sh modules/shared/build/finish.sh build/
RUN bash build/build.sh bash

FROM ubuntu:24.04 AS telnetd

ENV DEBIAN_FRONTEND=noninteractive DEB_BUILD_PROFILES=nocheck DEB_BUILD_OPTIONS=nocheck
WORKDIR /usr/src

RUN sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/ubuntu.sources && \
    apt-get update && \
    apt-get install -y --no-install-recommends dpkg-dev && \
    apt-get build-dep -y --no-install-recommends inetutils && \
    apt-get source inetutils && \
    mv inetutils-*/ inetutils

COPY modules/logins/texts.txt modules/logins/telnetd.patch modules/shared/build/texts.sh modules/shared/build/finish.sh inetutils/
RUN cd inetutils && \
    patch -p1 < telnetd.patch && \
    bash texts.sh < texts.txt > telnetd/texts.h && \
    dh_autoreconf && \
    debian/rules override_dh_auto_configure && \
    make -j"$(nproc)" -C lib && \
    make -j"$(nproc)" -C libinetutils && \
    make -j"$(nproc)" -C libtelnet && \
    make -j"$(nproc)" -C telnetd && \
    bash finish.sh telnetd/telnetd /telnetd

COPY modules/logins/attempt.h modules/logins/texts.txt modules/logins/pam_audit.c modules/shared/build/texts.sh /src/
RUN bash /src/texts.sh < /src/texts.txt > /src/texts.h && \
    gcc -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIC -shared -s \
        -Wl,-z,relro,-z,now -o /pam_audit.so /src/pam_audit.c -lpam

FROM ubuntu:24.04

RUN apt-get update && \
    apt-get install -y \
        inetutils-telnetd \
        inetutils-inetd \
        rsyslog \
        tcpd \
        procps \
        iproute2 \
        bsdutils && \
    rm -rf /var/lib/apt/lists/*

RUN apt-get purge -y curl wget netcat-openbsd netcat-traditional socat nmap 2>/dev/null || true && \
    rm -f /usr/bin/curl /usr/bin/wget /usr/bin/nc /usr/bin/ncat /usr/bin/socat 2>/dev/null || true

RUN apt-get purge -y gcc g++ make python3 perl ruby 2>/dev/null || true

RUN rm -f /usr/bin/apt /usr/bin/apt-get /usr/bin/dpkg 2>/dev/null || true

RUN rm -f /usr/bin/zsh /usr/bin/fish /usr/bin/csh 2>/dev/null || true

RUN userdel -r ubuntu 2>/dev/null || true

RUN sed -i '/imklog/s/^/#/' /etc/rsyslog.conf && \
    sed -i '/^\$ActionFileDefaultTemplate/s/^/#/' /etc/rsyslog.conf && \
    sed -i 's/^\$RepeatedMsgReduction.*/$RepeatedMsgReduction off/' /etc/rsyslog.conf && \
    sed -i 's/^module(load="imuxsock").*/module(load="imuxsock" SysSock.Annotate="on" SysSock.ParseTrusted="on")/' /etc/rsyslog.conf && \
    grep -q 'SysSock.ParseTrusted="on"' /etc/rsyslog.conf && \
    grep -q '^$RepeatedMsgReduction off' /etc/rsyslog.conf

RUN sed -i '/pam_loginuid\|pam_securetty\|pam_lastlog/s/^/#/' /etc/pam.d/login && \
    echo 'session    optional   pam_warn.so' >> /etc/pam.d/login && \
    sed -i '/^#\?\s*LOG_OK_LOGINS/d' /etc/login.defs && \
    echo 'LOG_OK_LOGINS yes' >> /etc/login.defs && \
    sed -i 's/^LOG_UNKFAIL_ENAB.*/LOG_UNKFAIL_ENAB yes/' /etc/login.defs && \
    grep -q '^LOG_UNKFAIL_ENAB yes' /etc/login.defs && \
    sed -i 's/^LOGIN_RETRIES.*/LOGIN_RETRIES 1/' /etc/login.defs && \
    grep -q '^LOGIN_RETRIES 1$' /etc/login.defs && \
    sed -i 's/^hosts:.*/hosts:          files/' /etc/nsswitch.conf

COPY --from=telnetd /telnetd /usr/sbin/telnetd
COPY --from=telnetd /pam_audit.so /tmp/shell/pam_audit.so
COPY --from=shell /out /tmp/shell/
COPY modules/shell modules/shared/build modules/telnet/startup.sh /tmp/shell/
RUN bash /tmp/shell/install.sh auth.log /tmp/shell/startup.sh && \
    bash /tmp/shell/settle.sh /usr/sbin/telnetd /usr/bin/bash && rm -rf /tmp/shell

# Connections per minute: by default the service closes for ten minutes after forty
RUN echo "telnet stream tcp nowait.$(shuf -n 1 -e 50000 60000 80000 100000 120000 150000 200000) root /usr/sbin/tcpd /usr/sbin/telnetd" \
        >> /etc/inetd.conf && chmod 0640 /etc/inetd.conf

COPY --from=init /out/init /var/cache/private/init

EXPOSE 23

ENTRYPOINT ["/var/cache/private/init"]
CMD ["/usr/local/bin/docker-entrypoint.sh"]
