FROM ubuntu:24.04 AS telnetd

ENV DEBIAN_FRONTEND=noninteractive DEB_BUILD_PROFILES=nocheck DEB_BUILD_OPTIONS=nocheck
WORKDIR /usr/src

RUN sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/ubuntu.sources && \
    apt-get update && \
    apt-get install -y --no-install-recommends dpkg-dev && \
    apt-get build-dep -y --no-install-recommends inetutils && \
    apt-get source inetutils && \
    mv inetutils-*/ inetutils

COPY modules/logins/telnetd.patch inetutils/
RUN cd inetutils && \
    patch -p1 < telnetd.patch && \
    dh_autoreconf && \
    debian/rules override_dh_auto_configure && \
    make -j"$(nproc)" -C lib && \
    make -j"$(nproc)" -C libinetutils && \
    make -j"$(nproc)" -C libtelnet && \
    make -j"$(nproc)" -C telnetd && \
    install -s -m 0755 telnetd/telnetd /telnetd

COPY modules/logins/attempt.h modules/logins/pam_audit.c /src/
RUN gcc -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIC -shared -s \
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

COPY modules/shell/rsyslog-audit.conf /etc/rsyslog.d/10-audit.conf
COPY modules/shell/bash-audit.sh /tmp/bash-audit.sh
RUN sed -i 's/__AUTH_LOG__/auth.log/' /etc/rsyslog.d/10-audit.conf && \
    cat /tmp/bash-audit.sh /etc/bash.bashrc > /tmp/bashrc && cat /tmp/bashrc > /etc/bash.bashrc && \
    rm -f /tmp/bash-audit.sh /tmp/bashrc && ln -sf bash /bin/sh && \
    rsyslogd -N1 -f /etc/rsyslog.conf

RUN echo 'telnet stream tcp nowait root /usr/sbin/tcpd /usr/sbin/telnetd' >> /etc/inetd.conf

COPY --from=telnetd /telnetd /usr/sbin/telnetd
COPY --from=telnetd /pam_audit.so /tmp/pam_audit.so
RUN install -m 0644 /tmp/pam_audit.so "$(dirname "$(find /usr/lib -name pam_unix.so)")/" && rm -f /tmp/pam_audit.so
COPY modules/shell/prepare-host.sh /usr/local/sbin/prepare-host
COPY modules/telnet/startup.sh /usr/local/sbin/startup
RUN chmod 0700 /usr/local/sbin/prepare-host /usr/local/sbin/startup

EXPOSE 23

ENTRYPOINT ["/usr/local/sbin/startup"]
