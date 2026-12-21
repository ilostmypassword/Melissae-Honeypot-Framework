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
    sed -i 's/^module(load="imuxsock").*/module(load="imuxsock" SysSock.Annotate="on" SysSock.ParseTrusted="on")/' /etc/rsyslog.conf && \
    grep -q 'SysSock.ParseTrusted="on"' /etc/rsyslog.conf

RUN sed -i '/pam_loginuid\|pam_securetty\|pam_lastlog/s/^/#/' /etc/pam.d/login && \
    echo 'session    optional   pam_warn.so' >> /etc/pam.d/login && \
    sed -i '/^#\?\s*LOG_OK_LOGINS/d' /etc/login.defs && \
    echo 'LOG_OK_LOGINS yes' >> /etc/login.defs && \
    sed -i 's/^hosts:.*/hosts:          files/' /etc/nsswitch.conf

COPY modules/shell/rsyslog-audit.conf /etc/rsyslog.d/10-audit.conf
COPY modules/shell/bash-audit.sh /tmp/bash-audit.sh
RUN sed -i 's/__AUTH_LOG__/auth.log/' /etc/rsyslog.d/10-audit.conf && \
    cat /tmp/bash-audit.sh >> /etc/bash.bashrc && rm -f /tmp/bash-audit.sh && \
    rsyslogd -N1 -f /etc/rsyslog.conf

RUN echo 'telnet stream tcp nowait root /usr/sbin/tcpd /usr/sbin/telnetd' >> /etc/inetd.conf

COPY modules/shell/prepare-host.sh /usr/local/sbin/prepare-host
COPY modules/telnet/startup.sh /usr/local/sbin/startup
RUN chmod 0700 /usr/local/sbin/prepare-host /usr/local/sbin/startup

EXPOSE 23

ENTRYPOINT ["/usr/local/sbin/startup"]
