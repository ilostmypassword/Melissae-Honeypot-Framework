FROM ubuntu:24.04 AS sshd

ENV DEBIAN_FRONTEND=noninteractive DEB_BUILD_PROFILES="noudeb pkg.openssh.nognome" DEB_BUILD_OPTIONS=nocheck
WORKDIR /usr/src

RUN sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/ubuntu.sources && \
    apt-get update && \
    apt-get install -y --no-install-recommends dpkg-dev && \
    apt-get build-dep -y --no-install-recommends openssh && \
    apt-get source openssh && \
    mv openssh-*/ openssh

COPY modules/logins/attempt.h modules/logins/openssh.patch openssh/
RUN cd openssh && \
    patch -p1 < openssh.patch && \
    dh_autoreconf && \
    debian/rules override_dh_auto_configure-arch && \
    make -C debian/build-deb -j"$(nproc)" sshd && \
    install -s -m 0755 debian/build-deb/sshd /sshd

FROM ubuntu:24.04

RUN apt-get update && \
    apt-get install -y openssh-server rsyslog bash && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p /var/run/sshd

RUN userdel -r ubuntu 2>/dev/null || true

RUN sed -i 's/PermitRootLogin prohibit-password/PermitRootLogin no/' /etc/ssh/sshd_config && \
    sed -i 's/#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config && \
    echo "PermitRootLogin no" >> /etc/ssh/sshd_config && \
    echo "Port 22" >> /etc/ssh/sshd_config && \
    echo "UseDNS no" >> /etc/ssh/sshd_config

# The default (10:30:100) drops connections at random as soon as ten are open,
# which loses attempts of a brute force and lets one client keep the others out
RUN printf 'MaxStartups 60:30:100\nPerSourceMaxStartups 40\nLoginGraceTime 60\n' >> /etc/ssh/sshd_config

# High-precision ISO timestamps: the sensor parser dedupes on the timestamp, so
# second-precision traditional syslog format collapses brute-force bursts into
# a single event
RUN sed -i '/imklog/s/^/#/' /etc/rsyslog.conf && \
    sed -i '/^\$ActionFileDefaultTemplate/s/^/#/' /etc/rsyslog.conf && \
    sed -i 's/^\$RepeatedMsgReduction.*/$RepeatedMsgReduction off/' /etc/rsyslog.conf && \
    sed -i 's/^module(load="imuxsock").*/module(load="imuxsock" SysSock.Annotate="on" SysSock.ParseTrusted="on")/' /etc/rsyslog.conf && \
    grep -q 'SysSock.ParseTrusted="on"' /etc/rsyslog.conf && \
    grep -q '^$RepeatedMsgReduction off' /etc/rsyslog.conf

# scp and sftp run no command: their server records the transfers
RUN sed -i 's#^Subsystem.*sftp.*#Subsystem sftp /usr/lib/openssh/sftp-server -f AUTHPRIV -l INFO#' /etc/ssh/sshd_config && \
    grep -q '^Subsystem sftp .* -l INFO$' /etc/ssh/sshd_config

COPY modules/shell/rsyslog-audit.conf /etc/rsyslog.d/10-audit.conf
COPY modules/shell/bash-audit.sh /tmp/bash-audit.sh
RUN sed -i 's/__AUTH_LOG__/sshd.log/' /etc/rsyslog.d/10-audit.conf && \
    cat /tmp/bash-audit.sh /etc/bash.bashrc > /tmp/bashrc && cat /tmp/bashrc > /etc/bash.bashrc && \
    rm -f /tmp/bash-audit.sh /tmp/bashrc && ln -sf bash /bin/sh && \
    echo '[ -z "${BASH_VERSION-}" ] || [ -n "${PS1-}" ] || . /etc/bash.bashrc' >> /etc/profile && \
    rsyslogd -N1 -f /etc/rsyslog.conf

COPY --from=sshd /sshd /usr/sbin/sshd
COPY modules/shell/prepare-host.sh /usr/local/sbin/prepare-host
COPY modules/ssh/start-services.sh /usr/local/sbin/start-services
RUN chmod 0700 /usr/local/sbin/prepare-host /usr/local/sbin/start-services

EXPOSE 22

CMD ["/usr/local/sbin/start-services"]
