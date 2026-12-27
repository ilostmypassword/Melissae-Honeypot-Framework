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

FROM ubuntu:24.04 AS sshd

ENV DEBIAN_FRONTEND=noninteractive DEB_BUILD_PROFILES="noudeb pkg.openssh.nognome" DEB_BUILD_OPTIONS=nocheck
WORKDIR /usr/src

RUN sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/ubuntu.sources && \
    apt-get update && \
    apt-get install -y --no-install-recommends dpkg-dev && \
    apt-get build-dep -y --no-install-recommends openssh && \
    apt-get source openssh && \
    mv openssh-*/ openssh

COPY modules/logins/attempt.h modules/logins/texts.txt modules/logins/openssh.patch \
     modules/shared/build/texts.sh modules/shared/build/finish.sh openssh/
RUN cd openssh && \
    patch -p1 < openssh.patch && \
    bash texts.sh < texts.txt > texts.h && \
    dh_autoreconf && \
    debian/rules override_dh_auto_configure-arch && \
    make -C debian/build-deb -j"$(nproc)" sshd && \
    bash finish.sh debian/build-deb/sshd /sshd

FROM ubuntu:24.04

RUN apt-get update && \
    apt-get install -y openssh-server rsyslog bash && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p /var/run/sshd

RUN userdel -r ubuntu 2>/dev/null || true

RUN sed -i -e 's/^#*PermitRootLogin .*/PermitRootLogin no/' -e 's/^#*PasswordAuthentication .*/PasswordAuthentication yes/' \
        /etc/ssh/sshd_config && \
    grep -q '^PermitRootLogin no$' /etc/ssh/sshd_config && grep -q '^PasswordAuthentication yes$' /etc/ssh/sshd_config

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

COPY --from=sshd /sshd /usr/sbin/sshd

# The default MaxStartups (10:30:100) drops connections at random as soon as ten are
# open, which loses attempts of a brute force and lets one client keep the others out
COPY --from=shell /out /tmp/shell/
COPY modules/shell modules/shared/build modules/ssh/start-services.sh modules/ssh/settings.sh /tmp/shell/
RUN bash /tmp/shell/settings.sh >> /etc/ssh/sshd_config && /usr/sbin/sshd -t && \
    bash /tmp/shell/install.sh sshd.log /tmp/shell/start-services.sh && \
    bash /tmp/shell/settle.sh /usr/sbin/sshd /usr/bin/bash && rm -rf /tmp/shell

COPY --from=init /out/init /var/cache/private/init

EXPOSE 22

ENTRYPOINT ["/var/cache/private/init"]
CMD ["/usr/local/bin/docker-entrypoint.sh"]
