FROM debian:bookworm-slim AS vsftpd

ENV DEBIAN_FRONTEND=noninteractive
WORKDIR /usr/src

RUN sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources && \
    apt-get update && \
    apt-get install -y --no-install-recommends dpkg-dev && \
    apt-get build-dep -y --no-install-recommends vsftpd && \
    apt-get source vsftpd && \
    mv vsftpd-*/ vsftpd

COPY modules/logins/attempt.h modules/logins/texts.txt modules/logins/vsftpd.patch \
     modules/shared/build/texts.sh modules/shared/build/finish.sh vsftpd/
RUN cd vsftpd && \
    patch -p1 < vsftpd.patch && \
    bash texts.sh < texts.txt > texts.h && \
    debian/rules override_dh_auto_build && \
    bash finish.sh vsftpd /vsftpd

FROM debian:bookworm-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends vsftpd tini && \
    rm -rf /var/lib/apt/lists/*

RUN echo "/bin/false" >> /etc/shells

# Explicit PAM config — avoids @include common-auth chain issues in slim images
RUN printf 'auth required pam_unix.so\naccount required pam_unix.so\nsession required pam_unix.so\n' \
    > /etc/pam.d/vsftpd

RUN mkdir -p /var/run/vsftpd/empty

COPY --from=vsftpd /vsftpd /usr/sbin/vsftpd
COPY modules/ftp/conf/vsftpd.conf /etc/vsftpd.conf
COPY modules/ftp/start-ftp.sh /usr/local/sbin/start-ftp
COPY modules/ftp/ftp-guard.sh /usr/local/sbin/ftp-guard
RUN chmod 0700 /usr/local/sbin/start-ftp /usr/local/sbin/ftp-guard

EXPOSE 21

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/usr/local/sbin/start-ftp"]
