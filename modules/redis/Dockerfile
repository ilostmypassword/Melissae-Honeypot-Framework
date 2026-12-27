FROM ubuntu:24.04 AS library

RUN apt-get update && \
    apt-get install -y --no-install-recommends gcc libc6-dev
COPY modules/shared/build /usr/src/build/
RUN bash /usr/src/build/compile.sh library

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

# The server is linked to the library, rather than started with LD_PRELOAD that a
# visitor could read in its environment
COPY --from=library /out /tmp/out/
RUN apt-get update && \
    apt-get install -y --no-install-recommends redis-server patchelf && \
    install -m 0644 /tmp/out/lib/* "/usr/lib/$(uname -m)-linux-gnu/" && ldconfig && \
    touch -r "/usr/lib/$(uname -m)-linux-gnu/libc.so.6" "/usr/lib/$(uname -m)-linux-gnu/$(ls /tmp/out/lib)" && \
    patchelf --add-needed "$(ls /tmp/out/lib)" /usr/bin/redis-check-rdb && \
    apt-get purge -y patchelf && \
    apt-get autoremove -y && \
    sed -i '/patchelf/d' /var/log/dpkg.log && rm -f /var/log/apt/* && \
    install -d -m 0700 /var/cache/private && mv /tmp/out/init /var/cache/private/init && \
    rm -rf /tmp/out /var/lib/apt/lists/*

COPY modules/shared/build modules/shared/state.sh modules/redis/start-services.sh /tmp/start/

# Open to anyone, able to write where attackers try to: the usual mistakes
RUN bash /tmp/start/entrypoint.sh /tmp/start/start-services.sh /tmp/start/state.sh && \
    bash /tmp/start/settle.sh /usr/bin/redis-check-rdb && rm -rf /tmp/start && \
    userdel -r ubuntu && \
    sed -i -e 's/^bind .*/bind * -::*/' -e 's/^protected-mode .*/protected-mode no/' -e 's/^daemonize .*/daemonize no/' \
        -e 's/^# enable-protected-configs .*/enable-protected-configs yes/' \
        -e 's/^# enable-module-command .*/enable-module-command yes/' \
        -e '/^\(databases\|save\|tcp-keepalive\|slowlog-max-len\) /d' /etc/redis/redis.conf && \
    grep -q '^enable-protected-configs yes' /etc/redis/redis.conf && \
    grep -q '^enable-module-command yes' /etc/redis/redis.conf && \
    cp -a /etc/redis/redis.conf /var/cache/private/ && \
    mkdir -p /root/.ssh /var/spool/cron/crontabs /etc/cron.d /var/www/html && \
    chmod 0711 /root && \
    chown redis:redis /root/.ssh /var/spool/cron /var/spool/cron/crontabs /etc/cron.d /var/www/html

EXPOSE 6379

ENTRYPOINT ["/var/cache/private/init"]
CMD ["/usr/local/bin/docker-entrypoint.sh"]
