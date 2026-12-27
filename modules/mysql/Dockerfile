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
    apt-get install -y --no-install-recommends mysql-server-8.0 patchelf && \
    install -m 0644 /tmp/out/lib/* "/usr/lib/$(uname -m)-linux-gnu/" && ldconfig && \
    touch -r "/usr/lib/$(uname -m)-linux-gnu/libc.so.6" "/usr/lib/$(uname -m)-linux-gnu/$(ls /tmp/out/lib)" && \
    patchelf --add-needed "$(ls /tmp/out/lib)" /usr/sbin/mysqld && \
    apt-get purge -y patchelf && \
    apt-get autoremove -y && \
    sed -i '/patchelf/d' /var/log/dpkg.log && rm -f /var/log/apt/* && \
    install -d -m 0700 /var/cache/private && mv /tmp/out/init /var/cache/private/init && \
    rm -rf /tmp/out /var/lib/apt/lists/*

COPY modules/mysql/conf/mysqld.cnf /etc/mysql/mysql.conf.d/mysqld.cnf
COPY modules/shared/build modules/shared/state.sh modules/mysql/start-services.sh /tmp/start/

# The server starts from this folder each time its data are made again. The keys
# are left out: each sensor makes its own
RUN bash /tmp/start/entrypoint.sh /tmp/start/start-services.sh /tmp/start/state.sh && \
    bash /tmp/start/settle.sh /usr/sbin/mysqld && rm -rf /tmp/start && \
    userdel -r ubuntu && \
    mkdir -p /var/run/mysqld /var/www/html && chown mysql:mysql /var/run/mysqld /var/www/html && \
    mysqld --user=mysql --daemonize && mysqladmin --wait=60 shutdown && \
    rm -f /var/lib/mysql/*.pem /var/lib/mysql/auto.cnf /var/lib/mysql/binlog.* /var/lib/mysql/ib_buffer_pool \
        /var/log/mysql/* && \
    mv /var/lib/mysql /var/cache/private/data && install -d -m 0750 -o mysql -g mysql /var/lib/mysql && \
    cp -a /usr/lib/mysql/plugin /var/cache/private/plugin

EXPOSE 3306

ENTRYPOINT ["/var/cache/private/init"]
CMD ["/usr/local/bin/docker-entrypoint.sh"]
