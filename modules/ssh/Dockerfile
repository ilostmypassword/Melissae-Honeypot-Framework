FROM ubuntu:24.04

RUN apt-get update && \
    apt-get install -y openssh-server rsyslog bash && \
    mkdir -p /var/run/sshd

RUN useradd -m -s /bin/bash user && \
    echo 'user:admin' | chpasswd && \
    mkdir -p /home/user/.ssh && \
    chown -R user:user /home/user/.ssh

RUN sed -i 's/PermitRootLogin prohibit-password/PermitRootLogin no/' /etc/ssh/sshd_config && \
    sed -i 's/#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config && \
    echo "PermitRootLogin no" >> /etc/ssh/sshd_config && \
    echo "Port 22" >> /etc/ssh/sshd_config && \
    echo "UseDNS no" >> /etc/ssh/sshd_config

# High-precision ISO timestamps: the sensor parser dedupes on the timestamp, so
# second-precision traditional syslog format collapses brute-force bursts into
# a single log entry
RUN sed -i '/imklog/s/^/#/' /etc/rsyslog.conf && \
    sed -i '/^\$ActionFileDefaultTemplate/s/^/#/' /etc/rsyslog.conf

RUN mkdir -p /host-logs/ssh && \
    chmod -R 777 /host-logs/ssh && \
    echo 'auth,authpriv.* /host-logs/ssh/sshd.log' >> /etc/rsyslog.d/50-default.conf

RUN { \
    echo 'log_cmd() {'; \
    echo '  HISTCONTROL=; HISTIGNORE='; \
    echo '  local ip="${SSH_CLIENT%% *}"'; \
    echo '  local entry n cmd'; \
    echo '  entry=$(HISTTIMEFORMAT= history 1)'; \
    echo '  n=$(printf "%s\n" "$entry" | awk "NR==1{print \$1}")'; \
    echo '  if [ -z "${_lc_ready:-}" ]; then _lc_ready=1; _lc_last=$n; return; fi'; \
    echo '  [ -z "$n" ] || [ "$n" = "$_lc_last" ] && return'; \
    echo '  _lc_last=$n'; \
    echo '  cmd=$(printf "%s\n" "$entry" | sed "s/^ *[0-9][0-9]* *//")'; \
    echo '  [ -z "$cmd" ] && return'; \
    echo '  cmd=${cmd//$'"'"'\n'"'"'/ }'; \
    echo '  cmd=${cmd//$'"'"'\r'"'"'/ }'; \
    echo '  printf "%s | %s | %s\n" "$(date "+%Y-%m-%d %H:%M:%S")" "${ip:-Unknown}" "$cmd" >> /host-logs/ssh/commands.log'; \
    echo '}'; \
    echo 'PROMPT_COMMAND=log_cmd'; \
    } >> /home/user/.bashrc && \
    chown user:user /home/user/.bashrc

COPY modules/ssh/start-services.sh /usr/local/bin/start-services.sh
RUN chmod +x /usr/local/bin/start-services.sh

EXPOSE 22

CMD ["/usr/local/bin/start-services.sh"]