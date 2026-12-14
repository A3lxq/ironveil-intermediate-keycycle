FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
        libc6-dev \
        libssl-dev \
        openssh-server \
        sudo \
        python3 \
    && rm -rf /var/lib/apt/lists/*

COPY docker/keycycled.c /opt/keycycled.c
RUN gcc -O2 -o /opt/keycycled /opt/keycycled.c -lssl -lcrypto \
    && strip /opt/keycycled \
    && rm /opt/keycycled.c

COPY docker/generate_flags.py /opt/generate_flags.py
COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

EXPOSE 7423 22

ENTRYPOINT ["/opt/entrypoint.sh"]
