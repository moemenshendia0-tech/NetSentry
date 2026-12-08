# Pinned to the verified ubuntu:24.04 manifest (see docs/docker-reproducibility.md).
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

ENV DEBIAN_FRONTEND=noninteractive

# Prevent package post-install scripts from trying to start services in the image.
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl gnupg software-properties-common python3 \
 && rm -rf /var/lib/apt/lists/*

# Suricata 8.x from the official OISF stable PPA.
RUN add-apt-repository -y ppa:oisf/suricata-stable \
 && apt-get update \
 && apt-get install -y --no-install-recommends suricata \
 && rm -rf /var/lib/apt/lists/*

# Zeek from the openSUSE security:zeek repository.
RUN install -d /etc/apt/keyrings \
 && curl -fsSL https://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/Release.key \
      | gpg --dearmor -o /etc/apt/keyrings/zeek.gpg \
 && echo "deb [signed-by=/etc/apt/keyrings/zeek.gpg] http://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/ /" \
      > /etc/apt/sources.list.d/zeek.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends zeek \
 && rm -rf /var/lib/apt/lists/*

RUN ln -sf /opt/zeek/bin/zeek /usr/local/bin/zeek

# Record the exact apt versions installed in this image for audit and future
# pinning (see docs/docker-reproducibility.md).
RUN dpkg-query -W -f='\${Package}=\${Version}\n' > /usr/share/netsentry-apt-versions.txt

WORKDIR /app
COPY scripts /app/scripts
COPY schemas /app/schemas
COPY pipeline/entrypoint.sh /usr/local/bin/netsentry-pipeline
RUN chmod +x /usr/local/bin/netsentry-pipeline \
 && python3 -m compileall -q /app/scripts

ENV PATH="/opt/zeek/bin:${PATH}"
ENTRYPOINT ["/usr/local/bin/netsentry-pipeline"]
CMD ["help"]
