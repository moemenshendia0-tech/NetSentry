# Pinned to the verified kali-rolling manifest (see docs/docker-reproducibility.md).
FROM kalilinux/kali-rolling@sha256:007d88a0c53beea522372fcb259cf07e2134e1fbeb10ac5dcfdaf2b56a3ee8cd

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    TMPDIR=/tmp

# Only the tools referenced by the project's fixed allowlist are installed.
# capa is intentionally absent (the project reports it as unavailable unless an
# operator supplies a reviewed installation), and no ClamAV signature database
# is bundled because the project does not refresh signatures automatically.
# Use the official Kali CDN mirror; the default redirector selected an
# unreachable third-party mirror during the build.
RUN sed -i 's|http://http.kali.org/kali/|http://kali.download/kali/|' /etc/apt/sources.list.d/kali.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        file \
        binutils \
        libimage-exiftool-perl \
        yara \
        ssdeep \
        clamav \
        binwalk \
        python3 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin kali

# Record the exact apt versions installed in this image for audit and future
# pinning (see docs/docker-reproducibility.md).
RUN dpkg-query -W -f='\${Package}=\${Version}\n' > /usr/share/netsentry-apt-versions.txt

COPY server.py /opt/kali-static/server.py

WORKDIR /opt/kali-static
USER 10001:10001

EXPOSE 9000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python3", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:9000/health', timeout=3).status == 200 else 1)"]

CMD ["python3", "/opt/kali-static/server.py"]
