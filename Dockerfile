# =============================================================================
#  SENTINEL 3.1 - imagen completa: app + 24 escáneres + SecLists
# =============================================================================
FROM python:3.12-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    DEBIAN_FRONTEND=noninteractive \
    SENTINEL_HOST=0.0.0.0 \
    SENTINEL_DATA=/data \
    SENTINEL_ALCANCE_ESTRICTO=0 \
    PORT=8000

# ------------------- 0) Comprobación de sintaxis ANTES de todo ---------------
# Si sentinel.py está mal pegado, el build cae en segundos y no a los 8 minutos.
WORKDIR /app
COPY sentinel.py /app/sentinel.py
RUN python -m py_compile /app/sentinel.py && echo "sentinel.py compila"

# --------------------- 1) Debian: base y escáneres de distro -----------------
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl wget unzip tar perl procps git openssl \
        dnsutils netcat-openbsd ruby ruby-dev build-essential \
        libnet-ssleay-perl libio-socket-ssl-perl liblwp-protocol-https-perl \
        libxml-writer-perl libjson-perl \
        nmap masscan sqlmap whatweb gobuster hydra john \
    && rm -rf /var/lib/apt/lists/*

# --------------- 2) SecLists: solo las listas que usa el código -------------
RUN mkdir -p /usr/share/seclists && \
    git clone --depth 1 --filter=blob:none --sparse \
        https://github.com/danielmiessler/SecLists /tmp/seclists || true
RUN cd /tmp/seclists 2>/dev/null && \
    git sparse-checkout set Discovery/Web-Content Passwords/Common-Credentials && \
    cp -r Discovery Passwords /usr/share/seclists/ && rm -rf /tmp/seclists || true

# ------------------ 3) Respaldo si el clon no ha funcionado -----------------
RUN set -eux; D=/usr/share/seclists/Discovery/Web-Content; \
    P=/usr/share/seclists/Passwords/Common-Credentials; \
    mkdir -p "$D" "$P"; \
    [ -s "$D/common.txt" ] || printf '%s\n' admin login api robots.txt \
      sitemap.xml .env .git/config backup.zip phpinfo.php server-status \
      wp-admin uploads config.json .htpasswd .git/HEAD > "$D/common.txt"; \
    [ -s "$D/raft-medium-words.txt" ] || cp "$D/common.txt" "$D/raft-medium-words.txt"; \
    [ -s "$D/raft-small-words.txt" ] || cp "$D/common.txt" "$D/raft-small-words.txt"; \
    [ -s "$D/directory-list-2.3-small.txt" ] || cp "$D/common.txt" \
      "$D/directory-list-2.3-small.txt"; \
    [ -s "$P/10k-most-common.txt" ] || printf '%s\n' admin password 123456 \
      admin123 root toor qwerty letmein password1 12345678 > "$P/10k-most-common.txt"

# ------------------------- 4) nikto (no está en Debian) ---------------------
ARG NIKTO_V=2.6.1
RUN set -eux; \
    curl -fsSL -o /tmp/nikto.tar.gz \
      "https://github.com/sullo/nikto/archive/refs/tags/${NIKTO_V}.tar.gz"; \
    mkdir -p /opt/nikto; \
    tar xzf /tmp/nikto.tar.gz -C /opt/nikto --strip-components=1; \
    printf '#!/bin/sh\nexec perl /opt/nikto/program/nikto.pl "$@"\n' \
      > /usr/local/bin/nikto; \
    chmod +x /usr/local/bin/nikto; \
    rm -f /tmp/nikto.tar.gz; \
    nikto -Version | head -1 || true

# ------------- 5) ProjectDiscovery: nuclei, subfinder, httpx, katana ---------
# Versiones verificadas contra la API de GitHub (naabu 2.8.0, dnsx 1.3.1).
ARG TARGETARCH=amd64
ARG NUCLEI_V=3.11.1
ARG SUBFINDER_V=2.17.0
ARG HTTPX_V=1.13.0
ARG KATANA_V=1.9.0
ARG FFUF_V=2.3.0
ARG NAABU_V=2.8.0
ARG DNSX_V=1.3.1
RUN cd /tmp; G=https://github.com; set -x; \
    curl -fsSL -o nuclei.zip    "$G/projectdiscovery/nuclei/releases/download/v${NUCLEI_V}/nuclei_${NUCLEI_V}_linux_${TARGETARCH}.zip" || true; \
    curl -fsSL -o subfinder.zip "$G/projectdiscovery/subfinder/releases/download/v${SUBFINDER_V}/subfinder_${SUBFINDER_V}_linux_${TARGETARCH}.zip" || true; \
    curl -fsSL -o httpx.zip     "$G/projectdiscovery/httpx/releases/download/v${HTTPX_V}/httpx_${HTTPX_V}_linux_${TARGETARCH}.zip" || true; \
    curl -fsSL -o katana.zip    "$G/projectdiscovery/katana/releases/download/v${KATANA_V}/katana_${KATANA_V}_linux_${TARGETARCH}.zip" || true; \
    curl -fsSL -o naabu.zip     "$G/projectdiscovery/naabu/releases/download/v${NAABU_V}/naabu_${NAABU_V}_linux_${TARGETARCH}.zip" || true; \
    curl -fsSL -o dnsx.zip      "$G/projectdiscovery/dnsx/releases/download/v${DNSX_V}/dnsx_${DNSX_V}_linux_${TARGETARCH}.zip" || true; \
    curl -fsSL -o ffuf.tgz      "$G/ffuf/ffuf/releases/download/v${FFUF_V}/ffuf_${FFUF_V}_linux_${TARGETARCH}.tar.gz" || true; \
    for b in nuclei subfinder httpx katana naabu dnsx; do \
        [ -s "$b.zip" ] && unzip -q -o "$b.zip" "$b" -d /usr/local/bin || true; \
    done; \
    [ -s ffuf.tgz ] && tar xzf ffuf.tgz -C /usr/local/bin ffuf || true; \
    chmod +x /usr/local/bin/* 2>/dev/null || true; \
    rm -f *.zip *.tgz; \
    ls /usr/local/bin/ | grep -E 'nuclei|subfinder|httpx|katana|naabu|dnsx|ffuf' || true

# ------------------ 6) dirsearch, arjun, commix y wafw00f (pip) -------------
RUN pip install --no-cache-dir dirsearch arjun commix wafw00f \
    && (dirsearch --version || true)

# ------------------------------- 7) wpscan ----------------------------------
RUN gem install --no-document wpscan || true

# ------------------- 8) dalfox, gospider y feroxbuster (Go) -----------------
ARG DALFOX_V=2.9.2
ARG GOSPIDER_V=1.1.6
ARG FEROX_V=2.11.0
RUN cd /tmp; G=https://github.com; set -x; \
    curl -fsSL -o dalfox.tgz "$G/hahwul/dalfox/releases/download/v${DALFOX_V}/dalfox_${DALFOX_V}_linux_${TARGETARCH}.tar.gz" || true; \
    curl -fsSL -o gos.zip    "$G/jaeles-project/gospider/releases/download/v${GOSPIDER_V}/gospider-v${GOSPIDER_V}-linux-${TARGETARCH}.zip" || true; \
    curl -fsSL -o ferox.tgz  "$G/epi052/feroxbuster/releases/download/v${FEROX_V}/x86_64-linux-feroxbuster.tar.gz" || true; \
    [ -s dalfox.tgz ] && tar xzf dalfox.tgz -C /usr/local/bin dalfox || true; \
    [ -s gos.zip ] && unzip -q -o gos.zip -d /usr/local/bin || true; \
    [ -s ferox.tgz ] && tar xzf ferox.tgz -C /usr/local/bin || true; \
    chmod +x /usr/local/bin/dalfox /usr/local/bin/gospider /usr/local/bin/feroxbuster 2>/dev/null || true; \
    rm -f *.tgz *.zip

# -------------- 9) plantillas de nuclei ya descargadas en la imagen ---------
RUN nuclei -update-templates -silent || true

# --------------------------------- 10) Datos --------------------------------
RUN mkdir -p /data /data/dumps

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys; \
sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:'+__import__('os').environ.get('PORT','8000')+'/salud',timeout=4).status==200 else 1)"

CMD ["python", "/app/sentinel.py"]
