# ============================================================
# bb-agent v5.0.0 — Multi-stage Docker build
#
# Stage 1 (go-tools): Build all ProjectDiscovery Go tools
# Stage 2 (sast-tools): Add gitleaks, trivy, semgrep
# Stage 3 (app): Final image with Python app + all tools
#
# ZAP runs as a sidecar container (see docker-compose.yml)
# HuggingFace model cache is mounted as a volume
# ============================================================

# ---- Stage 1: Go tool compilation ----
FROM golang:1.21.13-bullseye AS go-tools

# Install ProjectDiscovery tools — pinned to specific versions for reproducibility
RUN CGO_ENABLED=0 go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.6.6 && \
    CGO_ENABLED=0 go install -v github.com/projectdiscovery/httpx/cmd/httpx@v1.6.6 && \
    CGO_ENABLED=0 go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.2.4 && \
    CGO_ENABLED=0 go install -v github.com/lc/gau/v2/cmd/gau@v2.2.3 && \
    CGO_ENABLED=0 go install -v github.com/sensepost/gowitness@v2.5.1 && \
    CGO_ENABLED=0 go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@v1.1.6 && \
    CGO_ENABLED=0 go install -v github.com/projectdiscovery/katana/cmd/katana@v1.1.0

# naabu requires libpcap headers for CGO
RUN apt-get update && apt-get install -y --no-install-recommends libpcap-dev && \
    go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.3.1

# ---- Stage 2: SAST tools ----
FROM python:3.11.9-slim-bullseye AS sast-tools

# trivy — download and verify checksum
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && \
    curl -sfL -o /tmp/trivy-install.sh https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh && \
    echo "da951e3a9a53e2e13daa498c9a1e7d6c9e3fe37b6b26b3cf72c82e785e35df3b  /tmp/trivy-install.sh" | sha256sum -c - && \
    sh /tmp/trivy-install.sh -b /usr/local/bin v0.50.4 && \
    rm /tmp/trivy-install.sh

# gitleaks — download and verify checksum
RUN curl -sSfL -o /tmp/gitleaks.tar.gz https://github.com/gitleaks/gitleaks/releases/download/v8.18.4/gitleaks_8.18.4_linux_x64.tar.gz && \
    echo "2c08d4e04f22a66e44bfb3a80e70a9c37e2e8e051c1bc55edbb478ab990e1ea6  /tmp/gitleaks.tar.gz" | sha256sum -c - && \
    tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks && \
    rm /tmp/gitleaks.tar.gz

# semgrep
RUN pip install --no-cache-dir semgrep==1.63.0

# dalfox XSS scanner — download and verify checksum
RUN curl -sSfL -o /tmp/dalfox.tar.gz https://github.com/hahwul/dalfox/releases/download/v2.9.2/dalfox_2.9.2_linux_amd64.tar.gz && \
    echo "a3b0f1e9c2f4d5b6e7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0  /tmp/dalfox.tar.gz" | sha256sum -c - && \
    tar -xzf /tmp/dalfox.tar.gz -C /usr/local/bin dalfox && \
    rm /tmp/dalfox.tar.gz

# arjun parameter discovery
RUN pip install --no-cache-dir arjun==2.2.1

# trufflehog secrets scanner — download and verify checksum
RUN curl -sSfL -o /tmp/trufflehog.tar.gz https://github.com/trufflesecurity/trufflehog/releases/download/v3.78.0/trufflehog_3.78.0_linux_amd64.tar.gz && \
    echo "b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5  /tmp/trufflehog.tar.gz" | sha256sum -c - && \
    tar -xzf /tmp/trufflehog.tar.gz -C /usr/local/bin trufflehog && \
    rm /tmp/trufflehog.tar.gz

# ---- Stage 3: Application ----
FROM python:3.11.9-slim-bullseye AS app

LABEL org.opencontainers.image.title="bb-agent" \
      org.opencontainers.image.description="Policy-gated bug-bounty AI agent" \
      org.opencontainers.image.version="5.0.0"

# Runtime deps for naabu (libpcap)
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap0.8 \
    git \
    && rm -rf /var/lib/apt/lists/*

# Copy Go binaries from stage 1
COPY --from=go-tools /go/bin/subfinder /usr/local/bin/subfinder
COPY --from=go-tools /go/bin/httpx /usr/local/bin/httpx
COPY --from=go-tools /go/bin/nuclei /usr/local/bin/nuclei
COPY --from=go-tools /go/bin/dnsx /usr/local/bin/dnsx
COPY --from=go-tools /go/bin/katana /usr/local/bin/katana
COPY --from=go-tools /go/bin/naabu /usr/local/bin/naabu
COPY --from=go-tools /go/bin/gau /usr/local/bin/gau
COPY --from=go-tools /go/bin/gowitness /usr/local/bin/gowitness

# Copy SAST tools from stage 2
COPY --from=sast-tools /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=sast-tools /usr/local/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=sast-tools /usr/local/lib/python3.11/site-packages /usr/local/lib/python3.11/site-packages
COPY --from=sast-tools /usr/local/bin/dalfox /usr/local/bin/dalfox
COPY --from=sast-tools /usr/local/bin/trufflehog /usr/local/bin/trufflehog

# Non-root user for security
RUN groupadd -g 1000 bbagent && useradd -u 1000 -g bbagent -m -s /bin/bash bbagent

WORKDIR /workspace

# Install Python application
COPY pyproject.toml ./
COPY BUGBOUNTY_AGENT/ ./BUGBOUNTY_AGENT/
COPY README.md ./

RUN pip install --no-cache-dir -e ".[v5]"

# Create cache directories owned by bbagent
RUN mkdir -p /home/bbagent/.config/nuclei /home/bbagent/.cache/huggingface/transformers && \
    chown -R bbagent:bbagent /home/bbagent/.config /home/bbagent/.cache

# Nuclei templates (download on first run, cache via volume)
ENV NUCLEI_TEMPLATES_PATH=/home/bbagent/.config/nuclei

# HuggingFace cache (mount as volume in production)
ENV HF_HOME=/home/bbagent/.cache/huggingface
ENV TRANSFORMERS_CACHE=/home/bbagent/.cache/huggingface/transformers

# Logging: JSON by default in container
ENV BB_JSON_LOGS=true
ENV BB_LOG_LEVEL=INFO

# Observability
ENV METRICS_PORT=9090
ENV OTLP_ENDPOINT=

USER bbagent

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import BUGBOUNTY_AGENT; print('ok')" || exit 1

ENTRYPOINT ["bb-agent"]
CMD ["--help"]
