# ============================================================
# bb-agent v3.0.0 — Multi-stage Docker build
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

# trivy
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && \
    curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin v0.50.4

# gitleaks
RUN curl -sSfL https://github.com/gitleaks/gitleaks/releases/download/v8.18.4/gitleaks_8.18.4_linux_x64.tar.gz \
    | tar -xz -C /usr/local/bin gitleaks

# semgrep
RUN pip install --no-cache-dir semgrep==1.63.0

# dalfox XSS scanner
RUN curl -sSfL https://github.com/hahwul/dalfox/releases/download/v2.9.2/dalfox_2.9.2_linux_amd64.tar.gz \
    | tar -xz -C /usr/local/bin dalfox

# arjun parameter discovery
RUN pip install --no-cache-dir arjun==2.2.1

# trufflehog secrets scanner
RUN curl -sSfL https://github.com/trufflesecurity/trufflehog/releases/download/v3.78.0/trufflehog_3.78.0_linux_amd64.tar.gz \
    | tar -xz -C /usr/local/bin trufflehog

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

# Nuclei templates (download on first run, cache via volume)
ENV NUCLEI_TEMPLATES_PATH=/root/.config/nuclei

# HuggingFace cache (mount as volume in production)
ENV HF_HOME=/root/.cache/huggingface
ENV TRANSFORMERS_CACHE=/root/.cache/huggingface/transformers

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
