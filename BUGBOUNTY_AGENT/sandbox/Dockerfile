# Minimal scanner image (ProjectDiscovery + common CLI tools).
# Build: docker build -f BUGBOUNTY_AGENT/sandbox/Dockerfile -t bb-agent-tools .
FROM golang:1.22-bookworm AS gobins
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
 && go install github.com/projectdiscovery/httpx/cmd/httpx@latest \
 && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=gobins /go/bin/subfinder /go/bin/httpx /go/bin/nuclei /usr/local/bin/
# Semgrep / Trivy are heavy; install in derived images or mount from host for MVP.
ENV PATH="/usr/local/bin:${PATH}"
