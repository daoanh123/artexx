# syntax=docker/dockerfile:1
# Build the frontend and binary from this checkout; no published image is required.
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS frontend
WORKDIR /src/web
COPY web/package*.json ./
RUN npm ci
COPY web/ ./
COPY locale/definitions.json /src/locale/definitions.json
RUN npm run build:static

FROM --platform=$BUILDPLATFORM golang:1.26.12-bookworm AS backend
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
COPY third_party/norma/ ./third_party/norma/
RUN go mod download
COPY . .
COPY --from=frontend /src/web/out/ ./server/webui/dist/
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -tags embedui -trimpath \
    -ldflags "-s -w -X main.version=${VERSION}" -o /scopeweaver ./cmd/scopeweaver

FROM python:3.12-slim-bookworm
# Browsers go to a shared path so the unprivileged runtime user can use them.
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
# Runtime tools and Node 20 for Playwright. Browser installation occurs at build time.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip libcap2-bin \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*
RUN npm install -g @playwright/mcp@latest @playwright/cli@latest playwright@latest \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && chmod -R a+rX /ms-playwright \
    && rm -rf /var/lib/apt/lists/*
# The server runs unprivileged (docker-entrypoint.sh). Give nmap the raw-socket
# capabilities it needs for SYN/OS scans instead of running everything as root.
RUN setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip "$(command -v nmap)"
ENV NMAP_PRIVILEGED=1
WORKDIR /app
COPY --from=backend /scopeweaver /app/scopeweaver
# The supervisor forwards SIGTERM and restarts after a self-update.
COPY start.sh /app/start.sh
COPY docker-entrypoint.sh /app/docker-entrypoint.sh
RUN chmod +x /app/scopeweaver /app/start.sh /app/docker-entrypoint.sh
COPY skills/ /app/skills/
COPY LICENSE /app/LICENSE
COPY THIRD_PARTY_NOTICES.txt /app/THIRD_PARTY_NOTICES.txt
VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/docker-entrypoint.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
