# The Hearthgate image: one static binary, `hearthgate`, which serves the web
# UI and writes the other containers' configs. The stacks themselves run
# ready-made images named in docker-compose.yml.
#
# Upstream images are pinned by version tag, never by digest, at the level
# where upstream ships only fixes, so each build picks up their bug and
# security fixes without breaking changes. See "Upstream versions" in
# CONTRIBUTING.md for when to move each one.

# The build stage runs on the builder's own architecture and cross-compiles,
# so multi-platform releases do not compile under emulation.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
# GO_TAGS is empty in every release and compose build; only the e2e image sets
# it (tests/e2e/run.sh passes e2e), which makes the web UI's own waits shorter.
# timetzdata builds the time zone database into the binary: the image has none.
ARG GO_TAGS=""
ARG TARGETOS TARGETARCH
RUN mkdir -p /rootfs/usr/local/bin && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -tags "timetzdata $GO_TAGS" -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /rootfs/usr/local/bin/hearthgate ./cmd/web
# The directories Hearthgate writes, owned by the user it runs as. Docker seeds
# an empty named volume from the image's directory, owner and mode included,
# whichever container mounts it first (plan C decision 4). /tmp is for a run
# without the compose file's tmpfs.
RUN mkdir -p /rootfs/data /rootfs/out/wireguard /rootfs/out/caddy /rootfs/tmp /rootfs/etc/ssl/certs \
 && chown 65532:0 /rootfs/data /rootfs/out/wireguard /rootfs/out/caddy \
 && chmod 0750 /rootfs/data /rootfs/out/wireguard /rootfs/out/caddy \
 && chmod 1777 /rootfs/tmp \
 && cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/

# No shell, package manager or ssh: Hearthgate runs no other program, and
# debugging goes through the support bundle in the UI.
FROM scratch
# CA certificates for the opt-in update check. COPY --from keeps the owners
# and modes set above.
COPY --from=build /rootfs/ /
ENV PATH=/usr/local/bin
USER 65532:0
WORKDIR /data
EXPOSE 8484
HEALTHCHECK --interval=10s --timeout=5s --retries=6 --start-period=10s CMD ["hearthgate", "health"]
ENTRYPOINT ["hearthgate"]
