# The Hearthgate image: the web UI (its default) and ctl, the one-shot
# configuration tool. The stacks
# themselves run ready-made images named in docker-compose.yml.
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
ARG GO_TAGS=""
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/ctl ./cmd/ctl
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -tags "$GO_TAGS" -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/web ./cmd/web

# A stable Alpine branch: its patch releases arrive with each build, while
# package versions stay within the branch.
FROM alpine:3.24
# ssh is how ctl reaches the edge. The version is not pinned: Alpine drops
# superseded versions from its repository, so a pinned build would stop working.
RUN apk add --no-cache openssh-client
COPY --from=build /out/ctl /out/web /usr/local/bin/

# ssh refuses to run as a uid with no passwd entry, and the web UI runs as the
# uid that owns the project, whatever that is, on a read-only root filesystem.
# So /etc/passwd and /etc/group are links into /tmp/etc, which the web UI
# fills at start (becomeOwner) from the originals kept as *.base. Copies are
# baked into /tmp/etc as well: the web service's tmpfs hides them, but ctl,
# which runs as root with no tmpfs, finds them behind the links.
RUN mkdir -p /tmp/etc \
 && cp /etc/passwd /etc/passwd.base && cp /etc/group /etc/group.base \
 && mv /etc/passwd /etc/group /tmp/etc/ \
 && ln -s /tmp/etc/passwd /etc/passwd && ln -s /tmp/etc/group /etc/group

WORKDIR /work
# The web UI by default; the compose file's ctl service sets entrypoint: [ctl].
ENTRYPOINT ["web"]
