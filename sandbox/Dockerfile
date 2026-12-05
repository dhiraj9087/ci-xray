# syntax=docker/dockerfile:1
# One image holding all four scanners. Every scan starts a separate, locked-down
# container from it (see sandbox_command in src/ci_xray/runner.py).
#
# Build from the project root:
#   docker build -f sandbox/Dockerfile -t ci-xray-scanners:0.1 .
# The pinned versions below match SCANNERS.md. To try a newer one, override it,
# e.g. --build-arg GITLEAKS_VERSION=v8.31.0, then update SCANNERS.md.

# Stage 1: compile the three Go scanners for whatever CPU Docker runs on
# (arm64 on Apple silicon, amd64 on most cloud servers).
# poutine v1.1.6 needs Go 1.26+ (found on the first real build, 4 Dec).
FROM golang:1.26 AS build
ARG ACTIONLINT_VERSION=v1.7.12
ARG GITLEAKS_VERSION=v8.30.1
ARG POUTINE_VERSION=v1.1.6
ENV CGO_ENABLED=0 GOBIN=/out
RUN go install "github.com/rhysd/actionlint/cmd/actionlint@${ACTIONLINT_VERSION}" \
 && go install "github.com/zricethezav/gitleaks/v8@${GITLEAKS_VERSION}" \
 && go install "github.com/boostsecurityio/poutine@${POUTINE_VERSION}"

# Stage 2: the image the scans actually run in. No Go toolchain, no build tools.
FROM python:3.12-slim-bookworm
ARG ZIZMOR_VERSION=1.33.1
# git: poutine reads repository metadata through it.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir "zizmor==${ZIZMOR_VERSION}"
COPY --from=build /out/ /usr/local/bin/
COPY rules/zizmor.yml /etc/ci-xray/zizmor.yml
USER 65534:65534
WORKDIR /scan
