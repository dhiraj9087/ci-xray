# syntax=docker/dockerfile:1
# One image holding all four scanners. Every scan starts a separate, locked-down
# container from it (see sandbox_command in src/ci_xray/runner.py).
#
# Build from the project root, with the exact versions from SCANNERS.md:
#   docker build -f sandbox/Dockerfile -t ci-xray-scanners:0.1 \
#     --build-arg ZIZMOR_VERSION=1.33.1 --build-arg ACTIONLINT_VERSION=v1.x.y \
#     --build-arg GITLEAKS_VERSION=v8.x.y --build-arg POUTINE_VERSION=v1.x.y .

# Stage 1: compile the three Go scanners for whatever CPU Docker runs on
# (arm64 on Apple silicon, amd64 on most cloud servers).
FROM golang:1.26 AS build
ARG ACTIONLINT_VERSION
ARG GITLEAKS_VERSION
ARG POUTINE_VERSION
ENV CGO_ENABLED=0 GOBIN=/out
RUN go install "github.com/rhysd/actionlint/cmd/actionlint@${ACTIONLINT_VERSION}" \
 && go install "github.com/zricethezav/gitleaks/v8@${GITLEAKS_VERSION}" \
 && go install "github.com/boostsecurityio/poutine@${POUTINE_VERSION}"

# Stage 2: the image the scans actually run in. No Go toolchain, no build tools.
FROM python:3.12-slim-bookworm
ARG ZIZMOR_VERSION
# git: poutine reads repository metadata through it.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir "zizmor==${ZIZMOR_VERSION}"
COPY --from=build /out/ /usr/local/bin/
COPY rules/zizmor.yml /etc/ci-xray/zizmor.yml
USER 65534:65534
WORKDIR /scan
