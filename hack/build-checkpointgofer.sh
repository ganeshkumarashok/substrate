#!/usr/bin/env bash

# Copyright 2026 The Agent Substrate Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Builds the ate-checkpointgofer sidecar (cmd/ate-checkpointgofer - a nested
# Go module, see its README.md) for linux/amd64 and places the binary at
# cmd/ateworker-gvisor/kodata/ate-checkpointgofer, so that `ko`'s kodata
# convention copies it into the ateworker-gvisor image (under /var/run/ko -
# see that directory's other contents and workerpool_apply.go). The output
# is gitignored; run this script (or let CI run it) before building the
# ateworker-gvisor image.
#
#   hack/build-checkpointgofer.sh
#
# GOARCH defaults to amd64, matching today's ateworker-gvisor node pools;
# override if a build for another architecture is ever needed:
#
#   GOARCH=arm64 hack/build-checkpointgofer.sh
#
# The wiring that makes runsc actually find this binary (a symlink named
# "runsc-checkpointgofer" in the per-restore sidecar directory - spec
# section 5) is ateworker-gvisor Go code, which is not part of this script
# or this unit; see spec.md section 5 and the integration phase.

set -o errexit -o nounset -o pipefail

ROOT="$(git rev-parse --show-toplevel)"
MODULE_DIR="${ROOT}/cmd/ate-checkpointgofer"
OUT="${ROOT}/cmd/ateworker-gvisor/kodata/ate-checkpointgofer"

GOARCH="${GOARCH:-amd64}"

VERSION="$(git -C "${ROOT}" describe --tags --always --dirty 2>/dev/null || echo dev)"

echo "building cmd/ate-checkpointgofer for linux/${GOARCH} (version ${VERSION})" >&2

mkdir -p "$(dirname "${OUT}")"

(
  cd "${MODULE_DIR}"
  CGO_ENABLED=0 GOOS=linux GOARCH="${GOARCH}" go build \
    -trimpath \
    -ldflags "-X main.version=${VERSION}" \
    -o "${OUT}" \
    .
)

echo "wrote ${OUT} ($(du -h "${OUT}" | cut -f1))" >&2
