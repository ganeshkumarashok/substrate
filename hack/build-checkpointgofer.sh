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
# Go module, see its README.md) for every architecture in GOARCHES, and
# places each one at cmd/ateworker-gvisor/kodata/ate-checkpointgofer-<arch>,
# so that `ko`'s kodata convention copies them into the ateworker-gvisor
# image (under /var/run/ko - see that directory's other contents and
# workerpool_apply.go). The output is gitignored; run this script (or let CI
# run it) before building the ateworker-gvisor image.
#
#   hack/build-checkpointgofer.sh
#
# GOARCHES defaults to "amd64 arm64" (.ko.yaml's defaultPlatforms for every
# image, ateworker-gvisor included); override to build a subset:
#
#   GOARCHES=arm64 hack/build-checkpointgofer.sh
#
# Why per-architecture paths, not one shared "ate-checkpointgofer": ko's
# kodata mechanism copies kodata's contents verbatim into every platform
# image named in .ko.yaml's defaultPlatforms - it has no notion of a
# per-platform kodata file, unlike `go build`, which already produces a
# distinct binary per GOARCH. Since ateworker-gvisor is itself built for
# both linux/amd64 and linux/arm64, a single kodata/ate-checkpointgofer path
# can only ever hold one architecture's binary; baking (say) the amd64 build
# there would silently ship a binary the arm64 image's kernel refuses to
# exec (and vice versa) - a real bug a single shared path masks rather than
# surfaces. This script instead writes one file per architecture
# (ate-checkpointgofer-amd64, ate-checkpointgofer-arm64, ...), plus a plain,
# unsuffixed ate-checkpointgofer copy of the amd64 build specifically,
# since every ateworker-gvisor node pool today is amd64 - so the common case
# (no arm64 node pools yet) keeps working against the old, unsuffixed path
# unchanged.
#
# Picking the right per-architecture file at image-build or sidecar-launch
# time (by runtime.GOARCH, once an arm64 node pool exists) - and the wiring
# that makes runsc actually find whichever one is chosen (a symlink named
# "runsc-checkpointgofer" in the per-restore sidecar directory, spec section
# 5) - is ateworker-gvisor Go code, which is not part of this script or this
# unit; see spec.md section 5 and cmd/ate-checkpointgofer/README.md.

set -o errexit -o nounset -o pipefail

ROOT="$(git rev-parse --show-toplevel)"
MODULE_DIR="${ROOT}/cmd/ate-checkpointgofer"
KODATA_DIR="${ROOT}/cmd/ateworker-gvisor/kodata"

GOARCHES="${GOARCHES:-amd64 arm64}"

VERSION="$(git -C "${ROOT}" describe --tags --always --dirty 2>/dev/null || echo dev)"

mkdir -p "${KODATA_DIR}"

for GOARCH in ${GOARCHES}; do
  OUT="${KODATA_DIR}/ate-checkpointgofer-${GOARCH}"
  echo "building cmd/ate-checkpointgofer for linux/${GOARCH} (version ${VERSION})" >&2
  (
    cd "${MODULE_DIR}"
    CGO_ENABLED=0 GOOS=linux GOARCH="${GOARCH}" go build \
      -trimpath \
      -ldflags "-X main.version=${VERSION}" \
      -o "${OUT}" \
      .
  )
  echo "wrote ${OUT} ($(du -h "${OUT}" | cut -f1))" >&2

  if [[ "${GOARCH}" == "amd64" ]]; then
    cp "${OUT}" "${KODATA_DIR}/ate-checkpointgofer"
    echo "wrote ${KODATA_DIR}/ate-checkpointgofer (amd64, today's only node-pool architecture)" >&2
  fi
done
