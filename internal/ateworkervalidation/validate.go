// Copyright 2026 The Agent Substrate Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ateworkervalidation

import (
	"context"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"

	"go.ate.dev/substrate/internal/proto/ateworkerpb"
	"go.ate.dev/substrate/internal/resources"
	"k8s.io/apimachinery/pkg/api/operation"
	"k8s.io/apimachinery/pkg/util/validation/field"
)

// Each wrapper validates its request at the RPC edge. A non-nil return is the
// InvalidArgument error the handler responds with, built by
// resources.ToAPIError. Requests are validated as creates: no Worker RPC
// updates prior state, so there is nothing to ratchet against.

// ValidateRunWorkloadRequest validates req at the RPC edge.
func ValidateRunWorkloadRequest(ctx context.Context, req *ateworkerpb.RunWorkloadRequest) error {
	if errs := Validate_RunWorkloadRequest(ctx, createOp(), nil, req, nil); len(errs) > 0 {
		return resources.ToAPIError(errs)
	}
	return nil
}

// ValidateCheckpointWorkloadRequest validates req at the RPC edge.
func ValidateCheckpointWorkloadRequest(ctx context.Context, req *ateworkerpb.CheckpointWorkloadRequest) error {
	if errs := Validate_CheckpointWorkloadRequest(ctx, createOp(), nil, req, nil); len(errs) > 0 {
		return resources.ToAPIError(errs)
	}
	return nil
}

// ValidateRestoreWorkloadRequest validates req at the RPC edge.
func ValidateRestoreWorkloadRequest(ctx context.Context, req *ateworkerpb.RestoreWorkloadRequest) error {
	if errs := Validate_RestoreWorkloadRequest(ctx, createOp(), nil, req, nil); len(errs) > 0 {
		return resources.ToAPIError(errs)
	}
	return nil
}

// ValidateTerminateWorkloadRequest validates req at the RPC edge.
func ValidateTerminateWorkloadRequest(ctx context.Context, req *ateworkerpb.TerminateWorkloadRequest) error {
	if errs := Validate_TerminateWorkloadRequest(ctx, createOp(), nil, req, nil); len(errs) > 0 {
		return resources.ToAPIError(errs)
	}
	return nil
}

// ValidateGetWorkloadStatsRequest validates req at the RPC edge.
func ValidateGetWorkloadStatsRequest(ctx context.Context, req *ateworkerpb.GetWorkloadStatsRequest) error {
	if errs := Validate_GetWorkloadStatsRequest(ctx, createOp(), nil, req, nil); len(errs) > 0 {
		return resources.ToAPIError(errs)
	}
	return nil
}

// GetActiveWorkloadStatsRequest has no fields, so validation-gen emits
// nothing for it and there is no wrapper.

// ValidateCustom_EgressGateway_Address holds the gateway address to the
// host:port shape the tunnel dials. The rule is atelet's, shared through
// internal/resources, so the two ends of the RPC agree on what is dialable.
func ValidateCustom_EgressGateway_Address(_ context.Context, _ operation.Operation, fldPath *field.Path, value, _ *string) field.ErrorList {
	return resources.ValidateHostPort(fldPath, *value)
}

// ValidateCustom_VolumeMount_MountPath holds a mount path to the clean
// absolute Unix path shape atelet already enforces, shared through
// internal/resources.
func ValidateCustom_VolumeMount_MountPath(_ context.Context, _ operation.Operation, fldPath *field.Path, value, _ *string) field.ErrorList {
	return resources.ValidateMountPath(fldPath, *value)
}

// ValidateCustom_Container holds a container's mount paths unique and
// non-nesting across its four mount lists, as atelet does for its single
// list: volumes cannot mount onto other volumes. A repeat within one list is
// the list key's finding and is not reported again here.
func ValidateCustom_Container(_ context.Context, _ operation.Operation, fldPath *field.Path, value, _ *ateworkerpb.Container) field.ErrorList {
	type mount struct {
		path, list string
		fld        *field.Path
	}
	var mounts []mount
	add := func(list string, i int, path string) {
		mounts = append(mounts, mount{path: path, list: list, fld: fldPath.Child(list).Index(i).Child("mount_path")})
	}
	for i, m := range value.GetDurableDirVolumeMounts() {
		add("durable_dir_volume_mounts", i, m.GetMountPath())
	}
	for i, m := range value.GetExternalVolumeMounts() {
		add("external_volume_mounts", i, m.GetMountPath())
	}
	for i, m := range value.GetSystemInfoVolumeMounts() {
		add("system_info_volume_mounts", i, m.GetMountPath())
	}
	for i, m := range value.GetImageVolumeMounts() {
		add("image_volume_mounts", i, m.GetMountPath())
	}

	var errs field.ErrorList
	firstList := make(map[string]string, len(mounts))
	paths := make([]string, len(mounts))
	for i, m := range mounts {
		paths[i] = m.path
		if m.path == "" {
			continue
		}
		if list, seen := firstList[m.path]; seen {
			if list != m.list {
				errs = append(errs, field.Duplicate(m.fld, m.path))
			}
			continue
		}
		firstList[m.path] = m.list
	}
	return append(errs, resources.ValidateNestedMountPathsAt(paths, func(i int) *field.Path { return mounts[i].fld })...)
}

// ValidateCustom_ActorDirs holds every directory to an absolute, clean path.
// Presence and length are the tags' job. The rule is the one both worker
// binaries applied by hand before, shared through internal/resources.
func ValidateCustom_ActorDirs(_ context.Context, _ operation.Operation, fldPath *field.Path, value, _ *ateworkerpb.ActorDirs) field.ErrorList {
	return resources.ValidateActorDirs(value, fldPath)
}

// lazyRestoreFileKey is the only lazy_restore.files key supported today
// (spec section 5): ate-checkpointgofer's remote path only ever serves
// pages.img.
const lazyRestoreFileKey = "pages.img"

// ValidateCustom_LazyRestore_Capability requires exactly 32 bytes (a
// 256-bit capability, S1). The value itself never appears in the returned
// error: it is sensitive even when malformed (S8), so only its length is
// reported.
func ValidateCustom_LazyRestore_Capability(_ context.Context, _ operation.Operation, fldPath *field.Path, value, _ []byte) field.ErrorList {
	if len(value) != 32 {
		return field.ErrorList{field.Invalid(fldPath, fmt.Sprintf("%d bytes", len(value)), "must be exactly 32 bytes (256-bit capability)")}
	}
	return nil
}

// ValidateCustom_LazyRestore_ServerCertSha256 requires exactly 32 bytes (a
// SHA-256 digest, DER-encoded certificate).
func ValidateCustom_LazyRestore_ServerCertSha256(_ context.Context, _ operation.Operation, fldPath *field.Path, value, _ []byte) field.ErrorList {
	if len(value) != 32 {
		return field.ErrorList{field.Invalid(fldPath, fmt.Sprintf("%d bytes", len(value)), "must be exactly 32 bytes (SHA-256 digest)")}
	}
	return nil
}

// ValidateCustom_LazyRestore_SocketPath requires an absolute path:
// ate-checkpointgofer dials it directly, with no directory of its own to
// resolve it against.
func ValidateCustom_LazyRestore_SocketPath(_ context.Context, _ operation.Operation, fldPath *field.Path, value, _ *string) field.ErrorList {
	if !filepath.IsAbs(*value) {
		return field.ErrorList{field.Invalid(fldPath, *value, "must be an absolute path")}
	}
	return nil
}

// ValidateCustom_LazyFile_DataObject requires the plain "<name>.zstd" object
// name shape OpenReadSessionRequest.objects requires (api/objectstore/v1,
// spec section 3.1), as defense in depth: this name reaches
// ate-checkpointgofer's own config parser, which revalidates it
// independently.
func ValidateCustom_LazyFile_DataObject(_ context.Context, _ operation.Operation, fldPath *field.Path, value, _ *string) field.ErrorList {
	return validateLazyObjectName(fldPath, *value, ".zstd")
}

// ValidateCustom_LazyFile_IndexObject requires the plain "<name>.zidx"
// object name shape.
func ValidateCustom_LazyFile_IndexObject(_ context.Context, _ operation.Operation, fldPath *field.Path, value, _ *string) field.ErrorList {
	return validateLazyObjectName(fldPath, *value, ".zidx")
}

// validateLazyObjectName requires name to be a non-empty, clean base name
// (no directory separators or traversal) ending in suffix.
func validateLazyObjectName(fldPath *field.Path, name, suffix string) field.ErrorList {
	if !strings.HasSuffix(name, suffix) {
		return field.ErrorList{field.Invalid(fldPath, name, fmt.Sprintf("must end in %q", suffix))}
	}
	if name != filepath.Base(name) || name != filepath.Clean(name) {
		return field.ErrorList{field.Invalid(fldPath, name, "must be a plain object name, not a path")}
	}
	return nil
}

// ValidateCustom_LazyFile_IndexSha256 requires 64 hex characters (a 32-byte
// SHA-256 digest), the same shape ate-checkpointgofer's config.go enforces
// for the identical field.
func ValidateCustom_LazyFile_IndexSha256(_ context.Context, _ operation.Operation, fldPath *field.Path, value, _ *string) field.ErrorList {
	if len(*value) != 64 {
		return field.ErrorList{field.Invalid(fldPath, *value, "must be 64 hex characters (32-byte SHA-256)")}
	}
	if _, err := hex.DecodeString(*value); err != nil {
		return field.ErrorList{field.Invalid(fldPath, *value, "must be hex-encoded")}
	}
	return nil
}

// ValidateCustom_LazyRestore holds files to the one key
// ate-checkpointgofer's remote path supports today (spec section 5): a
// request naming any other key is rejected rather than silently ignored, so
// a future ateworker-gvisor cannot be handed a file set it does not
// understand.
func ValidateCustom_LazyRestore(_ context.Context, _ operation.Operation, fldPath *field.Path, value, _ *ateworkerpb.LazyRestore) field.ErrorList {
	var errs field.ErrorList
	for key := range value.GetFiles() {
		if key != lazyRestoreFileKey {
			errs = append(errs, field.NotSupported(fldPath.Child("files"), key, []string{lazyRestoreFileKey}))
		}
	}
	return errs
}

func createOp() operation.Operation {
	return operation.Operation{Type: operation.Create}
}

// ateDeepEqual is the deep-equal function declarative validation's generated
// code calls by name; it delegates to resources.DeepEqual.
func ateDeepEqual[T any](a, b T) bool {
	return resources.DeepEqual(a, b)
}
