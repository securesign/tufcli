/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/
package refresh

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/securesign/tufcli/internal/editor"
	"github.com/securesign/tufcli/internal/keys"
	tufmeta "github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
)

func TestRefreshRootPublishesAndResumes(t *testing.T) {
	opts, roleKeys := createRepository(t, time.Now().Add(-time.Hour))
	opts.Role = tufmeta.ROOT
	opts.KeyPaths = []string{roleKeys[tufmeta.ROOT]}
	expired := &tufmeta.Metadata[tufmeta.RootType]{}
	_, err := expired.FromFile(opts.RootPath)
	mustSucceed(t, err)
	expired.Signed.Expires = time.Now().Add(-time.Hour)
	signers, err := keys.LoadSignerSet(opts.KeyPaths, nil)
	mustSucceed(t, err)
	authority := expired.Signed.Roles[tufmeta.ROOT]
	mustSucceed(t, keys.SignForRole(signers, expired, tufmeta.ROOT, authority.KeyIDs, authority.Threshold))
	mustSucceed(t, signers.Close())
	firstPath := filepath.Join(opts.OutDir, "1.root.json")
	mustSucceed(t, expired.ToFile(opts.RootPath, false))
	mustSucceed(t, expired.ToFile(firstPath, false))
	originalRoot := readRootBytes(t, opts.RootPath)
	timestampPath := filepath.Join(opts.OutDir, "timestamp.json")
	originalTimestamp := readRootBytes(t, timestampPath)

	result, err := Run(opts)
	mustSucceed(t, err)
	assertEqual(t, ResultRefreshed, result.Result)
	assertEqual(t, int64(2), result.Root.Version)
	if result.Targets != nil || result.Snapshot != nil || result.Timestamp != nil {
		t.Fatal("root refresh reported online metadata changes")
	}
	if left := time.Until(result.Root.Expires); left <= opts.ExpirationPolicy-time.Minute || left > opts.ExpirationPolicy {
		t.Fatalf("new root validity = %v, want about %v", left, opts.ExpirationPolicy)
	}
	nextPath := filepath.Join(opts.OutDir, "2.root.json")
	nextData := readRootBytes(t, nextPath)
	if !bytes.Equal(nextData, readRootBytes(t, opts.RootPath)) {
		t.Fatal("root.json and its numbered version differ")
	}
	trusted, err := trustedmetadata.New(originalRoot)
	mustSucceed(t, err)
	updated, err := trusted.UpdateRoot(nextData)
	mustSucceed(t, err)
	assertEqual(t, int64(2), updated.Signed.Version)
	if runtime.GOOS != "windows" {
		for _, path := range []string{opts.RootPath, nextPath} {
			info, err := os.Stat(path)
			mustSucceed(t, err)
			assertEqual(t, os.FileMode(0o644), info.Mode().Perm())
		}
	}

	// Simulate interruption after the numbered root became visible. Recovery
	// must finish publishing those bytes without loading a signing key.
	mustSucceed(t, os.WriteFile(opts.RootPath, originalRoot, 0o644))
	opts.KeyPaths = []string{filepath.Join(opts.OutDir, "missing.pem")}
	mustSucceed(t, os.Remove(firstPath))
	if _, err := Run(opts); !errors.Is(err, editor.ErrInconsistentRepository) {
		t.Fatalf("expected an inconsistent repository error for a missing current numbered root on retry, got %v", err)
	}
	if !bytes.Equal(originalRoot, readRootBytes(t, opts.RootPath)) || !bytes.Equal(nextData, readRootBytes(t, nextPath)) {
		t.Fatal("retry changed the repository with the current numbered root missing")
	}
	mustSucceed(t, os.WriteFile(firstPath, originalRoot, 0o644))

	resumed, err := Run(opts)
	mustSucceed(t, err)
	assertEqual(t, ResultRefreshed, resumed.Result)
	assertEqual(t, *result.Root, *resumed.Root)
	if !bytes.Equal(nextData, readRootBytes(t, opts.RootPath)) || !bytes.Equal(nextData, readRootBytes(t, nextPath)) {
		t.Fatal("retry changed the published root bytes")
	}

	mustSucceed(t, os.WriteFile(nextPath, originalRoot, 0o644))
	if _, err := Run(opts); !errors.Is(err, editor.ErrInconsistentRepository) {
		t.Fatalf("expected an inconsistent repository error for a stale numbered root before NotDue, got %v", err)
	}
	mustSucceed(t, os.WriteFile(nextPath, nextData, 0o644))

	unchanged, err := Run(opts)
	mustSucceed(t, err)
	assertEqual(t, ResultNotDue, unchanged.Result)
	assertEqual(t, *result.Root, *unchanged.Root)
	if !bytes.Equal(originalTimestamp, readRootBytes(t, timestampPath)) {
		t.Fatal("root refresh changed timestamp.json")
	}
}

func TestRefreshRootRejectsMalformedCurrentNumberedRoot(t *testing.T) {
	opts, roleKeys := createRepository(t, time.Now().Add(time.Hour))
	opts.Role = tufmeta.ROOT
	opts.KeyPaths = []string{roleKeys[tufmeta.ROOT]}
	originalRoot := readRootBytes(t, opts.RootPath)
	mustSucceed(t, os.WriteFile(filepath.Join(opts.OutDir, "1.root.json"), []byte("invalid root"), 0o644))

	if _, err := Run(opts); !errors.Is(err, editor.ErrInconsistentRepository) {
		t.Fatalf("expected an inconsistent repository error for a malformed current numbered root, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(opts.OutDir, "2.root.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected next numbered root after rejecting the current root: %v", err)
	}
	if !bytes.Equal(originalRoot, readRootBytes(t, opts.RootPath)) {
		t.Fatal("refresh changed root.json after rejecting the current numbered root")
	}
}

func TestRefreshRootRejectsNextVersionWithoutValidSignatures(t *testing.T) {
	opts, roleKeys := createRepository(t, time.Now().Add(time.Hour))
	opts.Role = tufmeta.ROOT
	opts.KeyPaths = []string{roleKeys[tufmeta.ROOT]}
	originalRoot := readRootBytes(t, opts.RootPath)
	next := &tufmeta.Metadata[tufmeta.RootType]{}
	_, err := next.FromBytes(originalRoot)
	mustSucceed(t, err)
	next.Signed.Version++
	next.ClearSignatures()
	nextPath := filepath.Join(opts.OutDir, "2.root.json")
	mustSucceed(t, next.ToFile(nextPath, false))
	candidate := readRootBytes(t, nextPath)

	if _, err := Run(opts); !errors.Is(err, editor.ErrInconsistentRepository) {
		t.Fatalf("expected an inconsistent repository error for an unsigned next root, got %v", err)
	}
	if !bytes.Equal(originalRoot, readRootBytes(t, opts.RootPath)) || !bytes.Equal(candidate, readRootBytes(t, nextPath)) {
		t.Fatal("refresh changed the repository after rejecting the next root")
	}
}

func TestRefreshRootRejectsSignedAuthorityChange(t *testing.T) {
	opts, roleKeys := createRepository(t, time.Now().Add(time.Hour))
	opts.Role = tufmeta.ROOT
	opts.KeyPaths = []string{roleKeys[tufmeta.ROOT]}
	originalRoot := readRootBytes(t, opts.RootPath)
	next := &tufmeta.Metadata[tufmeta.RootType]{}
	_, err := next.FromBytes(originalRoot)
	mustSucceed(t, err)
	next.Signed.Version++
	next.Signed.Roles[tufmeta.TIMESTAMP] = next.Signed.Roles[tufmeta.TARGETS]
	signers, err := keys.LoadSignerSet(opts.KeyPaths, nil)
	mustSucceed(t, err)
	root := next.Signed.Roles[tufmeta.ROOT]
	mustSucceed(t, keys.SignForRole(signers, next, tufmeta.ROOT, root.KeyIDs, root.Threshold))
	mustSucceed(t, signers.Close())
	mustSucceed(t, next.ToFile(filepath.Join(opts.OutDir, "2.root.json"), false))

	if _, err := Run(opts); !errors.Is(err, editor.ErrInconsistentRepository) {
		t.Fatalf("expected an inconsistent repository error for a signed authority change, got %v", err)
	}
	if !bytes.Equal(originalRoot, readRootBytes(t, opts.RootPath)) {
		t.Fatal("refresh promoted a root with modified authority")
	}
}

func TestRefreshRootRejectsOnlineSigner(t *testing.T) {
	opts, roleKeys := createRepository(t, time.Now().Add(time.Hour))
	opts.Role = tufmeta.ROOT
	opts.KeyPaths = []string{roleKeys[tufmeta.TARGETS]}
	originalRoot := readRootBytes(t, opts.RootPath)
	_, err := Run(opts)
	var signerErr *keys.RoleSignerError
	if !errors.As(err, &signerErr) || signerErr.Role != tufmeta.ROOT {
		t.Fatalf("expected an unauthorized root signer error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(opts.OutDir, "2.root.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected numbered root after rejecting signer: %v", err)
	}
	if !bytes.Equal(originalRoot, readRootBytes(t, opts.RootPath)) {
		t.Fatal("refresh changed root.json after rejecting signer")
	}
}

func readRootBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	mustSucceed(t, err)
	return data
}
