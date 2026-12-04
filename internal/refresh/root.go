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
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"time"

	"github.com/securesign/tufcli/internal/editor"
	"github.com/securesign/tufcli/internal/keys"
	"github.com/securesign/tufcli/internal/utils"
	tufmeta "github.com/theupdateframework/go-tuf/v2/metadata"
)

var errLiveRootChanged = errors.New("live root.json changed during refresh")

// refreshRoot holds no dependency on the online roles' metadata or signers.
// Run holds the repository lock for the entire operation.
func refreshRoot(opts Options) (Result, error) {
	current, currentData, err := editor.LoadPublishedRoot(opts.RootPath, opts.OutDir)
	if err != nil {
		return Result{}, err
	}
	version := current.Signed.Version
	if version < 1 || version == math.MaxInt64 {
		return Result{}, fmt.Errorf("%w: invalid root version %d", editor.ErrInconsistentRepository, version)
	}
	authority := current.Signed.Roles[tufmeta.ROOT]
	if authority.Threshold < 1 || authority.Threshold > len(authority.KeyIDs) {
		return Result{}, fmt.Errorf("%w: invalid root signature threshold %d", editor.ErrInconsistentRepository, authority.Threshold)
	}
	if err := current.VerifyDelegate(tufmeta.ROOT, current); err != nil {
		return Result{}, fmt.Errorf("%w: verifying current root: %w", editor.ErrInconsistentRepository, err)
	}

	// During a retry the highest numbered root may be the next version.
	currentName := fmt.Sprintf("%d.root.json", version)
	numberedData, err := os.ReadFile(filepath.Join(opts.OutDir, currentName))
	if err != nil {
		return Result{}, fmt.Errorf("%w: reading current numbered root: %w", editor.ErrInconsistentRepository, err)
	}
	if !bytes.Equal(numberedData, currentData) {
		return Result{}, fmt.Errorf("%w: %s differs from root.json", editor.ErrInconsistentRepository, currentName)
	}

	nextVersion := version + 1
	_, highest, err := editor.FindLatestVersionedFile(opts.OutDir, "root.json")
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", editor.ErrInconsistentRepository, err)
	}
	if highest < version || highest > nextVersion {
		return Result{}, fmt.Errorf("%w: root.json is version %d, but the latest versioned root is %d",
			editor.ErrInconsistentRepository, version, highest)
	}

	result := Result{APIVersion: APIVersion, Role: tufmeta.ROOT, Result: ResultNotDue}
	now := time.Now().UTC()
	if highest == version && !due(current.Signed.Expires, now, opts.ExpirationPolicy, opts.RefreshInterval) {
		result.Root = new(roleResult(version, current.Signed.Expires))
		return result, nil
	}

	versionedPath := filepath.Join(opts.OutDir, fmt.Sprintf("%d.root.json", nextVersion))
	retry := highest == nextVersion
	var next *tufmeta.Metadata[tufmeta.RootType]
	var nextData []byte
	if retry {
		next, nextData, err = loadNextRoot(current, versionedPath, nextVersion)
	} else {
		next, nextData, err = signNextRoot(current, opts, now.Add(opts.ExpirationPolicy), nextVersion)
	}
	if err != nil {
		return Result{}, err
	}
	livePath := filepath.Join(opts.OutDir, "root.json")
	liveData, err := os.ReadFile(livePath)
	if err != nil {
		return Result{}, fmt.Errorf("could not re-read root.json: %w", err)
	}
	if !bytes.Equal(liveData, currentData) {
		return Result{}, errLiveRootChanged
	}
	// Clients follow the numbered chain. Preserve its bytes on retry, even
	// when signing could produce a different signature for the same metadata.
	if !retry {
		if err := utils.WriteFileAtomicWithMode(versionedPath, nextData, 0o644); err != nil {
			return Result{}, fmt.Errorf("publish root version %d: %w", nextVersion, err)
		}
	}
	if err := utils.WriteFileAtomicWithMode(livePath, nextData, 0o644); err != nil {
		return Result{}, fmt.Errorf("publish root.json: %w", err)
	}
	result.Result = ResultRefreshed
	result.Root = new(roleResult(next.Signed.Version, next.Signed.Expires))
	return result, nil
}

func signNextRoot(current *tufmeta.Metadata[tufmeta.RootType], opts Options, expiry time.Time, version int64) (*tufmeta.Metadata[tufmeta.RootType], []byte, error) {
	signers, err := keys.LoadSignerSetFromAll(opts.KeyPaths, opts.VaultKeyRefs, opts.GetPassphrase)
	if err != nil {
		return nil, nil, err
	}
	next := *current
	next.Signed.Version = version
	next.Signed.Expires = expiry
	authority := current.Signed.Roles[tufmeta.ROOT]
	signErr := keys.SignForRole(signers, &next, tufmeta.ROOT, authority.KeyIDs, authority.Threshold)
	if err := errors.Join(signErr, signers.Close()); err != nil {
		return nil, nil, err
	}
	if err := current.VerifyDelegate(tufmeta.ROOT, &next); err != nil {
		return nil, nil, fmt.Errorf("verify renewed root: %w", err)
	}
	data, err := next.ToBytes(false)
	if err != nil {
		return nil, nil, fmt.Errorf("serialize renewed root: %w", err)
	}
	return &next, data, nil
}

func loadNextRoot(current *tufmeta.Metadata[tufmeta.RootType], path string, version int64) (*tufmeta.Metadata[tufmeta.RootType], []byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: read next root: %w", editor.ErrInconsistentRepository, err)
	}
	next := &tufmeta.Metadata[tufmeta.RootType]{}
	if _, err := next.FromBytes(data); err != nil {
		return nil, nil, fmt.Errorf("%w: load next root: %w", editor.ErrInconsistentRepository, err)
	}
	if next.Signed.Version != version {
		return nil, nil, fmt.Errorf("%w: %s contains root version %d", editor.ErrInconsistentRepository, filepath.Base(path), next.Signed.Version)
	}

	// Refresh may change only version and expiry. Matching the rest of the
	// signed document also ensures the same authority verifies both roots.
	expected := current.Signed
	expected.Version = version
	expected.Expires = next.Signed.Expires
	want, err := json.Marshal(expected)
	if err != nil {
		return nil, nil, fmt.Errorf("serialize expected root: %w", err)
	}
	got, err := json.Marshal(next.Signed)
	if err != nil {
		return nil, nil, fmt.Errorf("serialize next root: %w", err)
	}
	if !bytes.Equal(want, got) {
		return nil, nil, fmt.Errorf("%w: %s changes signed fields other than version and expiration",
			editor.ErrInconsistentRepository, filepath.Base(path))
	}
	if err := current.VerifyDelegate(tufmeta.ROOT, next); err != nil {
		return nil, nil, fmt.Errorf("%w: verify next root: %w", editor.ErrInconsistentRepository, err)
	}
	return next, data, nil
}
