//go:build !linux

package registry

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRegistryUnsupportedPlatformFailsClosed(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "nonlinux-registry")
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore constructor compatibility error: %v", err)
	}
	if got, want := store.Path(), filepath.Join(dir, DefaultRegistryFilename); got != want {
		t.Fatalf("store.Path() = %q, want %q", got, want)
	}

	assertUnsupported := func(name string, gotErr error) {
		t.Helper()
		if !errors.Is(gotErr, ErrUnsupportedPlatform) {
			t.Fatalf("%s error = %v, want %v", name, gotErr, ErrUnsupportedPlatform)
		}
	}

	// All storage/locking public operations must fail closed on non-Linux,
	// including invalid/missing run cases, without creating files or directories.
	_, err = store.Create("run-01")
	assertUnsupported("Create(valid)", err)
	_, err = store.Create("../invalid")
	assertUnsupported("Create(invalid)", err)
	_, err = store.Get("missing-run")
	assertUnsupported("Get(missing)", err)
	_, err = store.List()
	assertUnsupported("List()", err)
	_, err = store.Update("missing-run", UpdateRequest{Status: StatusStaged})
	assertUnsupported("Update(missing)", err)
	_, err = store.InspectTempFiles()
	assertUnsupported("InspectTempFiles()", err)
	_, err = store.Recover()
	assertUnsupported("Recover()", err)

	if _, statErr := os.Lstat(dir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("non-Linux operations must not create registry directory on disk, stat err = %v", statErr)
	}

	// Non-Linux operations must fail closed BEFORE relying on store.mu as a lock substitute.
	callWithHeldMutex := func(name string, fn func() error) {
		t.Helper()
		store.mu.Lock()
		done := make(chan error, 1)
		go func() {
			done <- fn()
		}()
		select {
		case gotErr := <-done:
			store.mu.Unlock()
			assertUnsupported(name+" with held mutex", gotErr)
		case <-time.After(time.Second):
			store.mu.Unlock()
			t.Fatalf("%s blocked on in-process mutex instead of failing closed with ErrUnsupportedPlatform", name)
		}
	}

	callWithHeldMutex("Create", func() error { _, cErr := store.Create("run-mu"); return cErr })
	callWithHeldMutex("Get", func() error { _, gErr := store.Get("run-mu"); return gErr })
	callWithHeldMutex("List", func() error { _, lErr := store.List(); return lErr })
	callWithHeldMutex("Update", func() error { _, uErr := store.Update("run-mu", UpdateRequest{Status: StatusStaged}); return uErr })
	callWithHeldMutex("InspectTempFiles", func() error { _, iErr := store.InspectTempFiles(); return iErr })
	callWithHeldMutex("Recover", func() error { _, rErr := store.Recover(); return rErr })

	// Internal lock and platform helpers also fail closed directly.
	assertUnsupported("platformSupported", platformSupported())
	_, _, _, oErr := store.openExistingRegistryDirPlatform()
	assertUnsupported("openExistingRegistryDirPlatform", oErr)
	_, _, eErr := store.ensureRegistryDirPlatform()
	assertUnsupported("ensureRegistryDirPlatform", eErr)
	_, _, lErr := store.loadLockedPlatform(0)
	assertUnsupported("loadLockedPlatform", lErr)
	_, rErr := store.recoverPlatform(true)
	assertUnsupported("recoverPlatform", rErr)
	_, _, lockErr := store.acquireFileLockChecked(0)
	assertUnsupported("acquireFileLockChecked", lockErr)
	assertUnsupported("verifyLockBeforeMutation", store.verifyLockBeforeMutation(0, dirIdentity{}))
	assertUnsupported("verifyLockAfterRead", store.verifyLockAfterRead(0, dirIdentity{}))

	ops := defaultFileOps()
	_, _, ctErr := ops.createTemp(0, dir)
	assertUnsupported("ops.createTemp", ctErr)
	assertUnsupported("ops.writeAll", ops.writeAll(nil, nil))
	assertUnsupported("ops.syncFile", ops.syncFile(nil))
	assertUnsupported("ops.closeFile", ops.closeFile(nil))
	assertUnsupported("ops.rename", ops.rename(0, dir, "a", "b"))
	assertUnsupported("ops.syncDir", ops.syncDir(0, dir))
	assertUnsupported("ops.remove", ops.remove(0, dir, "a"))
}
