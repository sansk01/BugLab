//go:build linux

package registry

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func countOpenFDsInDir(t *testing.T, prefix string) int {
	t.Helper()

	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("ReadDir /proc/self/fd error: %v", err)
	}
	var count int
	for _, e := range entries {
		target, lErr := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if lErr == nil && (target == prefix || strings.HasPrefix(target, prefix+string(filepath.Separator))) {
			count++
		}
	}
	return count
}

func assertRegistryFlockUnlocked(t *testing.T, lockPath string) {
	t.Helper()

	fd, err := syscall.Open(lockPath, syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("Open lockfile %q for flock probe error: %v", lockPath, err)
	}
	defer syscall.Close(fd)

	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("expected flock on %q to be released, got %v", lockPath, err)
	}
	_ = syscall.Flock(fd, syscall.LOCK_UN)
}

func TestRegistryLinuxSymlinkAndDirectoryPinning(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	outsideFile := filepath.Join(root, "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("outside-secret"), 0o600); err != nil {
		t.Fatalf("WriteFile outsideFile error: %v", err)
	}
	assertOutsideIntact := func() {
		t.Helper()
		b, err := os.ReadFile(outsideFile)
		if err != nil || !bytes.Equal(b, []byte("outside-secret")) {
			t.Fatalf("outsideFile altered: %q err=%v", b, err)
		}
	}

	// 1. Symlinked existing registry directory rejected at NewStore.
	realDir := filepath.Join(root, "real-reg")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatalf("MkdirAll realDir error: %v", err)
	}
	symDir := filepath.Join(root, "sym-reg")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatalf("Symlink symDir error: %v", err)
	}
	if _, err := NewStore(symDir); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("NewStore(symDir) error = %v, want %v", err, ErrSymlinkEscape)
	}

	// 2. Symlinked ancestor directory rejected even when final directory does not yet exist.
	symParent := filepath.Join(root, "sym-parent")
	if err := os.Symlink(realDir, symParent); err != nil {
		t.Fatalf("Symlink symParent error: %v", err)
	}
	if _, err := NewStore(filepath.Join(symParent, "sub-reg")); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("NewStore(symlinked ancestor) error = %v, want %v", err, ErrSymlinkEscape)
	}

	// 3. Non-directory path component rejected.
	if _, err := NewStore(filepath.Join(outsideFile, "reg")); !errors.Is(err, ErrInvalidBaseDir) {
		t.Fatalf("NewStore(file ancestor) error = %v, want %v", err, ErrInvalidBaseDir)
	}
	if _, err := NewStore(outsideFile); !errors.Is(err, ErrInvalidBaseDir) {
		t.Fatalf("NewStore(regular file) error = %v, want %v", err, ErrInvalidBaseDir)
	}

	// 4. Runtime swap of directory to symlink or different directory inode rejected.
	liveDir := filepath.Join(root, "live-reg")
	store, err := NewStore(liveDir)
	if err != nil {
		t.Fatalf("NewStore(liveDir) error: %v", err)
	}
	if _, err := store.Create("run-pin-01"); err != nil {
		t.Fatalf("Create error: %v", err)
	}
	if err := os.Rename(liveDir, filepath.Join(root, "live-reg-moved")); err != nil {
		t.Fatalf("Rename liveDir error: %v", err)
	}
	if err := os.Symlink(realDir, liveDir); err != nil {
		t.Fatalf("Symlink liveDir error: %v", err)
	}
	if _, err := store.Get("run-pin-01"); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("Get after symlink dir swap error = %v, want %v", err, ErrSymlinkEscape)
	}
	_ = os.Remove(liveDir)

	if err := os.MkdirAll(liveDir, 0o700); err != nil {
		t.Fatalf("MkdirAll replacement liveDir error: %v", err)
	}
	if _, err := store.Get("run-pin-01"); !errors.Is(err, ErrDirIdentityChanged) {
		t.Fatalf("Get after inode swap error = %v, want %v", err, ErrDirIdentityChanged)
	}
	if _, err := store.Create("run-pin-02"); !errors.Is(err, ErrDirIdentityChanged) {
		t.Fatalf("Create after inode swap error = %v, want %v", err, ErrDirIdentityChanged)
	}

	// 5. Mid-validation directory swap inside openExistingRegistryDirPlatform.
	midDir := filepath.Join(root, "mid-reg")
	midStore, err := NewStore(midDir)
	if err != nil {
		t.Fatalf("NewStore(midDir) error: %v", err)
	}
	if _, err := midStore.Create("run-mid-01"); err != nil {
		t.Fatalf("Create midDir error: %v", err)
	}
	midStore.hooks = &registryHooks{
		beforeDirVerify: func() {
			_ = os.Rename(midDir, filepath.Join(root, "mid-reg-old"))
			_ = os.MkdirAll(midDir, 0o700)
		},
	}
	if _, err := midStore.Get("run-mid-01"); !errors.Is(err, ErrDirIdentityChanged) {
		t.Fatalf("expected ErrDirIdentityChanged on mid-validation swap, got %v", err)
	}
	midStore.hooks = nil
	if openFDs := countOpenFDsInDir(t, midDir) + countOpenFDsInDir(t, filepath.Join(root, "mid-reg-old")); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after midDir swap, got %d", openFDs)
	}

	// 5b. Mid-validation directory swap inside ensureRegistryDirPlatform during initial Create.
	createMidDir := filepath.Join(root, "create-mid-reg")
	createMidOld := filepath.Join(root, "create-mid-reg-old")
	createMidStore, err := NewStore(createMidDir)
	if err != nil {
		t.Fatalf("NewStore(createMidDir) error: %v", err)
	}
	createMidStore.hooks = &registryHooks{
		beforeDirVerify: func() {
			_ = os.Rename(createMidDir, createMidOld)
			_ = os.MkdirAll(createMidDir, 0o700)
		},
	}
	if _, err := createMidStore.Create("run-create-mid"); !errors.Is(err, ErrDirIdentityChanged) {
		t.Fatalf("expected ErrDirIdentityChanged on Create dir swap, got %v", err)
	}
	createMidStore.hooks = nil
	if openFDs := countOpenFDsInDir(t, createMidDir) + countOpenFDsInDir(t, createMidOld); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after Create dir swap, got %d", openFDs)
	}

	// 5c. Runtime directory swap rejects List, Update, and Recover with ErrDirIdentityChanged.
	swapOpsDir := filepath.Join(root, "swap-ops-reg")
	swapOpsOld := filepath.Join(root, "swap-ops-reg-old")
	swapOpsStore, err := NewStore(swapOpsDir)
	if err != nil {
		t.Fatalf("NewStore(swapOpsDir) error: %v", err)
	}
	if _, err := swapOpsStore.Create("run-swap-ops"); err != nil {
		t.Fatalf("Create swapOpsDir error: %v", err)
	}
	if err := os.Rename(swapOpsDir, swapOpsOld); err != nil {
		t.Fatalf("Rename swapOpsDir error: %v", err)
	}
	if err := os.MkdirAll(swapOpsDir, 0o700); err != nil {
		t.Fatalf("MkdirAll replacement swapOpsDir error: %v", err)
	}
	if _, err := swapOpsStore.List(); !errors.Is(err, ErrDirIdentityChanged) {
		t.Fatalf("List on swapped dir error = %v, want %v", err, ErrDirIdentityChanged)
	}
	if _, err := swapOpsStore.Update("run-swap-ops", UpdateRequest{Status: StatusStaged}); !errors.Is(err, ErrDirIdentityChanged) {
		t.Fatalf("Update on swapped dir error = %v, want %v", err, ErrDirIdentityChanged)
	}
	if _, err := swapOpsStore.Recover(); !errors.Is(err, ErrDirIdentityChanged) {
		t.Fatalf("Recover on swapped dir error = %v, want %v", err, ErrDirIdentityChanged)
	}
	if openFDs := countOpenFDsInDir(t, swapOpsDir) + countOpenFDsInDir(t, swapOpsOld); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after swapOpsDir failures, got %d", openFDs)
	}

	// 6. Symlinked registry.json rejected across Get, List, Create, Update, and Recover without reading or overwriting outsideFile.
	fileSymDir := filepath.Join(root, "file-sym-reg")
	if err := os.MkdirAll(fileSymDir, 0o700); err != nil {
		t.Fatalf("MkdirAll fileSymDir error: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(fileSymDir, DefaultRegistryFilename)); err != nil {
		t.Fatalf("Symlink registry.json error: %v", err)
	}
	fileSymStore, err := NewStore(fileSymDir)
	if err != nil {
		t.Fatalf("NewStore(fileSymDir) error: %v", err)
	}
	if _, err := fileSymStore.Get("run-01"); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("Get symlinked registry.json error = %v, want %v", err, ErrSymlinkEscape)
	}
	if _, err := fileSymStore.List(); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("List symlinked registry.json error = %v, want %v", err, ErrSymlinkEscape)
	}
	if _, err := fileSymStore.Create("run-01"); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("Create symlinked registry.json error = %v, want %v", err, ErrSymlinkEscape)
	}
	if _, err := fileSymStore.Update("run-01", UpdateRequest{Status: StatusStaged}); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("Update symlinked registry.json error = %v, want %v", err, ErrSymlinkEscape)
	}
	if _, err := fileSymStore.Recover(); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("Recover symlinked registry.json error = %v, want %v", err, ErrSymlinkEscape)
	}
	assertOutsideIntact()

	// 7. Hardlinked registry.json and .registry.lock rejected with ErrInsecurePermissions (st.Nlink != 1).
	hlRegDir := filepath.Join(root, "hardlink-reg")
	if err := os.MkdirAll(hlRegDir, 0o700); err != nil {
		t.Fatalf("MkdirAll hlRegDir error: %v", err)
	}
	hlRegTarget := filepath.Join(root, "hl-reg-target.json")
	hlPayload := []byte(`{"version":1,"runs":{}}`)
	if err := os.WriteFile(hlRegTarget, hlPayload, 0o600); err != nil {
		t.Fatalf("WriteFile hlRegTarget error: %v", err)
	}
	if err := os.Link(hlRegTarget, filepath.Join(hlRegDir, DefaultRegistryFilename)); err != nil {
		t.Fatalf("Link hardlinked registry.json error: %v", err)
	}
	hlRegStore, err := NewStore(hlRegDir)
	if err != nil {
		t.Fatalf("NewStore(hlRegDir) error: %v", err)
	}
	if _, err := hlRegStore.Get("run-01"); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Get hardlinked registry.json error = %v, want %v", err, ErrInsecurePermissions)
	}
	if _, err := hlRegStore.List(); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("List hardlinked registry.json error = %v, want %v", err, ErrInsecurePermissions)
	}
	if _, err := hlRegStore.Create("run-01"); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Create hardlinked registry.json error = %v, want %v", err, ErrInsecurePermissions)
	}
	if _, err := hlRegStore.Update("run-01", UpdateRequest{Status: StatusStaged}); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Update hardlinked registry.json error = %v, want %v", err, ErrInsecurePermissions)
	}
	if _, err := hlRegStore.Recover(); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Recover hardlinked registry.json error = %v, want %v", err, ErrInsecurePermissions)
	}
	gotHLPayload, err := os.ReadFile(hlRegTarget)
	if err != nil || !bytes.Equal(gotHLPayload, hlPayload) {
		t.Fatalf("hardlink target modified: got=%q err=%v", gotHLPayload, err)
	}
	if openFDs := countOpenFDsInDir(t, hlRegDir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after hardlinked registry.json rejection, got %d", openFDs)
	}

	hlLockDir := filepath.Join(root, "hardlink-lock-reg")
	if err := os.MkdirAll(hlLockDir, 0o700); err != nil {
		t.Fatalf("MkdirAll hlLockDir error: %v", err)
	}
	hlLockTarget := filepath.Join(root, "hl-lock-target")
	if err := os.WriteFile(hlLockTarget, []byte("lock"), 0o600); err != nil {
		t.Fatalf("WriteFile hlLockTarget error: %v", err)
	}
	if err := os.Link(hlLockTarget, filepath.Join(hlLockDir, lockFileName)); err != nil {
		t.Fatalf("Link hardlinked .registry.lock error: %v", err)
	}
	hlLockStore, err := NewStore(hlLockDir)
	if err != nil {
		t.Fatalf("NewStore(hlLockDir) error: %v", err)
	}
	if _, err := hlLockStore.Create("run-01"); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Create hardlinked .registry.lock error = %v, want %v", err, ErrInsecurePermissions)
	}
	if _, err := hlLockStore.Get("run-01"); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Get hardlinked .registry.lock error = %v, want %v", err, ErrInsecurePermissions)
	}
	if _, err := hlLockStore.Recover(); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Recover hardlinked .registry.lock error = %v, want %v", err, ErrInsecurePermissions)
	}
	if openFDs := countOpenFDsInDir(t, hlLockDir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after hardlinked .registry.lock rejection, got %d", openFDs)
	}
}

func TestRegistryLinuxFIFORejectionAndPermissions(t *testing.T) {
	t.Parallel()

	root := t.TempDir()

	// 1. FIFO at registry.json must fail non-blockingly with ErrNotRegularFile.
	fifoDir := filepath.Join(root, "fifo-reg")
	if err := os.MkdirAll(fifoDir, 0o700); err != nil {
		t.Fatalf("MkdirAll fifoDir error: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(fifoDir, DefaultRegistryFilename), 0o600); err != nil {
		t.Fatalf("Mkfifo registry.json error: %v", err)
	}
	fifoStore, err := NewStore(fifoDir)
	if err != nil {
		t.Fatalf("NewStore(fifoDir) error: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, gErr := fifoStore.Get("run-01")
		done <- gErr
	}()
	select {
	case gErr := <-done:
		if !errors.Is(gErr, ErrNotRegularFile) {
			t.Fatalf("Get on FIFO registry.json error = %v, want %v", gErr, ErrNotRegularFile)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Get blocked on FIFO registry.json")
	}
	if openFDs := countOpenFDsInDir(t, fifoDir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs in fifoDir, got %d", openFDs)
	}

	// 2. FIFO at .registry.lock must fail non-blockingly with ErrNotRegularFile.
	lockFIFODir := filepath.Join(root, "lock-fifo-reg")
	if err := os.MkdirAll(lockFIFODir, 0o700); err != nil {
		t.Fatalf("MkdirAll lockFIFODir error: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(lockFIFODir, lockFileName), 0o600); err != nil {
		t.Fatalf("Mkfifo .registry.lock error: %v", err)
	}
	lockFIFOStore, err := NewStore(lockFIFODir)
	if err != nil {
		t.Fatalf("NewStore(lockFIFODir) error: %v", err)
	}
	doneLock := make(chan error, 1)
	go func() {
		_, cErr := lockFIFOStore.Create("run-01")
		doneLock <- cErr
	}()
	select {
	case cErr := <-doneLock:
		if !errors.Is(cErr, ErrNotRegularFile) {
			t.Fatalf("Create on FIFO lockfile error = %v, want %v", cErr, ErrNotRegularFile)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Create blocked on FIFO .registry.lock")
	}
	if openFDs := countOpenFDsInDir(t, lockFIFODir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs in lockFIFODir, got %d", openFDs)
	}

	// 3. Symlinked .registry.lock rejected without touching target.
	outsideTarget := filepath.Join(root, "outside-lock-target.txt")
	if err := os.WriteFile(outsideTarget, []byte("keep-intact"), 0o600); err != nil {
		t.Fatalf("WriteFile outsideTarget error: %v", err)
	}
	symLockDir := filepath.Join(root, "sym-lock-reg")
	if err := os.MkdirAll(symLockDir, 0o700); err != nil {
		t.Fatalf("MkdirAll symLockDir error: %v", err)
	}
	if err := os.Symlink(outsideTarget, filepath.Join(symLockDir, lockFileName)); err != nil {
		t.Fatalf("Symlink .registry.lock error: %v", err)
	}
	symLockStore, err := NewStore(symLockDir)
	if err != nil {
		t.Fatalf("NewStore(symLockDir) error: %v", err)
	}
	if _, err := symLockStore.Create("run-01"); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("Create on symlinked lockfile error = %v, want %v", err, ErrSymlinkEscape)
	}
	gotOutside, err := os.ReadFile(outsideTarget)
	if err != nil || !bytes.Equal(gotOutside, []byte("keep-intact")) {
		t.Fatalf("outside target modified via symlinked lockfile: %q err=%v", gotOutside, err)
	}

	// 4. Restrictive permissions enforced for directory, registry.json, .registry.lock, and temp files.
	permDir := filepath.Join(root, "perm-reg")
	if err := os.MkdirAll(permDir, 0o700); err != nil {
		t.Fatalf("MkdirAll permDir error: %v", err)
	}
	if err := os.Chmod(permDir, 0o755); err != nil {
		t.Fatalf("Chmod permDir error: %v", err)
	}
	if _, err := NewStore(permDir); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("NewStore on 0755 dir error = %v, want %v", err, ErrInsecurePermissions)
	}
	if err := os.Chmod(permDir, 0o700); err != nil {
		t.Fatalf("Chmod permDir 0700 error: %v", err)
	}
	permStore, err := NewStore(permDir)
	if err != nil {
		t.Fatalf("NewStore(permDir) error: %v", err)
	}
	var tempPermChecked bool
	permStore.hooks = &registryHooks{
		beforeRename: func() {
			matches, gErr := filepath.Glob(filepath.Join(permDir, ".registry-*.tmp"))
			if gErr != nil || len(matches) != 1 {
				t.Errorf("expected 1 temp file before rename, got %v err=%v", matches, gErr)
				return
			}
			info, sErr := os.Stat(matches[0])
			if sErr != nil {
				t.Errorf("Stat temp file error: %v", sErr)
				return
			}
			if info.Mode().Perm() != 0o600 {
				t.Errorf("temp file perm = %o, want 0600", info.Mode().Perm())
			}
			tempPermChecked = true
		},
	}
	if _, err := permStore.Create("run-perm-01"); err != nil {
		t.Fatalf("Create permStore error: %v", err)
	}
	permStore.hooks = nil
	if !tempPermChecked {
		t.Fatal("expected beforeRename temp permission check to run")
	}

	lockInfo, err := os.Stat(filepath.Join(permDir, lockFileName))
	if err != nil || lockInfo.Mode().Perm() != 0o600 {
		t.Fatalf("lockfile mode = %v err = %v, want 0600", lockInfo, err)
	}

	// Permissive runtime directory permissions (0755) rejected across List, Update, and Recover.
	if err := os.Chmod(permDir, 0o755); err != nil {
		t.Fatalf("Chmod permDir 0755 error: %v", err)
	}
	if _, err := permStore.List(); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("List on 0755 dir error = %v, want %v", err, ErrInsecurePermissions)
	}
	if _, err := permStore.Update("run-perm-01", UpdateRequest{Status: StatusStaged}); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Update on 0755 dir error = %v, want %v", err, ErrInsecurePermissions)
	}
	if _, err := permStore.Recover(); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Recover on 0755 dir error = %v, want %v", err, ErrInsecurePermissions)
	}
	if err := os.Chmod(permDir, 0o700); err != nil {
		t.Fatalf("restore permDir 0700 error: %v", err)
	}

	if err := os.Chmod(permStore.Path(), 0o644); err != nil {
		t.Fatalf("Chmod registry.json 0644 error: %v", err)
	}
	if _, err := permStore.Get("run-perm-01"); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Get on 0644 registry.json error = %v, want %v", err, ErrInsecurePermissions)
	}
	if _, err := permStore.List(); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("List on 0644 registry.json error = %v, want %v", err, ErrInsecurePermissions)
	}
	if _, err := permStore.Update("run-perm-01", UpdateRequest{Status: StatusStaged}); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Update on 0644 registry.json error = %v, want %v", err, ErrInsecurePermissions)
	}
	if _, err := permStore.Recover(); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Recover on 0644 registry.json error = %v, want %v", err, ErrInsecurePermissions)
	}
	if err := os.Chmod(permStore.Path(), 0o600); err != nil {
		t.Fatalf("restore registry.json 0600 error: %v", err)
	}
	if err := os.Chmod(filepath.Join(permDir, lockFileName), 0o644); err != nil {
		t.Fatalf("Chmod lockfile 0644 error: %v", err)
	}
	if _, err := permStore.Get("run-perm-01"); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Get on 0644 lockfile error = %v, want %v", err, ErrInsecurePermissions)
	}
	if err := os.Chmod(filepath.Join(permDir, lockFileName), 0o600); err != nil {
		t.Fatalf("restore lockfile 0600 error: %v", err)
	}

	// 4b. Mode 0700 (owner execute bit) must also be rejected on registry.json, .registry.lock, and .tmp files (<= 0600).
	if err := os.Chmod(permStore.Path(), 0o700); err != nil {
		t.Fatalf("Chmod registry.json 0700 error: %v", err)
	}
	if _, err := permStore.Get("run-perm-01"); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Get on 0700 registry.json error = %v, want %v", err, ErrInsecurePermissions)
	}
	if _, err := permStore.List(); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("List on 0700 registry.json error = %v, want %v", err, ErrInsecurePermissions)
	}
	if _, err := permStore.Update("run-perm-01", UpdateRequest{Status: StatusStaged}); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Update on 0700 registry.json error = %v, want %v", err, ErrInsecurePermissions)
	}
	if _, err := permStore.Recover(); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Recover on 0700 registry.json error = %v, want %v", err, ErrInsecurePermissions)
	}
	if err := os.Chmod(permStore.Path(), 0o600); err != nil {
		t.Fatalf("restore registry.json 0600 after 0700 test error: %v", err)
	}

	if err := os.Chmod(filepath.Join(permDir, lockFileName), 0o700); err != nil {
		t.Fatalf("Chmod lockfile 0700 error: %v", err)
	}
	if _, err := permStore.Get("run-perm-01"); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Get on 0700 lockfile error = %v, want %v", err, ErrInsecurePermissions)
	}
	if _, err := permStore.Create("run-perm-02"); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Create on 0700 lockfile error = %v, want %v", err, ErrInsecurePermissions)
	}
	if _, err := permStore.Recover(); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("Recover on 0700 lockfile error = %v, want %v", err, ErrInsecurePermissions)
	}
	if err := os.Chmod(filepath.Join(permDir, lockFileName), 0o600); err != nil {
		t.Fatalf("restore lockfile 0600 after 0700 test error: %v", err)
	}

	// Valid 0600 operation still succeeds after 0700 restorations.
	if _, err := permStore.Update("run-perm-01", UpdateRequest{Status: StatusStaged}); err != nil {
		t.Fatalf("valid 0600 Update error: %v", err)
	}

	// 5. Unsafe symlink/FIFO/0644/0700 temp artifacts during Recover are preserved safely without blocking, following, or deleting.
	symTmpPath := filepath.Join(permDir, ".registry-sym.tmp")
	if err := os.Symlink(outsideTarget, symTmpPath); err != nil {
		t.Fatalf("Symlink .tmp error: %v", err)
	}
	fifoTmpPath := filepath.Join(permDir, ".registry-fifo.tmp")
	if err := syscall.Mkfifo(fifoTmpPath, 0o600); err != nil {
		t.Fatalf("Mkfifo .tmp error: %v", err)
	}
	permTmpPath := filepath.Join(permDir, ".registry-perm644.tmp")
	if err := os.WriteFile(permTmpPath, []byte(`{"version":1,"runs":{}}`), 0o644); err != nil {
		t.Fatalf("WriteFile perm644 .tmp error: %v", err)
	}
	if err := os.Chmod(permTmpPath, 0o644); err != nil {
		t.Fatalf("Chmod perm644 .tmp error: %v", err)
	}
	// Put an exact live replica in a 0700 temp file to verify 0700 rejection prevents treating it as cleanable.
	liveBytesFor700, err := os.ReadFile(permStore.Path())
	if err != nil {
		t.Fatalf("ReadFile permStore live error: %v", err)
	}
	perm700TmpPath := filepath.Join(permDir, ".registry-perm700.tmp")
	if err := os.WriteFile(perm700TmpPath, liveBytesFor700, 0o600); err != nil {
		t.Fatalf("WriteFile perm700 .tmp error: %v", err)
	}
	if err := os.Chmod(perm700TmpPath, 0o700); err != nil {
		t.Fatalf("Chmod perm700 .tmp error: %v", err)
	}
	rep, err := permStore.Recover()
	if err != nil {
		t.Fatalf("Recover with symlink/FIFO/0644/0700 temp artifacts error: %v", err)
	}
	if len(rep.CleanedTempFiles) != 0 || len(rep.PreservedTempFiles) != 4 {
		t.Fatalf("expected 4 preserved unsafe temp artifacts, got %+v", rep)
	}
	for _, f := range rep.TempFiles {
		if f.Name == ".registry-perm700.tmp" && f.Status != TempPreservedAmbiguous {
			t.Fatalf("0700 temp file finding status = %s, want %s (%+v)", f.Status, TempPreservedAmbiguous, f)
		}
	}
	for _, keep := range []string{symTmpPath, fifoTmpPath, permTmpPath, perm700TmpPath} {
		if _, err := os.Lstat(keep); err != nil {
			t.Fatalf("unsafe temp artifact %q should remain preserved on disk: %v", keep, err)
		}
	}
	gotOutsideAfterRecover, err := os.ReadFile(outsideTarget)
	if err != nil || !bytes.Equal(gotOutsideAfterRecover, []byte("keep-intact")) {
		t.Fatalf("outside target modified during Recover: %q err=%v", gotOutsideAfterRecover, err)
	}
	if openFDs := countOpenFDsInDir(t, permDir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after Recover with unsafe temps, got %d", openFDs)
	}
}

func TestRegistryLinuxLockIntegrityAndFDLeaks(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	outsideFile := filepath.Join(root, "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("untouched"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	dir := filepath.Join(root, "lock-integrity")
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore error: %v", err)
	}
	if _, err := store.Create("run-base"); err != nil {
		t.Fatalf("Create run-base error: %v", err)
	}
	beforeBytes, err := os.ReadFile(store.Path())
	if err != nil {
		t.Fatalf("ReadFile before error: %v", err)
	}
	lockPath := filepath.Join(dir, lockFileName)

	// 1. Transient single lock replacement during beforeLockVerify retries and succeeds cleanly.
	var swapOnce sync.Once
	store.hooks = &registryHooks{
		beforeLockVerify: func() {
			swapOnce.Do(func() {
				_ = os.Remove(lockPath)
				_ = os.WriteFile(lockPath, []byte("transient"), 0o600)
			})
		},
	}
	if _, err := store.Get("run-base"); err != nil {
		t.Fatalf("expected transient lock swap retry to succeed, got %v", err)
	}
	store.hooks = nil
	if openFDs := countOpenFDsInDir(t, dir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after transient lock retry, got %d", openFDs)
	}

	// 2. Continuous regular-file churn during beforeLockVerify fails with ErrLockConflict and zero FD leaks.
	store.hooks = &registryHooks{
		beforeLockVerify: func() {
			_ = os.Remove(lockPath)
			_ = os.WriteFile(lockPath, []byte("churn"), 0o600)
		},
	}
	if _, err := store.Update("run-base", UpdateRequest{Status: StatusStaged}); !errors.Is(err, ErrLockConflict) {
		t.Fatalf("continuous lock churn error = %v, want %v", err, ErrLockConflict)
	}
	store.hooks = nil
	if openFDs := countOpenFDsInDir(t, dir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after churn failure, got %d", openFDs)
	}

	// 3. Symlink and FIFO swaps during beforeLockVerify fail cleanly with zero FD leaks.
	store.hooks = &registryHooks{
		beforeLockVerify: func() {
			_ = os.Remove(lockPath)
			_ = os.Symlink(outsideFile, lockPath)
		},
	}
	if _, err := store.Get("run-base"); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("symlink swap beforeLockVerify error = %v, want %v", err, ErrSymlinkEscape)
	}
	store.hooks = nil
	_ = os.Remove(lockPath)
	if openFDs := countOpenFDsInDir(t, dir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after symlink failure, got %d", openFDs)
	}

	store.hooks = &registryHooks{
		beforeLockVerify: func() {
			_ = os.Remove(lockPath)
			_ = syscall.Mkfifo(lockPath, 0o600)
		},
	}
	if _, err := store.Get("run-base"); !errors.Is(err, ErrNotRegularFile) {
		t.Fatalf("FIFO swap beforeLockVerify error = %v, want %v", err, ErrNotRegularFile)
	}
	store.hooks = nil
	_ = os.Remove(lockPath)
	if openFDs := countOpenFDsInDir(t, dir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after FIFO beforeLockVerify failure, got %d", openFDs)
	}

	// 3b. Symlink and FIFO replacements during Recover directory scan abort cleanly.
	store.hooks = &registryHooks{
		whileReadingDir: func() {
			_ = os.Remove(lockPath)
			_ = os.Symlink(outsideFile, lockPath)
		},
	}
	if _, err := store.Recover(); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("Recover symlink swap whileReadingDir error = %v, want %v", err, ErrSymlinkEscape)
	}
	store.hooks = nil
	_ = os.Remove(lockPath)
	if openFDs := countOpenFDsInDir(t, dir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after Recover symlink swap abort, got %d", openFDs)
	}

	store.hooks = &registryHooks{
		whileReadingDir: func() {
			_ = os.Remove(lockPath)
			_ = syscall.Mkfifo(lockPath, 0o600)
		},
	}
	if _, err := store.Recover(); !errors.Is(err, ErrNotRegularFile) {
		t.Fatalf("Recover FIFO swap whileReadingDir error = %v, want %v", err, ErrNotRegularFile)
	}
	store.hooks = nil
	_ = os.Remove(lockPath)
	if openFDs := countOpenFDsInDir(t, dir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after Recover FIFO swap abort, got %d", openFDs)
	}
	if _, err := store.Get("run-base"); err != nil {
		t.Fatalf("subsequent Get after Recover aborts failed: %v", err)
	}

	// 4. Lock replacement after lock acquire aborts Get, List, Create, Update, and Recover.
	replaceLock := func() {
		_ = os.Remove(lockPath)
		_ = os.WriteFile(lockPath, []byte("rogue"), 0o600)
	}
	store.hooks = &registryHooks{afterLockAcquire: replaceLock}
	if _, err := store.Get("run-base"); !errors.Is(err, ErrLockConflict) {
		t.Fatalf("Get after lock replacement error = %v, want %v", err, ErrLockConflict)
	}
	if _, err := store.List(); !errors.Is(err, ErrLockConflict) {
		t.Fatalf("List after lock replacement error = %v, want %v", err, ErrLockConflict)
	}
	if _, err := store.Create("run-blocked"); !errors.Is(err, ErrLockConflict) {
		t.Fatalf("Create after lock replacement error = %v, want %v", err, ErrLockConflict)
	}
	if _, err := store.Update("run-base", UpdateRequest{Status: StatusStaged}); !errors.Is(err, ErrLockConflict) {
		t.Fatalf("Update after lock replacement error = %v, want %v", err, ErrLockConflict)
	}
	if _, err := store.Recover(); !errors.Is(err, ErrLockConflict) {
		t.Fatalf("Recover after lock replacement error = %v, want %v", err, ErrLockConflict)
	}
	if _, err := store.InspectTempFiles(); !errors.Is(err, ErrLockConflict) {
		t.Fatalf("InspectTempFiles after lock replacement error = %v, want %v", err, ErrLockConflict)
	}
	store.hooks = nil
	if openFDs := countOpenFDsInDir(t, dir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after afterLockAcquire failures, got %d", openFDs)
	}

	// 4b. InspectTempFiles detects lock replacement during beforeReadFile temp scan and leaks 0 FDs.
	inspectTmpPath := filepath.Join(dir, ".registry-inspect-swap.tmp")
	if err := os.WriteFile(inspectTmpPath, beforeBytes, 0o600); err != nil {
		t.Fatalf("WriteFile inspectTmpPath error: %v", err)
	}
	store.hooks = &registryHooks{
		beforeReadFile: func(name string) {
			if name == ".registry-inspect-swap.tmp" {
				replaceLock()
			}
		},
	}
	if _, err := store.InspectTempFiles(); !errors.Is(err, ErrLockConflict) {
		t.Fatalf("InspectTempFiles with lock swap beforeReadFile error = %v, want %v", err, ErrLockConflict)
	}
	store.hooks = nil
	_ = os.Remove(inspectTmpPath)
	if openFDs := countOpenFDsInDir(t, dir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after InspectTempFiles beforeReadFile failure, got %d", openFDs)
	}

	// 5. Lock deletion/replacement right before rename aborts write, cleans temp file, and preserves registry.json.
	store.hooks = &registryHooks{
		beforeRename: func() {
			_ = os.Remove(lockPath)
		},
	}
	if _, err := store.Update("run-base", UpdateRequest{Status: StatusStaged}); !errors.Is(err, ErrLockConflict) {
		t.Fatalf("Update with lock deleted beforeRename error = %v, want %v", err, ErrLockConflict)
	}
	store.hooks = nil
	afterBytes, err := os.ReadFile(store.Path())
	if err != nil || !bytes.Equal(afterBytes, beforeBytes) {
		t.Fatalf("registry.json modified after pre-rename lock compromise")
	}
	if matches, _ := filepath.Glob(filepath.Join(dir, ".registry-*.tmp")); len(matches) != 0 {
		t.Fatalf("expected temp file cleaned on pre-rename lock abort, found %v", matches)
	}
	if openFDs := countOpenFDsInDir(t, dir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after pre-rename lock abort, got %d", openFDs)
	}

	// 6. Lock replacement right before Recover unlinks a superseded temp file aborts unlink cleanly.
	supersededPath := filepath.Join(dir, ".registry-superseded-lockabort.tmp")
	if err := os.WriteFile(supersededPath, beforeBytes, 0o600); err != nil {
		t.Fatalf("WriteFile supersededPath error: %v", err)
	}
	store.hooks = &registryHooks{
		beforeTempUnlink: func(string) {
			replaceLock()
		},
	}
	if _, err := store.Recover(); !errors.Is(err, ErrLockConflict) {
		t.Fatalf("Recover with lock replaced before unlink error = %v, want %v", err, ErrLockConflict)
	}
	store.hooks = nil
	if _, err := os.Lstat(supersededPath); err != nil {
		t.Fatalf("superseded temp file should remain preserved when lock check aborts unlink: %v", err)
	}
	if openFDs := countOpenFDsInDir(t, dir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after beforeTempUnlink lock abort, got %d", openFDs)
	}
	_ = os.Remove(supersededPath)
	assertRegistryFlockUnlocked(t, lockPath)
	if _, err := store.Get("run-base"); err != nil {
		t.Fatalf("subsequent Get after beforeTempUnlink abort failed: %v", err)
	}

	// 7. Error on intact lock releases flock and leaves 0 open FDs.
	if _, err := store.Create("run-base"); !errors.Is(err, ErrDuplicateRunID) {
		t.Fatalf("expected ErrDuplicateRunID, got %v", err)
	}
	if openFDs := countOpenFDsInDir(t, dir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after ErrDuplicateRunID, got %d", openFDs)
	}
	assertRegistryFlockUnlocked(t, lockPath)

	// 7b. ErrTooManyEntries enforced on InspectTempFiles and Recover without deleting temps or leaking FDs.
	entryDir := filepath.Join(root, "too-many-entries")
	entryStore, err := NewStore(entryDir)
	if err != nil {
		t.Fatalf("NewStore(entryDir) error: %v", err)
	}
	if _, err := entryStore.Create("run-e1"); err != nil {
		t.Fatalf("Create entryStore error: %v", err)
	}
	var extraTemps []string
	for i := 1; i <= 3; i++ {
		p := filepath.Join(entryDir, fmt.Sprintf(".registry-extra-%d.tmp", i))
		if err := os.WriteFile(p, []byte(`{}`), 0o600); err != nil {
			t.Fatalf("WriteFile %s error: %v", p, err)
		}
		extraTemps = append(extraTemps, p)
	}
	entryStore.maxDirEntries = 2
	if _, err := entryStore.InspectTempFiles(); !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("InspectTempFiles exceeding maxDirEntries error = %v, want %v", err, ErrTooManyEntries)
	}
	if openFDs := countOpenFDsInDir(t, entryDir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after InspectTempFiles ErrTooManyEntries, got %d", openFDs)
	}
	if _, err := entryStore.Recover(); !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("Recover exceeding maxDirEntries error = %v, want %v", err, ErrTooManyEntries)
	}
	for _, p := range extraTemps {
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("temp file %q should not be deleted when ErrTooManyEntries aborts Recover: %v", p, err)
		}
	}
	if openFDs := countOpenFDsInDir(t, entryDir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after Recover ErrTooManyEntries, got %d", openFDs)
	}
	assertRegistryFlockUnlocked(t, filepath.Join(entryDir, lockFileName))

	// 8. Linux writeAtomic failure stages release FDs and flock and return expected errors.
	atomicDir := filepath.Join(root, "atomic-fd-leaks")
	atomicStore, err := NewStore(atomicDir)
	if err != nil {
		t.Fatalf("NewStore(atomicDir) error: %v", err)
	}
	if _, err := atomicStore.Create("run-atomic"); err != nil {
		t.Fatalf("Create atomicStore error: %v", err)
	}
	baseOps := atomicStore.ops
	injErr := errors.New("injected linux atomic io failure")
	atomicLock := filepath.Join(atomicDir, lockFileName)

	atomicStages := []struct {
		name  string
		setup func() fileOps
		want  error
	}{
		{
			name: "createTemp",
			setup: func() fileOps {
				ops := baseOps
				ops.createTemp = func(int, string) (*os.File, string, error) { return nil, "", injErr }
				return ops
			},
			want: injErr,
		},
		{
			name: "writeAll",
			setup: func() fileOps {
				ops := baseOps
				ops.writeAll = func(*os.File, []byte) error { return injErr }
				return ops
			},
			want: injErr,
		},
		{
			name: "syncFile",
			setup: func() fileOps {
				ops := baseOps
				ops.syncFile = func(*os.File) error { return injErr }
				return ops
			},
			want: injErr,
		},
		{
			name: "closeFile",
			setup: func() fileOps {
				ops := baseOps
				ops.closeFile = func(f *os.File) error {
					_ = baseOps.closeFile(f)
					return injErr
				}
				return ops
			},
			want: injErr,
		},
		{
			name: "rename",
			setup: func() fileOps {
				ops := baseOps
				ops.rename = func(int, string, string, string) error { return injErr }
				return ops
			},
			want: injErr,
		},
		{
			name: "syncDir",
			setup: func() fileOps {
				ops := baseOps
				ops.syncDir = func(int, string) error { return injErr }
				return ops
			},
			want: ErrPostRenameDirSync,
		},
	}
	for _, stCase := range atomicStages {
		atomicStore.ops = stCase.setup()
		_, uErr := atomicStore.Update("run-atomic", UpdateRequest{Status: StatusStaged})
		if !errors.Is(uErr, stCase.want) {
			t.Fatalf("atomic stage %s error = %v, want %v", stCase.name, uErr, stCase.want)
		}
		atomicStore.ops = baseOps
		if openFDs := countOpenFDsInDir(t, atomicDir); openFDs != 0 {
			t.Fatalf("expected 0 open FDs after atomic failure stage %s, got %d", stCase.name, openFDs)
		}
		assertRegistryFlockUnlocked(t, atomicLock)
	}
	// After syncDir failure, rename had already committed STAGED on disk cleanly.
	if rec, gErr := atomicStore.Get("run-atomic"); gErr != nil || rec.Status != StatusStaged {
		t.Fatalf("expected committed STAGED after ErrPostRenameDirSync, got rec=%+v err=%v", rec, gErr)
	}

	// 9. Domain transition and corrupt-registry errors release flock and leak 0 FDs.
	if _, err := store.Update("run-base", UpdateRequest{Status: StatusRunning}); !errors.Is(err, ErrInvalidStatusTransition) {
		t.Fatalf("expected ErrInvalidStatusTransition, got %v", err)
	}
	if openFDs := countOpenFDsInDir(t, dir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after ErrInvalidStatusTransition, got %d", openFDs)
	}
	assertRegistryFlockUnlocked(t, lockPath)

	corruptDir := filepath.Join(root, "corrupt-fd-check")
	if err := os.MkdirAll(corruptDir, 0o700); err != nil {
		t.Fatalf("MkdirAll corruptDir error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(corruptDir, DefaultRegistryFilename), []byte(`{"version":1,"runs":`), 0o600); err != nil {
		t.Fatalf("WriteFile corrupt registry error: %v", err)
	}
	corruptStore, err := NewStore(corruptDir)
	if err != nil {
		t.Fatalf("NewStore(corruptDir) error: %v", err)
	}
	if _, err := corruptStore.Get("run-x"); !errors.Is(err, ErrCorruptRegistry) {
		t.Fatalf("Get corrupt registry error = %v, want %v", err, ErrCorruptRegistry)
	}
	if _, err := corruptStore.Create("run-x"); !errors.Is(err, ErrCorruptRegistry) {
		t.Fatalf("Create corrupt registry error = %v, want %v", err, ErrCorruptRegistry)
	}
	if openFDs := countOpenFDsInDir(t, corruptDir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs after ErrCorruptRegistry, got %d", openFDs)
	}
	assertRegistryFlockUnlocked(t, filepath.Join(corruptDir, lockFileName))
}

func TestHelperRegistryProcessWorker(t *testing.T) {
	mode := os.Getenv("BUGLAB_REGISTRY_WORKER")
	if mode == "" {
		return
	}

	dir := os.Getenv("BUGLAB_REGISTRY_DIR")
	workerName := os.Getenv("BUGLAB_REGISTRY_WORKER_NAME")
	iters, _ := strconv.Atoi(os.Getenv("BUGLAB_REGISTRY_ITERS"))
	if iters <= 0 {
		iters = 10
	}

	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("worker %s NewStore error: %v", workerName, err)
	}

	switch mode {
	case "create_disjoint":
		for i := 0; i < iters; i++ {
			id := fmt.Sprintf("%s-run-%02d", workerName, i)
			if _, err := store.Create(id); err != nil {
				t.Fatalf("worker %s Create(%s) error: %v", workerName, id, err)
			}
		}
	case "race_create_same":
		runID := os.Getenv("BUGLAB_REGISTRY_RUN_ID")
		_, err := store.Create(runID)
		if err == nil {
			fmt.Println("CREATED")
			return
		}
		if errors.Is(err, ErrDuplicateRunID) {
			fmt.Println("DUPLICATE")
			return
		}
		t.Fatalf("worker %s unexpected race_create_same error: %v", workerName, err)
	case "update_same_run_notes":
		runID := os.Getenv("BUGLAB_REGISTRY_RUN_ID")
		for i := 0; i < iters; i++ {
			note := fmt.Sprintf("%s-note-%02d", workerName, i)
			rec, uErr := store.Update(runID, UpdateRequest{Error: &note})
			if uErr != nil {
				t.Fatalf("worker %s Update(%s) iter %d error: %v", workerName, runID, i, uErr)
			}
			if rec.Error != note {
				t.Fatalf("worker %s observed torn record: got=%q want=%q", workerName, rec.Error, note)
			}
		}
	case "advance_lifecycle":
		runID := os.Getenv("BUGLAB_REGISTRY_RUN_ID")
		targets := []Status{StatusStaged, StatusConfigured, StatusRunning, StatusStopping, StatusStopped, StatusCleaned}
		for _, next := range targets {
			if _, err := store.Update(runID, UpdateRequest{Status: next}); err != nil {
				t.Fatalf("worker %s advance(%s) error: %v", workerName, next, err)
			}
		}
	case "contend_nonterminal_and_terminal":
		runID := os.Getenv("BUGLAB_REGISTRY_RUN_ID")
		for i := 0; i < iters; i++ {
			note := fmt.Sprintf("contender-%02d", i)
			_, err := store.Update(runID, UpdateRequest{Error: &note})
			if err == nil {
				continue
			}
			if errors.Is(err, ErrInvalidStatusTransition) {
				// Terminal StatusCleaned reached cleanly; confirm it stays immutable.
				rec, gErr := store.Get(runID)
				if gErr != nil || rec.Status != StatusCleaned {
					t.Fatalf("expected immutable StatusCleaned on rejection, got rec=%+v err=%v", rec, gErr)
				}
				return
			}
			t.Fatalf("worker %s unexpected error on shared run: %v", workerName, err)
		}
	case "reader_loop":
		for i := 0; i < iters; i++ {
			recs, err := store.List()
			if err != nil {
				t.Fatalf("reader %s List iter %d error: %v", workerName, i, err)
			}
			for _, rec := range recs {
				if rec.UpdatedAt.Before(rec.CreatedAt) || !IsValidStatus(rec.Status) {
					t.Fatalf("reader %s observed invalid record: %+v", workerName, rec)
				}
				got, gErr := store.Get(rec.RunID)
				if gErr != nil {
					t.Fatalf("reader %s Get(%s) error: %v", workerName, rec.RunID, gErr)
				}
				if got.CreatedAt.IsZero() || got.UpdatedAt.Before(got.CreatedAt) {
					t.Fatalf("reader %s observed invalid Get record: %+v", workerName, got)
				}
			}
		}
	case "crash_mid_write":
		runID := os.Getenv("BUGLAB_REGISTRY_RUN_ID")
		if _, err := store.Create(runID); err != nil {
			t.Fatalf("crash worker Create error: %v", err)
		}
		if _, err := store.Update(runID, UpdateRequest{Status: StatusStaged}); err != nil {
			t.Fatalf("crash worker Update STAGED error: %v", err)
		}
		// Simulate unexpected crash leaving an incomplete truncated temp, an uncommitted newer RUNNING temp,
		// an earlier-state CREATED temp (which must be preserved under schema v1), and an exact replica of
		// committed registry.json (which can be cleaned losslessly).
		if err := os.WriteFile(filepath.Join(dir, ".registry-crashed-incomplete.tmp"), []byte(`{"version":1,"runs":{`), 0o600); err != nil {
			t.Fatalf("WriteFile crashed incomplete error: %v", err)
		}
		rec, err := store.Get(runID)
		if err != nil {
			t.Fatalf("crash worker Get error: %v", err)
		}
		newer := fmt.Sprintf(`{"version":1,"runs":{%q:{"runId":%q,"status":"RUNNING","createdAt":%q,"updatedAt":%q}}}`,
			runID, runID, rec.CreatedAt.Format(time.RFC3339Nano), rec.UpdatedAt.Add(time.Minute).Format(time.RFC3339Nano))
		if err := os.WriteFile(filepath.Join(dir, ".registry-crashed-uncommitted.tmp"), []byte(newer), 0o600); err != nil {
			t.Fatalf("WriteFile crashed uncommitted error: %v", err)
		}
		earlier := fmt.Sprintf(`{"version":1,"runs":{%q:{"runId":%q,"status":"CREATED","createdAt":%q,"updatedAt":%q}}}`,
			runID, runID, rec.CreatedAt.Format(time.RFC3339Nano), rec.CreatedAt.Format(time.RFC3339Nano))
		if err := os.WriteFile(filepath.Join(dir, ".registry-crashed-earlier-created.tmp"), []byte(earlier), 0o600); err != nil {
			t.Fatalf("WriteFile crashed earlier-created error: %v", err)
		}
		liveReplica := fmt.Sprintf(`{"version":1,"runs":{%q:{"runId":%q,"status":"STAGED","createdAt":%q,"updatedAt":%q}}}`,
			runID, runID, rec.CreatedAt.Format(time.RFC3339Nano), rec.UpdatedAt.Format(time.RFC3339Nano))
		if err := os.WriteFile(filepath.Join(dir, ".registry-crashed-duplicate.tmp"), []byte(liveReplica), 0o600); err != nil {
			t.Fatalf("WriteFile crashed duplicate error: %v", err)
		}
		os.Exit(42)
	case "hold_lock_update":
		runID := os.Getenv("BUGLAB_REGISTRY_RUN_ID")
		readyFile := os.Getenv("BUGLAB_REGISTRY_READY_FILE")
		holdMS, _ := strconv.Atoi(os.Getenv("BUGLAB_REGISTRY_HOLD_MS"))
		if holdMS <= 0 {
			holdMS = 150
		}
		targetStatus := Status(os.Getenv("BUGLAB_REGISTRY_TARGET_STATUS"))
		store.hooks = &registryHooks{
			beforeRename: func() {
				if readyFile != "" {
					if wErr := os.WriteFile(readyFile, []byte("locked"), 0o600); wErr != nil {
						t.Fatalf("worker %s WriteFile readyFile error: %v", workerName, wErr)
					}
				}
				time.Sleep(time.Duration(holdMS) * time.Millisecond)
			},
		}
		if _, err := store.Update(runID, UpdateRequest{Status: targetStatus}); err != nil {
			t.Fatalf("worker %s hold_lock_update(%s) error: %v", workerName, targetStatus, err)
		}
		fmt.Printf("DONE:%d\n", time.Now().UnixNano())
	case "single_update_status":
		runID := os.Getenv("BUGLAB_REGISTRY_RUN_ID")
		targetStatus := Status(os.Getenv("BUGLAB_REGISTRY_TARGET_STATUS"))
		if _, err := store.Update(runID, UpdateRequest{Status: targetStatus}); err != nil {
			t.Fatalf("worker %s single_update_status(%s) error: %v", workerName, targetStatus, err)
		}
		fmt.Printf("DONE:%d\n", time.Now().UnixNano())
	case "recover_loop":
		for i := 0; i < iters; i++ {
			if _, err := store.Recover(); err != nil {
				t.Fatalf("worker %s Recover iter %d error: %v", workerName, i, err)
			}
		}
	default:
		t.Fatalf("unknown BUGLAB_REGISTRY_WORKER mode %q", mode)
	}
}

func runWorkerProcess(t *testing.T, mode string, extraEnv ...string) (string, error) {
	t.Helper()

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable error: %v", err)
	}
	cmd := exec.Command(exe, "-test.run=^TestHelperRegistryProcessWorker$")
	cmd.Env = append(os.Environ(), "BUGLAB_REGISTRY_WORKER="+mode)
	cmd.Env = append(cmd.Env, extraEnv...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestRegistryLinuxMultiProcessConcurrencyAndCrashRecovery(t *testing.T) {
	t.Parallel()

	// 1. Two OS processes concurrently creating different run IDs.
	t.Run("two_processes_create_different_run_ids", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "mp-disjoint")
		const perProc = 15

		var wg sync.WaitGroup
		errs := make(chan error, 2)
		for _, name := range []string{"proca", "procb"} {
			name := name
			wg.Add(1)
			go func() {
				defer wg.Done()
				out, err := runWorkerProcess(t, "create_disjoint",
					"BUGLAB_REGISTRY_DIR="+dir,
					"BUGLAB_REGISTRY_WORKER_NAME="+name,
					fmt.Sprintf("BUGLAB_REGISTRY_ITERS=%d", perProc),
				)
				if err != nil {
					errs <- fmt.Errorf("%s failed: %v\n%s", name, err, out)
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}

		store, err := NewStore(dir)
		if err != nil {
			t.Fatalf("NewStore error: %v", err)
		}
		all, err := store.List()
		if err != nil {
			t.Fatalf("List error: %v", err)
		}
		if len(all) != perProc*2 {
			t.Fatalf("expected %d runs with zero lost updates, got %d", perProc*2, len(all))
		}
	})

	// 2. Two OS processes racing Create on the same run ID -> exactly 1 succeeds, 1 gets ErrDuplicateRunID.
	t.Run("two_processes_race_create_same_run_id", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "mp-same-create")
		var wg sync.WaitGroup
		outputs := make(chan string, 2)
		errs := make(chan error, 2)

		for _, name := range []string{"racea", "raceb"} {
			name := name
			wg.Add(1)
			go func() {
				defer wg.Done()
				out, err := runWorkerProcess(t, "race_create_same",
					"BUGLAB_REGISTRY_DIR="+dir,
					"BUGLAB_REGISTRY_WORKER_NAME="+name,
					"BUGLAB_REGISTRY_RUN_ID=shared-create",
				)
				if err != nil {
					errs <- fmt.Errorf("%s failed: %v\n%s", name, err, out)
					return
				}
				outputs <- out
			}()
		}
		wg.Wait()
		close(errs)
		close(outputs)
		for err := range errs {
			t.Fatal(err)
		}
		var createdCount, dupCount int
		for out := range outputs {
			if strings.Contains(out, "CREATED") {
				createdCount++
			}
			if strings.Contains(out, "DUPLICATE") {
				dupCount++
			}
		}
		if createdCount != 1 || dupCount != 1 {
			t.Fatalf("expected 1 CREATED and 1 DUPLICATE across racing processes, got created=%d dup=%d", createdCount, dupCount)
		}
	})

	// 3. Two OS processes concurrently updating the same run ID (plus lifecycle advancement to immutable CLEANED).
	t.Run("two_processes_update_same_run_id", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "mp-same-update")
		store, err := NewStore(dir)
		if err != nil {
			t.Fatalf("NewStore error: %v", err)
		}
		if _, err := store.Create("run-shared"); err != nil {
			t.Fatalf("Create error: %v", err)
		}

		// Phase A: Both processes race 15 note updates each on run-shared.
		var wg sync.WaitGroup
		errs := make(chan error, 2)
		for _, name := range []string{"updA", "updB"} {
			name := name
			wg.Add(1)
			go func() {
				defer wg.Done()
				out, err := runWorkerProcess(t, "update_same_run_notes",
					"BUGLAB_REGISTRY_DIR="+dir,
					"BUGLAB_REGISTRY_WORKER_NAME="+name,
					"BUGLAB_REGISTRY_RUN_ID=run-shared",
					"BUGLAB_REGISTRY_ITERS=15",
				)
				if err != nil {
					errs <- fmt.Errorf("%s failed: %v\n%s", name, err, out)
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}

		rec, err := store.Get("run-shared")
		if err != nil {
			t.Fatalf("Get error: %v", err)
		}
		if rec.Status != StatusCreated || (!strings.HasPrefix(rec.Error, "updA-note-") && !strings.HasPrefix(rec.Error, "updB-note-")) {
			t.Fatalf("unexpected state after concurrent same-run updates: %+v", rec)
		}

		// Phase B: One process advances lifecycle to terminal CLEANED while another process contends updates.
		var wg2 sync.WaitGroup
		errs2 := make(chan error, 2)
		wg2.Add(2)
		go func() {
			defer wg2.Done()
			out, err := runWorkerProcess(t, "advance_lifecycle",
				"BUGLAB_REGISTRY_DIR="+dir,
				"BUGLAB_REGISTRY_WORKER_NAME=advancer",
				"BUGLAB_REGISTRY_RUN_ID=run-shared",
			)
			if err != nil {
				errs2 <- fmt.Errorf("advancer failed: %v\n%s", err, out)
			}
		}()
		go func() {
			defer wg2.Done()
			out, err := runWorkerProcess(t, "contend_nonterminal_and_terminal",
				"BUGLAB_REGISTRY_DIR="+dir,
				"BUGLAB_REGISTRY_WORKER_NAME=contender",
				"BUGLAB_REGISTRY_RUN_ID=run-shared",
				"BUGLAB_REGISTRY_ITERS=30",
			)
			if err != nil {
				errs2 <- fmt.Errorf("contender failed: %v\n%s", err, out)
			}
		}()
		wg2.Wait()
		close(errs2)
		for err := range errs2 {
			t.Fatal(err)
		}

		finalRec, err := store.Get("run-shared")
		if err != nil {
			t.Fatalf("Get final error: %v", err)
		}
		if finalRec.Status != StatusCleaned {
			t.Fatalf("expected final StatusCleaned with no state regression, got %+v", finalRec)
		}
	})

	// 4. Concurrent writers and readers across separate OS processes.
	t.Run("concurrent_updates_and_reads", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "mp-rw")
		store, err := NewStore(dir)
		if err != nil {
			t.Fatalf("NewStore error: %v", err)
		}
		if _, err := store.Create("run-rw"); err != nil {
			t.Fatalf("Create error: %v", err)
		}

		var wg sync.WaitGroup
		errs := make(chan error, 4)

		for _, wName := range []string{"writerA", "writerB"} {
			wName := wName
			wg.Add(1)
			go func() {
				defer wg.Done()
				out, err := runWorkerProcess(t, "update_same_run_notes",
					"BUGLAB_REGISTRY_DIR="+dir,
					"BUGLAB_REGISTRY_WORKER_NAME="+wName,
					"BUGLAB_REGISTRY_RUN_ID=run-rw",
					"BUGLAB_REGISTRY_ITERS=20",
				)
				if err != nil {
					errs <- fmt.Errorf("%s failed: %v\n%s", wName, err, out)
				}
			}()
		}
		for _, rName := range []string{"readerA", "readerB"} {
			rName := rName
			wg.Add(1)
			go func() {
				defer wg.Done()
				out, err := runWorkerProcess(t, "reader_loop",
					"BUGLAB_REGISTRY_DIR="+dir,
					"BUGLAB_REGISTRY_WORKER_NAME="+rName,
					"BUGLAB_REGISTRY_ITERS=25",
				)
				if err != nil {
					errs <- fmt.Errorf("%s failed: %v\n%s", rName, err, out)
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
	})

	// 5. Recovery after an unexpected subprocess exit leaving crash artifacts.
	t.Run("recovery_after_unexpected_process_exit", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "mp-crash")

		out, err := runWorkerProcess(t, "crash_mid_write",
			"BUGLAB_REGISTRY_DIR="+dir,
			"BUGLAB_REGISTRY_WORKER_NAME=crasher",
			"BUGLAB_REGISTRY_RUN_ID=run-crash",
		)
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 42 {
			t.Fatalf("expected exit code 42 from simulated crash, got err=%v\n%s", err, out)
		}

		store, err := NewStore(dir)
		if err != nil {
			t.Fatalf("NewStore recovery error: %v", err)
		}

		// Live state must still be STAGED (uncommitted RUNNING temp never promoted).
		rec, err := store.Get("run-crash")
		if err != nil || rec.Status != StatusStaged {
			t.Fatalf("expected live run-crash at STAGED, got rec=%+v err=%v", rec, err)
		}

		findings, err := store.InspectTempFiles()
		if err != nil || len(findings) != 4 {
			t.Fatalf("expected 4 crash temp findings, got findings=%+v err=%v", findings, err)
		}
		findingByName := make(map[string]TempFileFinding, len(findings))
		for _, f := range findings {
			findingByName[f.Name] = f
		}
		if f := findingByName[".registry-crashed-incomplete.tmp"]; f.Status != TempPreservedCorrupt {
			t.Fatalf("expected crashed incomplete finding %s, got %+v", TempPreservedCorrupt, f)
		}
		if f := findingByName[".registry-crashed-uncommitted.tmp"]; f.Status != TempPreservedAmbiguous {
			t.Fatalf("expected crashed uncommitted finding %s, got %+v", TempPreservedAmbiguous, f)
		}
		if f := findingByName[".registry-crashed-earlier-created.tmp"]; f.Status != TempPreservedAmbiguous {
			t.Fatalf("expected crashed earlier-created finding %s, got %+v", TempPreservedAmbiguous, f)
		}
		if f := findingByName[".registry-crashed-duplicate.tmp"]; f.Status != TempPreservedAmbiguous || !strings.Contains(f.Reason, "read-only inspection") {
			t.Fatalf("expected crashed duplicate inspect finding %s (read-only inspection), got %+v", TempPreservedAmbiguous, f)
		}

		report1, err := store.Recover()
		if err != nil {
			t.Fatalf("Recover error: %v", err)
		}
		if len(report1.CleanedTempFiles) != 1 || report1.CleanedTempFiles[0] != ".registry-crashed-duplicate.tmp" {
			t.Fatalf("expected only exact duplicate crash temp cleaned, got %+v", report1.CleanedTempFiles)
		}
		if len(report1.PreservedTempFiles) != 3 {
			t.Fatalf("expected incomplete, uncommitted, and earlier-created temps preserved, got %+v", report1.PreservedTempFiles)
		}
		reportByName := make(map[string]TempFileFinding, len(report1.TempFiles))
		for _, f := range report1.TempFiles {
			reportByName[f.Name] = f
		}
		if reportByName[".registry-crashed-duplicate.tmp"].Status != TempCleaned {
			t.Fatalf("expected duplicate status %s in Recover report, got %+v", TempCleaned, reportByName[".registry-crashed-duplicate.tmp"])
		}
		if reportByName[".registry-crashed-incomplete.tmp"].Status != TempPreservedCorrupt {
			t.Fatalf("expected incomplete status %s in Recover report, got %+v", TempPreservedCorrupt, reportByName[".registry-crashed-incomplete.tmp"])
		}
		if reportByName[".registry-crashed-uncommitted.tmp"].Status != TempPreservedAmbiguous {
			t.Fatalf("expected uncommitted status %s in Recover report, got %+v", TempPreservedAmbiguous, reportByName[".registry-crashed-uncommitted.tmp"])
		}
		if reportByName[".registry-crashed-earlier-created.tmp"].Status != TempPreservedAmbiguous {
			t.Fatalf("expected earlier-created status %s in Recover report, got %+v", TempPreservedAmbiguous, reportByName[".registry-crashed-earlier-created.tmp"])
		}
		if _, err := os.Lstat(filepath.Join(dir, ".registry-crashed-duplicate.tmp")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("duplicate crash temp should be unlinked after Recover: %v", err)
		}
		for _, keepName := range []string{".registry-crashed-incomplete.tmp", ".registry-crashed-uncommitted.tmp", ".registry-crashed-earlier-created.tmp"} {
			if _, err := os.Lstat(filepath.Join(dir, keepName)); err != nil {
				t.Fatalf("crash temp %s must remain preserved on disk: %v", keepName, err)
			}
		}

		// Second Recover is idempotent, and subsequent normal lifecycle updates succeed.
		report2, err := store.Recover()
		if err != nil {
			t.Fatalf("second Recover error: %v", err)
		}
		if len(report2.CleanedTempFiles) != 0 || len(report2.PreservedTempFiles) != 3 {
			t.Fatalf("expected idempotent second Recover, got %+v", report2)
		}

		if _, err := store.Update("run-crash", UpdateRequest{Status: StatusConfigured}); err != nil {
			t.Fatalf("post-recovery Update error: %v", err)
		}
	})

	// 6. Synchronized cross-process flock blocking: process B must block until process A commits & unlocks.
	t.Run("synchronized_flock_blocks_concurrent_process_until_commit", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "mp-flock-barrier")
		store, err := NewStore(dir)
		if err != nil {
			t.Fatalf("NewStore error: %v", err)
		}
		if _, err := store.Create("run-barrier"); err != nil {
			t.Fatalf("Create error: %v", err)
		}

		readyFile := filepath.Join(filepath.Dir(dir), "holder-ready")
		type procRes struct {
			out string
			err error
		}
		resA := make(chan procRes, 1)
		go func() {
			out, err := runWorkerProcess(t, "hold_lock_update",
				"BUGLAB_REGISTRY_DIR="+dir,
				"BUGLAB_REGISTRY_WORKER_NAME=holderA",
				"BUGLAB_REGISTRY_RUN_ID=run-barrier",
				"BUGLAB_REGISTRY_TARGET_STATUS=STAGED",
				"BUGLAB_REGISTRY_READY_FILE="+readyFile,
				"BUGLAB_REGISTRY_HOLD_MS=200",
			)
			resA <- procRes{out: out, err: err}
		}()

		deadline := time.Now().Add(5 * time.Second)
		for {
			if _, err := os.Stat(readyFile); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for holderA to acquire lock and pause before rename")
			}
			time.Sleep(10 * time.Millisecond)
		}

		// holderA is holding .registry.lock BEFORE renaming CREATED -> STAGED.
		// waiterB asks for CONFIGURED, which is ONLY legal if waiterB blocks on flock until holderA commits STAGED.
		outB, errB := runWorkerProcess(t, "single_update_status",
			"BUGLAB_REGISTRY_DIR="+dir,
			"BUGLAB_REGISTRY_WORKER_NAME=waiterB",
			"BUGLAB_REGISTRY_RUN_ID=run-barrier",
			"BUGLAB_REGISTRY_TARGET_STATUS=CONFIGURED",
		)
		a := <-resA
		if a.err != nil {
			t.Fatalf("holderA failed: %v\n%s", a.err, a.out)
		}
		if errB != nil {
			t.Fatalf("waiterB failed (expected flock wait until STAGED committed): %v\n%s", errB, outB)
		}

		parseDoneNS := func(label, out string) int64 {
			for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
				if strings.HasPrefix(line, "DONE:") {
					ns, pErr := strconv.ParseInt(strings.TrimPrefix(line, "DONE:"), 10, 64)
					if pErr != nil {
						t.Fatalf("parse %s DONE timestamp %q error: %v", label, line, pErr)
					}
					return ns
				}
			}
			t.Fatalf("missing DONE timestamp for %s in output %q", label, out)
			return 0
		}
		doneA := parseDoneNS("holderA", a.out)
		doneB := parseDoneNS("waiterB", outB)
		if doneB < doneA {
			t.Fatalf("expected waiterB completion (%d) >= holderA completion (%d)", doneB, doneA)
		}

		finalRec, err := store.Get("run-barrier")
		if err != nil || finalRec.Status != StatusConfigured {
			t.Fatalf("expected final CONFIGURED after serialized handoff, got rec=%+v err=%v", finalRec, err)
		}
	})

	// 7. Concurrent multi-process Recover alongside active Update and Reader processes.
	t.Run("concurrent_recover_and_updates_across_processes", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "mp-recover-concurrent")
		store, err := NewStore(dir)
		if err != nil {
			t.Fatalf("NewStore error: %v", err)
		}
		if _, err := store.Create("run-rec-concurrent"); err != nil {
			t.Fatalf("Create error: %v", err)
		}

		var wg sync.WaitGroup
		errs := make(chan error, 4)

		for _, wName := range []string{"writer1", "writer2"} {
			wName := wName
			wg.Add(1)
			go func() {
				defer wg.Done()
				out, err := runWorkerProcess(t, "update_same_run_notes",
					"BUGLAB_REGISTRY_DIR="+dir,
					"BUGLAB_REGISTRY_WORKER_NAME="+wName,
					"BUGLAB_REGISTRY_RUN_ID=run-rec-concurrent",
					"BUGLAB_REGISTRY_ITERS=15",
				)
				if err != nil {
					errs <- fmt.Errorf("%s failed: %v\n%s", wName, err, out)
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := runWorkerProcess(t, "recover_loop",
				"BUGLAB_REGISTRY_DIR="+dir,
				"BUGLAB_REGISTRY_WORKER_NAME=recoverer",
				"BUGLAB_REGISTRY_ITERS=15",
			)
			if err != nil {
				errs <- fmt.Errorf("recoverer failed: %v\n%s", err, out)
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := runWorkerProcess(t, "reader_loop",
				"BUGLAB_REGISTRY_DIR="+dir,
				"BUGLAB_REGISTRY_WORKER_NAME=reader",
				"BUGLAB_REGISTRY_ITERS=15",
			)
			if err != nil {
				errs <- fmt.Errorf("reader failed: %v\n%s", err, out)
			}
		}()

		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
		if matches, _ := filepath.Glob(filepath.Join(dir, ".registry-*.tmp")); len(matches) != 0 {
			t.Fatalf("expected 0 stray temp files after concurrent Recover+Updates, found %v", matches)
		}
	})
}
