//go:build linux

package registry

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

const lockFileName = ".registry.lock"

func verifyRegistryLockEntry(dirFD int, expected dirIdentity) error {
	dirStat, lErr := fstatatNoFollow(dirFD, lockFileName)
	if lErr != nil {
		if errors.Is(lErr, syscall.ENOENT) {
			return fmt.Errorf("%w: %q is missing", ErrLockConflict, lockFileName)
		}
		return fmt.Errorf("verify registry lockfile %q: %w", lockFileName, lErr)
	}
	if err := checkRegularFilePermissions(dirStat, lockFileName); err != nil {
		return err
	}
	if dirStat.Dev != expected.dev || dirStat.Ino != expected.ino {
		return fmt.Errorf("%w: %q inode changed during operation", ErrLockConflict, lockFileName)
	}
	return nil
}

func verifyLockDuringScan(dirFD int, expected dirIdentity, entries []os.DirEntry) error {
	var sawLock bool
	for _, entry := range entries {
		if entry.Name() == lockFileName {
			sawLock = true
			break
		}
	}
	if !sawLock {
		return fmt.Errorf("%w: %q missing during directory scan", ErrLockConflict, lockFileName)
	}
	return verifyRegistryLockEntry(dirFD, expected)
}

func (s *Store) acquireFileLockChecked(dirFD int) (func(), dirIdentity, error) {
	const maxAttempts = 3
	for attempt := 0; attempt < maxAttempts; attempt++ {
		lockFD, err := syscall.Openat(
			dirFD,
			lockFileName,
			syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK,
			0o600,
		)
		if err != nil {
			if isSymlinkOpenError(dirFD, lockFileName, err) {
				return nil, dirIdentity{}, fmt.Errorf("%w: lockfile %q is a symlink", ErrSymlinkEscape, lockFileName)
			}
			if errors.Is(err, syscall.ENXIO) {
				return nil, dirIdentity{}, fmt.Errorf("%w: lockfile %q is a non-regular file", ErrNotRegularFile, lockFileName)
			}
			return nil, dirIdentity{}, fmt.Errorf("open registry lockfile: %w", err)
		}

		var fdStat syscall.Stat_t
		if fErr := syscall.Fstat(lockFD, &fdStat); fErr != nil {
			_ = syscall.Close(lockFD)
			return nil, dirIdentity{}, fmt.Errorf("stat registry lockfile: %w", fErr)
		}
		if err := checkRegularFilePermissions(fdStat, lockFileName); err != nil {
			_ = syscall.Close(lockFD)
			return nil, dirIdentity{}, err
		}
		fdID := dirIdentity{dev: fdStat.Dev, ino: fdStat.Ino}

		for {
			err = syscall.Flock(lockFD, syscall.LOCK_EX)
			if err == nil {
				break
			}
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			_ = syscall.Close(lockFD)
			return nil, dirIdentity{}, fmt.Errorf("acquire registry lock: %w", err)
		}

		if s.hooks != nil && s.hooks.beforeLockVerify != nil {
			s.hooks.beforeLockVerify()
		}

		if vErr := verifyRegistryLockEntry(dirFD, fdID); vErr != nil {
			_ = syscall.Flock(lockFD, syscall.LOCK_UN)
			_ = syscall.Close(lockFD)
			if errors.Is(vErr, ErrLockConflict) {
				continue
			}
			return nil, dirIdentity{}, vErr
		}

		if s.hooks != nil && s.hooks.afterLockAcquire != nil {
			s.hooks.afterLockAcquire()
		}

		return func() {
			_ = syscall.Flock(lockFD, syscall.LOCK_UN)
			_ = syscall.Close(lockFD)
		}, fdID, nil
	}

	return nil, dirIdentity{}, fmt.Errorf("%w: %q replaced repeatedly during acquisition", ErrLockConflict, lockFileName)
}

func (s *Store) verifyLockBeforeMutation(dirFD int, lockID dirIdentity) error {
	return verifyRegistryLockEntry(dirFD, lockID)
}

func (s *Store) verifyLockAfterRead(dirFD int, lockID dirIdentity) error {
	return verifyRegistryLockEntry(dirFD, lockID)
}
