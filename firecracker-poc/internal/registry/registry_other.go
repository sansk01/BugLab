//go:build !linux

package registry

import "os"

func platformSupported() error {
	return ErrUnsupportedPlatform
}

// Non-Linux platforms lack O_NOFOLLOW directory-FD traversal, owner/hardlink
// verification, and cross-process flock(2) guarantees. Fail closed across all
// file operations rather than falling back to unsafe unpinned I/O.
func defaultFileOps() fileOps {
	return fileOps{
		createTemp: func(int, string) (*os.File, string, error) {
			return nil, "", ErrUnsupportedPlatform
		},
		writeAll: func(*os.File, []byte) error {
			return ErrUnsupportedPlatform
		},
		syncFile: func(*os.File) error {
			return ErrUnsupportedPlatform
		},
		closeFile: func(*os.File) error {
			return ErrUnsupportedPlatform
		},
		rename: func(int, string, string, string) error {
			return ErrUnsupportedPlatform
		},
		syncDir: func(int, string) error {
			return ErrUnsupportedPlatform
		},
		remove: func(int, string, string) error {
			return ErrUnsupportedPlatform
		},
	}
}

// initPinPlatform preserves NewStore constructor compatibility without claiming
// directory pinning or touching the filesystem on unsupported platforms.
func (s *Store) initPinPlatform() error {
	return nil
}

func (s *Store) openExistingRegistryDirPlatform() (int, bool, func(), error) {
	return -1, false, nil, ErrUnsupportedPlatform
}

func (s *Store) ensureRegistryDirPlatform() (int, func(), error) {
	return -1, nil, ErrUnsupportedPlatform
}

func (s *Store) loadLockedPlatform(int) (RegistryFile, bool, error) {
	return RegistryFile{}, false, ErrUnsupportedPlatform
}

func (s *Store) recoverPlatform(bool) (RecoveryReport, error) {
	return RecoveryReport{}, ErrUnsupportedPlatform
}
