//go:build !linux

package registry

// Non-Linux platforms do not enforce verified Linux advisory flock(2) and must
// fail closed instead of substituting an in-process mutex.
func (s *Store) acquireFileLockChecked(int) (func(), dirIdentity, error) {
	return nil, dirIdentity{}, ErrUnsupportedPlatform
}

func (s *Store) verifyLockBeforeMutation(int, dirIdentity) error {
	return ErrUnsupportedPlatform
}

func (s *Store) verifyLockAfterRead(int, dirIdentity) error {
	return ErrUnsupportedPlatform
}
