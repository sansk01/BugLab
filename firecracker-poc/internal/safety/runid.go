package safety

import "errors"

// MaxRunIDLength is the maximum permitted length in bytes for a POC run ID.
const MaxRunIDLength = 64

var (
	// ErrEmptyRunID is returned when a run ID is empty.
	ErrEmptyRunID = errors.New("run ID must not be empty")

	// ErrRunIDTooLong is returned when a run ID exceeds MaxRunIDLength bytes.
	ErrRunIDTooLong = errors.New("run ID exceeds maximum length of 64 characters")

	// ErrInvalidRunIDChar is returned when a run ID contains any character outside [a-z0-9-].
	ErrInvalidRunIDChar = errors.New("run ID must contain only lowercase ASCII letters, digits, and hyphens")
)

// ValidateRunID verifies that id is non-empty, at most 64 bytes long, and
// contains only lowercase ASCII letters ('a'-'z'), digits ('0'-'9'), and
// hyphens ('-').
//
// Invalid inputs are never trimmed, lowercased, or otherwise normalized.
// Callers passing a validated ID to external CLI commands in later phases
// should still pass "--id=<run-id>" or "--" to guard against leading hyphens.
func ValidateRunID(id string) error {
	if id == "" {
		return ErrEmptyRunID
	}
	if len(id) > MaxRunIDLength {
		return ErrRunIDTooLong
	}

	for i := 0; i < len(id); i++ {
		c := id[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		isHyphen := c == '-'
		if !isLower && !isDigit && !isHyphen {
			return ErrInvalidRunIDChar
		}
	}

	return nil
}
