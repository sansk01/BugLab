package safety

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateRunID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		id      string
		wantErr error
	}{
		{
			name:    "single lowercase letter",
			id:      "a",
			wantErr: nil,
		},
		{
			name:    "single digit",
			id:      "7",
			wantErr: nil,
		},
		{
			name:    "typical run id",
			id:      "poc-run-20261203-01",
			wantErr: nil,
		},
		{
			name:    "uuid lowercase",
			id:      "550e8400-e29b-41d4-a716-446655440000",
			wantErr: nil,
		},
		{
			name:    "exact max length 64",
			id:      strings.Repeat("a", MaxRunIDLength),
			wantErr: nil,
		},
		{
			name:    "exact max length mixed",
			id:      "run-" + strings.Repeat("0a-", 20),
			wantErr: nil,
		},
		{
			name:    "empty string",
			id:      "",
			wantErr: ErrEmptyRunID,
		},
		{
			name:    "length 65 exceeds max",
			id:      strings.Repeat("a", MaxRunIDLength+1),
			wantErr: ErrRunIDTooLong,
		},
		{
			name:    "very long input rejected without scanning",
			id:      strings.Repeat("a", 4096),
			wantErr: ErrRunIDTooLong,
		},
		{
			name:    "uppercase letters not normalized",
			id:      "Run-01",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "leading whitespace not trimmed",
			id:      " run-01",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "trailing whitespace not trimmed",
			id:      "run-01 ",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "internal space",
			id:      "run 01",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "tab and newline",
			id:      "run\t01\n",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "carriage return",
			id:      "run\r01",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "single dot",
			id:      ".",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "double dot traversal",
			id:      "..",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "relative path traversal",
			id:      "../etc/passwd",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "embedded dot traversal",
			id:      "run..01",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "forward slash",
			id:      "run/01",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "backslash",
			id:      `run\01`,
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "null byte only",
			id:      "\x00",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "embedded null byte",
			id:      "run\x0001",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "shell semicolon",
			id:      "run;rm",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "shell ampersand",
			id:      "run&&id",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "shell pipe",
			id:      "run|cat",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "command substitution",
			id:      "$(whoami)",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "backticks",
			id:      "`id`",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "shell redirects and globs",
			id:      "run>out*?",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "quotes and dollar",
			id:      `"$HOME"`,
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "underscore rejected",
			id:      "run_01",
			wantErr: ErrInvalidRunIDChar,
		},
		{
			name:    "non-ascii utf8 homoglyph rejected",
			id:      "r\u0430n-01",
			wantErr: ErrInvalidRunIDChar,
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := ValidateRunID(tc.id)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateRunID(%q) error = %v, want %v", tc.id, err, tc.wantErr)
			}
		})
	}
}
