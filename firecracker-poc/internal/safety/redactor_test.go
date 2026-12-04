package safety

import (
	"fmt"
	"strings"
	"testing"
)

func TestRedactor(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		secrets []string
		input   string
		want    string
	}{
		{
			name:    "nil secret slice leaves text untouched",
			secrets: nil,
			input:   "status=ok run_id=poc-run-01",
			want:    "status=ok run_id=poc-run-01",
		},
		{
			name:    "empty secret slice leaves text untouched",
			secrets: []string{},
			input:   "status=ok run_id=poc-run-01",
			want:    "status=ok run_id=poc-run-01",
		},
		{
			name:    "empty string secrets ignored safely",
			secrets: []string{"", ""},
			input:   "status=ok",
			want:    "status=ok",
		},
		{
			name:    "empty input returns empty string",
			secrets: []string{"super-secret"},
			input:   "",
			want:    "",
		},
		{
			name:    "unrelated text remains unchanged",
			secrets: []string{"runner-token-xyz"},
			input:   "BUGLAB_POC_BOOT_OK:run-01\nPONG:run-01\n",
			want:    "BUGLAB_POC_BOOT_OK:run-01\nPONG:run-01\n",
		},
		{
			name:    "repeated occurrences all redacted",
			secrets: []string{"tok-123"},
			input:   "auth=tok-123 retry=tok-123 end=tok-123",
			want:    "auth=[REDACTED] retry=[REDACTED] end=[REDACTED]",
		},
		{
			name:    "adjacent occurrences redacted",
			secrets: []string{"abc"},
			input:   "prefix abcabc suffix",
			want:    "prefix [REDACTED][REDACTED] suffix",
		},
		{
			name:    "multiple distinct secrets and duplicates",
			secrets: []string{"", "secret-alpha", "secret-beta", "secret-alpha"},
			input:   "header=secret-alpha body=safe token=secret-beta",
			want:    "header=[REDACTED] body=safe token=[REDACTED]",
		},
		{
			name:    "overlapping secrets match longest first",
			secrets: []string{"tok", "tok-full-value"},
			input:   "Bearer tok-full-value fallback=tok",
			want:    "Bearer [REDACTED] fallback=[REDACTED]",
		},
		{
			name:    "single pass does not corrupt placeholder",
			secrets: []string{"ED", "my-secret"},
			input:   "val=my-secret code=ED",
			want:    "val=[REDACTED] code=[REDACTED]",
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := NewRedactor(tc.secrets...)
			got := r.Redact(tc.input)
			if got != tc.want {
				t.Fatalf("Redact(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestRedactorNilReceiverAndFormattingSafety(t *testing.T) {
	t.Parallel()

	var nilRedactor *Redactor
	if got := nilRedactor.Redact("hello"); got != "hello" {
		t.Fatalf("nil Redactor.Redact = %q, want %q", got, "hello")
	}

	secret := "very-sensitive-runner-token"
	r := NewRedactor(secret)

	formatted := []string{
		fmt.Sprintf("%v", r),
		fmt.Sprintf("%+v", r),
		fmt.Sprintf("%#v", r),
		r.String(),
		r.GoString(),
	}
	for _, out := range formatted {
		if strings.Contains(out, secret) {
			t.Fatalf("formatted redactor leaked secret: %q", out)
		}
	}
}
