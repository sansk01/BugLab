package safety

import (
	"sort"
	"strings"
)

// RedactedPlaceholder is the replacement string written in place of explicit secrets.
const RedactedPlaceholder = "[REDACTED]"

// Redactor replaces explicitly provided secret strings with RedactedPlaceholder.
//
// This utility only redacts exact secret values supplied to NewRedactor. It does
// not automatically detect or infer unknown credentials, keys, or tokens.
type Redactor struct {
	replacer *strings.Replacer
}

// NewRedactor constructs a Redactor for the supplied explicit secrets.
// Empty values are ignored and duplicate values are removed. Secrets are sorted
// longest-first so overlapping secrets are completely masked in a single pass.
func NewRedactor(secrets ...string) *Redactor {
	if len(secrets) == 0 {
		return &Redactor{}
	}

	seen := make(map[string]struct{}, len(secrets))
	unique := make([]string, 0, len(secrets))
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		if _, exists := seen[secret]; exists {
			continue
		}
		seen[secret] = struct{}{}
		unique = append(unique, secret)
	}

	if len(unique) == 0 {
		return &Redactor{}
	}

	sort.Slice(unique, func(i, j int) bool {
		if len(unique[i]) != len(unique[j]) {
			return len(unique[i]) > len(unique[j])
		}
		return unique[i] < unique[j]
	})

	pairs := make([]string, 0, len(unique)*2)
	for _, secret := range unique {
		pairs = append(pairs, secret, RedactedPlaceholder)
	}

	return &Redactor{
		replacer: strings.NewReplacer(pairs...),
	}
}

// Redact replaces every occurrence of each configured secret in text with
// RedactedPlaceholder while leaving unrelated text unmodified.
func (r *Redactor) Redact(text string) string {
	if r == nil || r.replacer == nil || text == "" {
		return text
	}
	return r.replacer.Replace(text)
}

// String prevents fmt formatting from exposing configured secret values.
func (r *Redactor) String() string {
	return "Redactor(" + RedactedPlaceholder + ")"
}

// GoString prevents %#v formatting from exposing configured secret values.
func (r *Redactor) GoString() string {
	return "Redactor(" + RedactedPlaceholder + ")"
}
