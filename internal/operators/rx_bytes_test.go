//go:build !coraza.disabled_operators.rx

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"regexp/syntax"
	"strings"
	"testing"

	"github.com/ad3n/coraza/v3/experimental/plugins/plugintypes"
	"github.com/ad3n/coraza/v3/internal/corazawaf"
)

func TestRxMultibyteCountsBytes(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		input   string
		want    bool
	}{
		{"large expression byte retry", strings.Repeat("[ab]", 2100) + `|^.{3}$`, "€", true},
		{"medium byte retry with anchors", `^prefix[0-9]{12}.{2}end$`, "prefix123456789012éend", true},
		{"medium byte retry wrong width", `^prefix[0-9]{12}.{2}end$`, "prefix123456789012€end", false},
		{"offset padded with a two-byte sequence", `^RIFF.{4}WEBP`, "RIFF\xc2\xa8\x00\x00WEBP", true},
		{"offset with single bytes", `^RIFF.{4}WEBP`, "RIFF\xc0\xa8\x00\x00WEBP", true},
		{"offset with ASCII", `^RIFF.{4}WEBP`, "RIFF1234WEBP", true},
		{"offset with dots", `^RIFF....WEBP`, "RIFF\xc2\xa8\x00\x00WEBP", true},
		{"no match either way", `^RIFF.{4}WEBP`, "RIFF\xc2\xa8\x00\x00WEBX", false},
		{"length in bytes", `.{65,}`, "€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€", true},
		{"length of characters still matches", `^.{3}$`, "€€€", true},
		{"too short either way", `^.{4}$`, "€", false},
		{"unbounded loop is not selected", `^a.*b$`, "a€b", true},
		{"named character is not selected", `^é.{2}$`, "éab", true},
		{"named character keeps counting characters", `^é.{2}$`, "é€", false},
		{"negated class counted in bytes", `\W{4}`, "’’", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			op, err := newRX(plugintypes.OperatorOptions{Arguments: tt.pattern})
			if err != nil {
				t.Fatal(err)
			}
			tx := corazawaf.NewWAF().NewTransaction()
			if got := op.Evaluate(tx, tt.input); got != tt.want {
				t.Errorf("%q on %q = %v, want %v", tt.pattern, tt.input, got, tt.want)
			}
		})
	}
}

func TestRxMultibyteCapturesOriginalBytes(t *testing.T) {
	op, err := newRX(plugintypes.OperatorOptions{Arguments: `^RIFF(.{4})WEBP`})
	if err != nil {
		t.Fatal(err)
	}
	const input = "RIFF\xc2\xa8\x00\x00WEBP"
	for _, tc := range []struct {
		name string
		size int
	}{
		{"short", len(input)},
		{"medium", 512},
		{"medium odd length", 513},
		{"large", 8192},
		{"beyond retained capacity", maxRuneScratch + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := corazawaf.NewWAF().NewTransaction()
			defer tx.Close()
			tx.Capture = true
			if !op.Evaluate(tx, input+strings.Repeat("x", tc.size-len(input))) {
				t.Fatal("expected a match")
			}
			if got := tx.Variables().TX().Get("1")[0]; got != "\xc2\xa8\x00\x00" {
				t.Errorf("capture 1 = %q, want the four original bytes", got)
			}
		})
	}
}

func TestCountsMultibyte(t *testing.T) {
	for expr, want := range map[string]bool{
		`^RIFF.{4}WEBP`: true,
		`^RIFF....WEBP`: true,
		`[^<>]{1,64}`:   true,
		`\W{4}`:         true,
		`a.b`:           true,
		`hello.*world`:  false,
		`"[^"]+"`:       false,
		`^abc$`:         false,
		`^é.{4}x`:       false,
		`(`:             false,
	} {
		t.Run(expr, func(t *testing.T) {
			parsed, _ := syntax.Parse(expr, syntax.Perl)
			if _, got, _ := analyzeRX(parsed); got != want {
				t.Errorf("analyzeRX(%q) bytewise = %v, want %v", expr, got, want)
			}
		})
	}
}
