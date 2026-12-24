// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"strings"
	"testing"

	"github.com/ad3n/coraza/v3/experimental/plugins/plugintypes"
	"github.com/ad3n/coraza/v3/internal/corazawaf"
)

func TestRxExactMatchCapture(t *testing.T) {
	prefix := strings.Repeat("a", 4100)
	large := strings.Repeat("[ab]", 2100) + "|"
	tests := []struct {
		name, pattern, input string
		capture, match       bool
		want                 string // TX.0 afterwards ("" = nothing stored)
	}{
		{"large literal prefix after leading text", prefix + `([0-9]+)`, "!" + prefix + "42", true, true, prefix + "42"},
		{"large literal prefix absent", prefix + `([0-9]+)`, "!42", true, false, ""},
		{"large expression confirms Unicode", large + "é", "ü", true, false, ""},
		{"large expression after generation wrap", large + `(?m)^([x-z]+)\b`, strings.Repeat(".", 65536) + "\nxyz", true, true, "xyz"},
		{"large expression boundary miss", large + `(?m)^([x-z]+)\b`, "\nxyz0", true, false, ""},
		{"large expression dense fallback", large + strings.Repeat("a?", 300) + "z", "az", true, true, "az"},
		{"large expression malformed UTF-8", large + `(.)!$`, "\xff!", true, true, "\xff!"},
		{"separated capture", `([a-z]+[ ]*:)end`, "123abc :end!", true, true, "abc :end"},
		{"delimiter absent", `[a-z]+[ ]*:`, "abcdef", true, false, ""},
		{"quoted alternatives", `[a-z]+(?:'x'|"y")`, "abc'y' def\"y\"", true, true, "def\"y\""},
		{"overlapping alternative", `[a-z]+(?:a|:)`, "aaaa:", true, true, "aaaa:"},
		{"overlapping separator", `[a-z]+[a-z]*:`, "abc:", true, true, "abc:"},
		{"negated class", `[^']*'`, "a\xff'", true, true, "a\xff'"},
		{"wrapped", `([a-z]+)`, "1abc2", true, true, "abc"},
		{"anchored group", `^([a-z]+)$`, "abc", true, true, "abc"},
		{"partial group", `x([0-9]+)`, "x12", true, true, "x12"},
		{"repeated group", `(ab)+`, "abab", true, true, "abab"},
		{"optional group", `(a*)`, "b", true, true, ""},
		{"binary counts each byte", `^start(.{2})[a-z]+\xff$`, "startéabc\xff", true, true, "startéabc\xff"},
		{"binary rejects extra byte", `^start(.{2})[a-z]+\xff$`, "start€abc\xff", true, false, ""},
		{"rewritten dotall after literal backslash", `(?i)^headerprefix\\.end$`, "HEADERPREFIX\\\nend", true, true, "HEADERPREFIX\\\nend"},
		{"binary token", `[\x80-\xff]+`, "x\xff\xa0y", true, true, "\xff\xa0"},
		{"no binary token", `[\x80-\xff]+`, "abc", true, false, ""},
		{"optional binary token", `(?:\xff|\b)`, "abc", true, true, ""},
		{"header token", `^[^;\s]+`, "text/plain; charset=UTF-8", true, true, "text/plain"},
		{"no token", `^[^;\s]+`, ";", true, false, ""},
		{"empty boundary", `\b`, "text", true, true, ""},
		{"no boundary", `\b`, " ", true, false, ""},
		{"whole input", "^.*$", "a\n\xffb", true, true, "a\n\xffb"},
		{"empty input", ".*", "", true, true, ""},
		{"no capture for wildcard", "^.*$", "abc", false, true, ""},
		{"dotall disabled", "(?-s).*", "a\nb", true, true, "a"},
		{"literal", `^/xmlrpc\.php$`, "/xmlrpc.php", true, true, "/xmlrpc.php"},
		{"case-insensitive keeps the input", `(?i)^upload$`, "UpLoad", true, true, "UpLoad"},
		{"no capture", `^/xmlrpc\.php$`, "/xmlrpc.php", false, true, ""},
		{"no match", `^/xmlrpc\.php$`, "/other", true, false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, pre := range []bool{false, true} {
				op, err := newRX(plugintypes.OperatorOptions{Arguments: tc.pattern, RxPreFilterEnabled: pre})
				if err != nil {
					t.Fatal(err)
				}

				tx := corazawaf.NewWAF().NewTransaction()
				defer tx.Close()

				tx.Capture = tc.capture
				if got := op.Evaluate(tx, tc.input); got != tc.match {
					t.Fatalf("%s (prefilter %v): match %v, want %v", tc.name, pre, got, tc.match)
				}
				got := ""
				v := tx.Variables().TX().Get("0")
				if (len(v) > 0) != (tc.capture && tc.match) {
					t.Fatalf("prefilter %v: unexpected capture presence %q", pre, v)
				}

				if len(v) > 0 {
					got = v[0]
				}

				if op, ok := op.(*rx); ok && tc.capture && tc.match && op.re.NumSubexp() == 1 {
					want := op.re.FindStringSubmatch(tc.input)[1]
					if group := tx.Variables().TX().Get("1"); len(group) == 0 || group[0] != want {
						t.Fatalf("prefilter %v: TX.1 = %q, want %q", pre, group, want)
					}
				}
				if got != tc.want {
					t.Errorf("%s (prefilter %v): TX.0 = %q, want %q", tc.name, pre, got, tc.want)
				}
			}
		})
	}
}
