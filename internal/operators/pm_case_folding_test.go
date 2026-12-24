// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ad3n/coraza/v3/experimental/plugins/plugintypes"
)

func TestPMPhraseAsWritten(t *testing.T) {
	const dict = "pattern patterned path pathos packet package padding password paste passing pause payload payment panic part pace page"
	for _, tc := range []struct {
		phrase, input string
		want          bool
	}{
		{"Админ", "x Админ x", true},
		{"Админ", "x админ x", true},
		{"админ", "x Админ x", false},
		{"Ⱥ", "Ⱥ", true},
		{"caf\xe9", "x caf\xe9 x", true},
		{"caf\xe9", "x caf\ufffd x", false},
		{"Select", "x sELECT x", true},
		{"select", "x SELECT x", true},
		{dict, "x pATTERNED", true},
		{dict, "x pATH", true},
		{dict, "x pATIENCE", false},
		{dict, strings.Repeat("x", 10000) + "pATTERNED", true},
		{dict, strings.Repeat("x", 10000) + "pATIENCE", false},
	} {
		t.Run(tc.phrase+"/"+tc.input[max(0, len(tc.input)-24):], func(t *testing.T) {
			op, err := newPM(plugintypes.OperatorOptions{Arguments: tc.phrase})
			if err != nil {
				t.Fatal(err)
			}
			if got := op.Evaluate(newTestTx(), tc.input); got != tc.want {
				t.Errorf("@pm %q on %q: got %v, want %v", tc.phrase, tc.input, got, tc.want)
			}
		})
	}
}

func TestPMFromFilePhraseAsWritten(t *testing.T) {
	root := fstest.MapFS{"l.dat": &fstest.MapFile{Data: []byte("Админ\ncaf\xe9\nSelect\n")}}
	op, err := newPMFromFile(plugintypes.OperatorOptions{Arguments: "l.dat", Path: []string{"."}, Root: root})
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]bool{"x Админ x": true, "x админ x": true, "x caf\xe9 x": true, "x sELECT x": true, "x other x": false} {
		if got := op.Evaluate(newTestTx(), in); got != want {
			t.Errorf("%q: got %v, want %v", in, got, want)
		}
	}
}
