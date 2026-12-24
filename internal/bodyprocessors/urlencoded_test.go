// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/ad3n/coraza/v3/experimental/plugins/plugintypes"
	"github.com/ad3n/coraza/v3/internal/bodyprocessors"
	"github.com/ad3n/coraza/v3/internal/corazawaf"
	utils "github.com/ad3n/coraza/v3/internal/strings"
)

func TestURLEncode(t *testing.T) {
	bp, err := bodyprocessors.GetBodyProcessor("urlencoded")
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("a", 10000)
	for _, tc := range []struct {
		name, body string
		buffered   bool
		want       map[string]string
	}{
		{"stream", "a=1&b=2&c=3", false, map[string]string{"a": "1", "b": "2", "c": "3"}},
		{"large buffered form", "a=1&b=" + long + "&c=x+y%2B", true, map[string]string{"a": "1", "b": long, "c": "x y+"}},
		{"escaped large field", "a=" + long + "%2B&b=2", true, map[string]string{"a": long + "+", "b": "2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := corazawaf.NewTransactionVariables()
			if tc.buffered {
				data := []byte(tc.body)
				var blocks utils.TextBlocks
				if !bodyprocessors.ProcessBuffered(bp, data, v, plugintypes.BodyProcessorOptions{}, &blocks) {
					t.Fatal("built-in form processor declined buffered input")
				}
				clear(data)
				blocks.ResetForReuse()
				blocks.Join("another", " request")
			} else if err := bp.ProcessRequest(strings.NewReader(tc.body), v, plugintypes.BodyProcessorOptions{}); err != nil {
				t.Fatal(err)
			}
			if v.RequestBody().Get() != tc.body {
				t.Error("raw form changed")
			}
			if got := v.RequestBodyLength().Get(); got != strconv.Itoa(len(tc.body)) {
				t.Errorf("length %s, want %d", got, len(tc.body))
			}
			for key, val := range tc.want {
				if got := v.ArgsPost().Get(key); len(got) != 1 || got[0] != val {
					t.Errorf("incorrect value for %q", key)
				}
			}
		})
	}
}

// TestURLEncodeArgumentLimit is a regression test for GHSA-3ww9-vw83-9w5x:
// the urlencoded body processor used to populate ARGS_POST directly with no
// bound, ignoring SecArgumentsLimit entirely.
func TestURLEncodeArgumentLimit(t *testing.T) {
	bp, err := bodyprocessors.GetBodyProcessor("urlencoded")
	if err != nil {
		t.Fatal(err)
	}
	v := corazawaf.NewTransactionVariables()

	var body strings.Builder
	for i := range 10000 {
		if i > 0 {
			body.WriteByte('&')
		}
		body.WriteString("a")
		body.WriteString(strconv.Itoa(i))
		body.WriteString("=1")
	}

	if err := bp.ProcessRequest(strings.NewReader(body.String()), v, plugintypes.BodyProcessorOptions{
		ArgumentLimit: 1000,
	}); err != nil {
		t.Fatal(err)
	}

	total := 0
	for i := range 10000 {
		if got := v.ArgsPost().Get("a" + strconv.Itoa(i)); len(got) > 0 {
			total++
		}
	}
	if total != 1000 {
		t.Errorf("expected exactly 1000 ARGS_POST entries, got %d", total)
	}
	if v.ArgumentsLimitReached().Get() != "1" {
		t.Error("expected ARGUMENTS_LIMIT_REACHED to be set")
	}
}

// TestURLEncodeArgumentLimitRepeatedKey is a regression test confirming the
// limit bounds the total number of values, not just distinct keys: many
// values under one repeated key must still be capped.
func TestURLEncodeArgumentLimitRepeatedKey(t *testing.T) {
	bp, err := bodyprocessors.GetBodyProcessor("urlencoded")
	if err != nil {
		t.Fatal(err)
	}
	v := corazawaf.NewTransactionVariables()

	body := strings.TrimSuffix(strings.Repeat("a=1&", 10000), "&")

	if err := bp.ProcessRequest(strings.NewReader(body), v, plugintypes.BodyProcessorOptions{
		ArgumentLimit: 1000,
	}); err != nil {
		t.Fatal(err)
	}

	if got := len(v.ArgsPost().Get("a")); got != 1000 {
		t.Errorf("expected exactly 1000 values under repeated key 'a', got %d", got)
	}
	if v.ArgumentsLimitReached().Get() != "1" {
		t.Error("expected ARGUMENTS_LIMIT_REACHED to be set")
	}
}

func TestURLEncodeNoArgumentLimit(t *testing.T) {
	bp, err := bodyprocessors.GetBodyProcessor("urlencoded")
	if err != nil {
		t.Fatal(err)
	}
	v := corazawaf.NewTransactionVariables()

	body := "a=1&b=2&c=3"
	if err := bp.ProcessRequest(strings.NewReader(body), v, plugintypes.BodyProcessorOptions{}); err != nil {
		t.Fatal(err)
	}
	if v.ArgumentsLimitReached().Get() == "1" {
		t.Error("expected ARGUMENTS_LIMIT_REACHED to be unset when ArgumentLimit is 0 (no limit)")
	}
	for _, k := range []string{"a", "b", "c"} {
		if len(v.ArgsPost().Get(k)) == 0 {
			t.Errorf("expected ARGS_POST to contain %q", k)
		}
	}
}

func BenchmarkURLEncodeArgumentLimit(b *testing.B) {
	var body strings.Builder
	for i := range 10000 {
		if i > 0 {
			body.WriteByte('&')
		}
		body.WriteString("a")
		body.WriteString(strconv.Itoa(i))
		body.WriteString("=1")
	}
	bodyStr := body.String()

	bp, err := bodyprocessors.GetBodyProcessor("urlencoded")
	if err != nil {
		b.Fatal(err)
	}
	for i := 0; i < b.N; i++ {
		v := corazawaf.NewTransactionVariables()
		if err := bp.ProcessRequest(strings.NewReader(bodyStr), v, plugintypes.BodyProcessorOptions{
			ArgumentLimit: 1000,
		}); err != nil {
			b.Fatal(err)
		}
	}
}
