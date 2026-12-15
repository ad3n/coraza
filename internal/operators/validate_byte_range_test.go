// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ad3n/coraza/v3/experimental/plugins/plugintypes"
	"github.com/ad3n/coraza/v3/internal/corazawaf"
)

func TestValidateByteRangeCase4(t *testing.T) {
	ranges := "0-255"
	opts := plugintypes.OperatorOptions{
		Arguments: ranges,
	}
	op, err := newValidateByteRange(opts)
	if err != nil {
		t.Error("Cannot init byte range operator")
	}
	tx := getTransaction()
	if op.Evaluate(tx, "\u00d0\u0090") {
		t.Error("Invalid byte between ranges (negative)", []byte("\u00d0\u0090"))
	}
}

func TestValidateByteRangeCase5(t *testing.T) {
	ranges := "9,10,13,32-126,128-255"
	opts := plugintypes.OperatorOptions{
		Arguments: ranges,
	}
	op, err := newValidateByteRange(opts)
	if err != nil {
		t.Fatal(err)
	}

	if op.Evaluate(nil, "/\ufffdindex.html?test=test1") {
		t.Error("Invalid byte between ranges (negative)", []byte("/\ufffdindex.html?test=test1"))
	}

	for _, size := range []int{15, 16, 17, 31, 32, 33, 47, 48, 49, 64, 65} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			input := []byte(strings.Repeat("a", size))
			for offset := range input {
				for value := range 256 {
					input[offset] = byte(value)
					want := value < 32 && value != 9 && value != 10 && value != 13 || value == 127
					if got := op.Evaluate(nil, string(input)); got != want {
						t.Fatalf("offset %d, byte %d: got %v, want %v", offset, value, got, want)
					}
				}

				input[offset] = 'a'
			}
		})
	}
}

func getTransaction() *corazawaf.Transaction {
	waf := corazawaf.NewWAF()
	return waf.NewTransaction()
}

func BenchmarkValidateByteRange(b *testing.B) {
	ranges := "9,10,13,32-126,128-255"
	opts := plugintypes.OperatorOptions{
		Arguments: ranges,
	}
	op, err := newValidateByteRange(opts)
	if err != nil {
		b.Fatal(err)
	}

	for _, size := range []int{8, 15, 16, 22, 32, 64, 128, 512, 4096} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			input := strings.Repeat("a", size)
			b.ReportAllocs()
			b.SetBytes(int64(size))
			for b.Loop() {
				op.Evaluate(nil, input)
			}
		})
	}
}
