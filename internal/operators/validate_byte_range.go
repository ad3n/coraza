// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.disabled_operators.validateByteRange

package operators

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/ad3n/coraza/v3/experimental/plugins/plugintypes"
)

// Description:
// Validates that the byte values used in input fall into the specified range(s).
// Returns true (violation) if any byte is found outside the allowed ranges. Useful for
// detecting binary data, control characters, or restricting character sets.
//
// Arguments:
// Comma-separated byte values or ranges (e.g., "10, 13, 32-126" for printable ASCII).
// Ranges are specified as "start-end" and individual bytes as single numbers (0-255).
//
// Returns:
// true if any byte is outside the allowed range (violation detected), false if all bytes are valid
//
// Example:
// ```seclang
// # Allow only printable ASCII characters
// SecRule ARGS "@validateByteRange 10, 13, 32-126" "id:189,deny,log,msg:'Invalid characters'"
//
// # Detect null bytes
// SecRule REQUEST_URI "@validateByteRange 1-255" "id:190,deny"
// ```
type validateByteRange struct {
	validBytes [256]bool // array, not slice, so don't pass as-is to functions
}

type textByteRange struct{}

var textByteRangeTable = func() validateByteRange {
	var table validateByteRange
	for i := range table.validBytes {
		table.validBytes[i] = i >= 32 && i != 127 || i == 9 || i == 10 || i == 13
	}

	return table
}()

var _ plugintypes.Operator = (*validateByteRange)(nil)

func newValidateByteRange(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	data := options.Arguments

	if data == "" {
		return &unconditionalMatch{}, nil
	}

	var validBytes [256]bool
	for br := range strings.SplitSeq(data, ",") {
		br = strings.TrimSpace(br)
		start, end, ok := strings.Cut(br, "-")

		if !ok {
			switch b, err := strconv.Atoi(start); {
			case err != nil:
				return nil, err
			default:
				switch err := validateByte(b); {
				case err != nil:
					return nil, err
				default:
					validBytes[b] = true
				}
			}

			continue
		}

		s, err := strconv.Atoi(start)
		if err != nil {
			return nil, err
		}

		if err := validateByte(s); err != nil {
			return nil, err
		}

		e, err := strconv.Atoi(end)
		if err != nil {
			return nil, err
		}

		if err := validateByte(e); err != nil {
			return nil, err
		}

		for i := s; i <= e; i++ {
			validBytes[i] = true
		}
	}

	if hasTextByteRangeSIMD && validBytes == textByteRangeTable.validBytes {
		return textByteRange{}, nil
	}

	return &validateByteRange{validBytes: validBytes}, nil
}

func validateByte(b int) error {
	if b < 0 || b > 255 {
		return fmt.Errorf("invalid byte %d", b)
	}
	return nil
}

func (o *validateByteRange) Evaluate(tx plugintypes.TransactionState, data string) bool {
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !o.validBytes[c] {
			return true
		}
	}
	return false
}

func (textByteRange) Evaluate(tx plugintypes.TransactionState, data string) bool {
	if hasTextByteRangeSIMD && len(data) >= 16 {
		return invalidTextBytes(data)
	}

	return textByteRangeTable.Evaluate(tx, data)
}

func init() {
	Register("validateByteRange", newValidateByteRange)
}
