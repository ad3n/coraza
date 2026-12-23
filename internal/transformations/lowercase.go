// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import "github.com/ad3n/coraza/v3/internal/strings"

func lowerCase(data string) (string, bool, error) {
	// Only ASCII letters change; every other byte is kept as it is.
	for i := 0; i < len(data); i++ {
		if data[i] >= 'A' && data[i] <= 'Z' {
			res := []byte(data)
			for j := i; j < len(res); j++ {
				if b := res[j]; b >= 'A' && b <= 'Z' {
					res[j] = b + 32
				}
			}
			return strings.WrapUnsafe(res), true, nil
		}
	}
	return data, false, nil
}

func shortLowerCase(data string, blocks *strings.TextBlocks) (string, bool, error) {
	for i := 0; i < len(data); i++ {
		if data[i] >= 'A' && data[i] <= 'Z' {
			var buf [256]byte
			copy(buf[:], data)
			lowerASCII(buf[:len(data)], i)
			return blocks.Store(buf[:len(data)]), true, nil
		}
	}
	return data, false, nil
}

func lowerASCII(data []byte, start int) {
	for i := start; i < len(data); i++ {
		if c := data[i]; c >= 'A' && c <= 'Z' {
			data[i] = c + 32
		}
	}
}
