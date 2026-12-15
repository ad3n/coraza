// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build (!amd64 || purego || tinygo) && !coraza.disabled_operators.validateByteRange

package operators

const hasTextByteRangeSIMD = false

func invalidTextBytes(data string) bool {
	return textByteRangeTable.Evaluate(nil, data)
}
