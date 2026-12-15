// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !purego && !tinygo && !coraza.disabled_operators.validateByteRange

package operators

const hasTextByteRangeSIMD = true

//go:noescape
func invalidTextBytes(data string) bool
