//go:build !coraza.disabled_operators.rx

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"regexp/syntax"
	"unicode"
	"unicode/utf8"

	"github.com/ad3n/coraza/v3/experimental/plugins/plugintypes"
	"github.com/ad3n/coraza/v3/internal/sync"
)

// analyzeRX reports a lower length bound and whether expr counts characters with an atom that
// matches any character, such as . or [^x] (outside a * or + loop), and
// names no non-ASCII character itself. Such an expression sees a multi-byte
// sequence as one atom, where a byte matcher sees several.
func analyzeRX(re *syntax.Regexp) (minimum int, bytewise, fullGroup bool) {
	if re == nil {
		return 0, false, false
	}
	counted, named := false, false
	var walk func(re *syntax.Regexp, loop bool)
	walk = func(re *syntax.Regexp, loop bool) {
		switch re.Op {
		case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
			counted = counted || !loop
		case syntax.OpCharClass:
			switch last := re.Rune[len(re.Rune)-1]; {
			case last == unicode.MaxRune:
				counted = counted || !loop
			case last >= utf8.RuneSelf:
				named = true
			}
		case syntax.OpLiteral:
			for _, r := range re.Rune {
				named = named || r >= utf8.RuneSelf
			}
		}
		inLoop := re.Op == syntax.OpStar || re.Op == syntax.OpPlus
		for _, sub := range re.Sub {
			walk(sub, inLoop)
		}
	}
	walk(re, false)
	// A single outer capture, possibly surrounded by anchors, has the
	// same byte span as the whole match. Repetition outside it would
	// capture only the last iteration, so accept only these tree shapes.
	fullGroup = re.Op == syntax.OpCapture
	if re.Op == syntax.OpConcat && len(re.Sub) == 3 && re.Sub[1].Op == syntax.OpCapture {
		first, last := re.Sub[0].Op, re.Sub[2].Op
		fullGroup = (first == syntax.OpBeginText || first == syntax.OpBeginLine) && (last == syntax.OpEndText || last == syntax.OpEndLine)
	}
	return minLen(re), counted && !named, fullGroup
}

// Reuse one scratch buffer across input sizes, without retaining large bodies.
const maxRuneScratch = 16 << 10

var runeScratch = sync.NewPool(func() any { return new([]byte) })

func (o *rx) matchBytes(tx plugintypes.TransactionState, value string) bool {
	// Encoding each byte as a rune takes at most two bytes.
	scratch := runeScratch.Get().(*[]byte)
	buf := *scratch
	if cap(buf)/2 < len(value) {
		size := len(value)
		for i := 0; i < len(value); i++ {
			if value[i] >= utf8.RuneSelf {
				size++
			}
		}
		if cap(buf) < size {
			buf = make([]byte, 0, size)
		}
	}
	for i := 0; i < len(value); i++ {
		buf = utf8.AppendRune(buf, rune(value[i]))
	}
	var ok bool
	if tx.Capturing() {
		indices := o.re.FindSubmatchIndex(buf)
		ok = indices != nil
		for i := 0; i < len(indices) && i < 20; i += 2 {
			field := ""
			if start, end := indices[i], indices[i+1]; start >= 0 {
				// Every encoded rune corresponds to one original byte.
				lo := utf8.RuneCount(buf[:start])
				field = value[lo : lo+utf8.RuneCount(buf[start:end])]
			}
			tx.CaptureField(i/2, field)
		}
	} else {
		ok = o.re.Match(buf)
	}
	if cap(buf) <= maxRuneScratch {
		clear(buf)
		*scratch = buf[:0]
	}
	runeScratch.Put(scratch)
	return ok
}
