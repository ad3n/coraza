//go:build !coraza.disabled_operators.rx

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"regexp/syntax"
	"strings"
	"unicode/utf8"

	binarysyntax "rsc.io/binaryregexp/syntax"

	"github.com/ad3n/coraza/v3/internal/sync"
)

// Medium programs also use Go's machine pool on long inputs. Below
// this cutoff, checking a second program rarely pays for itself.
const (
	sparseMin       = 16
	binarySparseMin = 8
	sparseLimit     = 8192
)

type sparseRegexp struct {
	prefix  string
	inst    []sparseInst
	classes [][2]uint64
	start   uint16
}

// Six bytes per instruction. No references to the original syntax tree.
type sparseInst struct {
	out, arg uint16
	op       syntax.InstOp
}

func sparseProgram(expr string, parsed *syntax.Regexp) *sparseRegexp {
	// Short expressions can still expand through counted repetitions.
	if len(expr) <= sparseMin && !strings.Contains(expr, "{") {
		return nil
	}
	simplified := parsed.Simplify()
	// Include the initial fail and final match instructions.
	if left := sparseBudget(simplified, sparseLimit-2); left < 0 || left >= sparseLimit-sparseMin {
		return nil
	}
	prog, err := syntax.Compile(simplified)
	if err != nil || len(prog.Inst) <= sparseMin || len(prog.Inst) > sparseLimit {
		return nil
	}
	// Go can skip ahead with a literal prefix. Avoid replacing that
	// search with a rune-by-rune scan.
	if prefix, _ := prog.Prefix(); len(prefix) > 0 {
		return &sparseRegexp{prefix: prefix}
	}
	return compactProgram(prog)
}

// The instruction limit bounds both jump targets and class indices.
// Collapse all non-ASCII runes to one symbol. This may add candidate
// matches, which regexp will check against the original input.
func compactProgram(prog *syntax.Prog) *sparseRegexp {
	p := &sparseRegexp{start: uint16(prog.Start), inst: make([]sparseInst, len(prog.Inst))}
	classes := make(map[[2]uint64]uint16)
	for pc, i := range prog.Inst {
		inst := sparseInst{op: i.Op, out: uint16(i.Out), arg: uint16(i.Arg)}
		switch i.Op {
		case syntax.InstRune1:
			inst.arg = uint16(min(i.Rune[0], utf8.RuneSelf))
		case syntax.InstRune:
			inst.arg = p.classIndex(classes, sparseClass(&i))
		}
		p.inst[pc] = inst
	}
	return p
}

// InstRune stores sorted inclusive ranges, except for a folded
// singleton where Go handles the Unicode folding cycle.
func sparseClass(i *syntax.Inst) (mask [2]uint64) {
	if len(i.Rune) == 1 {
		for r := rune(0); r < utf8.RuneSelf; r++ {
			if i.MatchRune(r) {
				mask[r>>6] |= 1 << (r & 63)
			}
		}
		return mask
	}
	for j := 0; j < len(i.Rune) && i.Rune[j] < utf8.RuneSelf; j += 2 {
		for r, hi := i.Rune[j], min(i.Rune[j+1], utf8.RuneSelf-1); r <= hi; r++ {
			mask[r>>6] |= 1 << (r & 63)
		}
	}
	return mask
}

// Bound the second compile even when nested repeats share subtrees.
func sparseBudget(re *syntax.Regexp, left int) int {
	switch re.Op {
	case syntax.OpLiteral:
		left -= len(re.Rune)
	case syntax.OpConcat: // Only links its children.
	case syntax.OpAlternate:
		left -= len(re.Sub) - 1
	case syntax.OpCapture:
		left -= 2
	default:
		left--
	}
	for _, sub := range re.Sub {
		if left < 0 {
			break
		}
		left = sparseBudget(sub, left)
	}
	return left
}

// Use the binary parser's own instructions. In particular, a byte above
// 127 is a single input symbol even inside a valid UTF-8 sequence.
func binarySparseProgram(parsed *binarysyntax.Regexp) *sparseRegexp {
	tree := parsed.Simplify()
	// Bound the second compilation, including repeated subtrees.
	if left := binaryBudget(tree, sparseLimit); left < 0 || left >= sparseLimit-binarySparseMin {
		return nil
	}
	prog, err := binarysyntax.Compile(tree)
	if err != nil || len(prog.Inst) <= binarySparseMin || len(prog.Inst) > sparseLimit {
		return nil
	}
	p := &sparseRegexp{start: uint16(prog.Start), inst: make([]sparseInst, len(prog.Inst))}
	classes := make(map[[2]uint64]uint16)
	for pc, i := range prog.Inst {
		inst := sparseInst{out: uint16(i.Out)}
		switch i.Op {
		case binarysyntax.InstAlt, binarysyntax.InstAltMatch:
			inst.op = syntax.InstAlt
			inst.arg = uint16(i.Arg)
		case binarysyntax.InstNop, binarysyntax.InstCapture, binarysyntax.InstEmptyWidth:
			// Ignoring assertions can only add candidates for confirmation.
			inst.op = syntax.InstNop
		case binarysyntax.InstRune1:
			inst.op = syntax.InstRune1
			inst.arg = uint16(min(i.Rune[0], utf8.RuneSelf))
		case binarysyntax.InstRune:
			inst.op = syntax.InstRune
			var mask [2]uint64
			for r := rune(0); r < utf8.RuneSelf; r++ {
				if i.MatchRune(r) {
					mask[r>>6] |= 1 << (r & 63)
				}
			}
			inst.arg = p.classIndex(classes, mask)
		case binarysyntax.InstRuneAny, binarysyntax.InstRuneAnyNotNL:
			inst.op = syntax.InstRuneAny
		case binarysyntax.InstFail:
			inst.op = syntax.InstFail
		case binarysyntax.InstMatch:
			inst.op = syntax.InstMatch
		default:
			return nil
		}
		p.inst[pc] = inst
	}
	return p
}

func binaryBudget(re *binarysyntax.Regexp, left int) int {
	left -= 1
	if re.Op == binarysyntax.OpLiteral {
		left -= len(re.Rune)
	}
	for _, sub := range re.Sub {
		if left < 0 {
			break
		}
		left = binaryBudget(sub, left)
	}
	return left
}

func (p *sparseRegexp) classIndex(classes map[[2]uint64]uint16, mask [2]uint64) uint16 {
	if idx, ok := classes[mask]; ok {
		return idx
	}
	idx := uint16(len(p.classes))
	classes[mask] = idx
	p.classes = append(p.classes, mask)
	return idx
}

// Only instruction indices and generation numbers survive pool reuse.
type sparseState struct {
	seen   [sparseLimit]uint16
	queues [2][256]uint16
	gen    uint16
}

var sparsePool = sync.NewPool(func() any { return new(sparseState) })

// A possible match always goes through regexp for ordering and captures.
// A definite miss still permits the independent bytewise retry in Evaluate.
func sparsePossible(prog *sparseRegexp, value string, bytewise bool) bool {
	if prog.prefix != "" {
		// A UTF-8 prefix is not necessarily present in the original bytes.
		return bytewise || strings.Contains(value, prog.prefix)
	}
	m := sparsePool.Get().(*sparseState)
	ok := m.possible(prog, value, bytewise)
	sparsePool.Put(m)
	return ok
}

func (m *sparseState) possible(p *sparseRegexp, s string, bytewise bool) bool {
	a, b := &m.queues[0], &m.queues[1]
	n := 0
	prev := rune(-1)
	for {
		r, w := rune(-1), 0
		if len(s) > 0 {
			r, w = rune(s[0]), 1
			if !bytewise && r >= utf8.RuneSelf {
				r, w = utf8.DecodeRuneInString(s)
			}
		}
		m.gen++
		if m.gen == 0 {
			clear(m.seen[:])
			m.gen = 1
		}
		// Start an unanchored search at every position, including EOF.
		// The current stack also holds epsilon transitions. The next stack
		// only receives transitions that consumed this rune.
		a[n] = p.start
		n++
		k := 0
		for n > 0 {
			n--
			pc := a[n]
			// Capture history cannot affect reachability in Go regexps.
			for m.seen[pc] != m.gen {
				m.seen[pc] = m.gen
				inst := p.inst[pc]
				switch inst.op {
				case syntax.InstFail:
				case syntax.InstAlt, syntax.InstAltMatch:
					if n == len(a) {
						return true
					}
					a[n] = inst.arg
					n++
					pc = inst.out
					continue
				case syntax.InstCapture, syntax.InstNop:
					pc = inst.out
					continue
				case syntax.InstEmptyWidth:
					if required := syntax.EmptyOp(inst.arg); syntax.EmptyOpContext(prev, r)&required == required {
						pc = inst.out
						continue
					}
				case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
					if r >= 0 && p.accepts(inst, r) {
						// Reserve one slot for the next start. On overflow let Go decide.
						if k == len(b)-1 {
							return true
						}
						b[k] = inst.out
						k++
					}
				default:
					// InstMatch or an unknown instruction requires confirmation.
					return true
				}
				break
			}
		}
		if w == 0 {
			return false
		}
		s = s[w:]
		prev = r
		a, b = b, a
		n = k
	}
}

func (p *sparseRegexp) accepts(i sparseInst, r rune) bool {
	switch i.op {
	case syntax.InstRune1:
		return rune(i.arg) == min(r, utf8.RuneSelf)
	case syntax.InstRuneAny:
		return true
	case syntax.InstRuneAnyNotNL:
		return r != '\n'
	default:
		// Conservatively accept every non-ASCII rune in character classes.
		return r >= utf8.RuneSelf || p.classes[i.arg][r>>6]&(1<<(r&63)) != 0
	}
}
