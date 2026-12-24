// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package strings

import (
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
	"unsafe"
)

const letterBytes = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

// RandomString returns a pseudorandom string of length n.
//
// It is safe to use in concurrent environments: math/rand/v2's top-level
// functions are goroutine-safe and lock-free, drawing from a per-P generator
// that is seeded randomly at startup.
//
// This used to hold a package-level sync.Mutex around a manually seeded
// rand.Source (added in #430, Sept 2022). That was the right fix at the time:
// on Go 1.19 the math/rand global source was guarded by an internal mutex and
// had to be seeded by hand, so sharing one Source across goroutines needed
// external synchronisation. Both reasons are gone -- Go 1.20 made the global
// source auto-seeded and lock-free, and Go 1.22 added math/rand/v2 -- and the
// mutex had become the bottleneck it was meant to make safe: the generator runs
// once per automatic transaction ID, so under load
// every transaction contended on it and throughput got *worse* as cores were
// added. See BenchmarkRandomString.
func RandomString(n int) string {
	b := make([]byte, n)
	FillRandom(b)
	return string(b)
}

// FillRandom fills dst with independently sampled ASCII letters.
func FillRandom(b []byte) {
	for i := range b {
		b[i] = letterBytes[rand.IntN(len(letterBytes))]
	}
}

// ValidHex returns true if the byte is a valid hex character
func ValidHex(x byte) bool {
	return (x >= '0' && x <= '9') || (x >= 'a' && x <= 'f') || (x >= 'A' && x <= 'F')
}

// X2c converts a hex character to its ascii value
func X2c(what string) byte {
	var digit byte
	switch {
	case what[0] >= 'A':
		digit = ((what[0] & 0xdf) - 'A') + 10
	default:
		digit = what[0] - '0'
	}

	digit *= 16
	switch {
	case what[1] >= 'A':
		digit += ((what[1] & 0xdf) - 'A') + 10
	default:
		digit += what[1] - '0'
	}

	return digit
}

// MaybeRemoveQuotes removes the quotes from the string if it begins and ends with them.
func MaybeRemoveQuotes(s string) string {
	if len(s) < 2 {
		return s
	}

	switch s[0] {
	case '"':
		if s[len(s)-1] != '"' {
			return s
		}
	case '\'':
		if s[len(s)-1] != '\'' {
			return s
		}
	default:
		return s
	}

	return s[1 : len(s)-1]
}

// UnescapeQuotedString unescapes `\"` sequences to `"` in seclang quoted
// strings. This is the only escape sequence recognized by the seclang quoted
// string parser — backslashes before any other character (including other
// backslashes) are left as-is so that operator arguments like regex patterns
// are passed through unchanged.
func UnescapeQuotedString(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}

	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && s[i+1] == '"' {
			sb.WriteByte('"')
			i++ // skip the quote
			continue
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

// InSlice returns true if the string is in the slice
func InSlice(a string, list []string) bool {
	return slices.Contains(list, a)
}

// WrapUnsafe wraps the provided buffer as a string. The buffer
// must not be mutated after calling this function.
func WrapUnsafe(buf []byte) string {
	return *(*string)(unsafe.Pointer(&buf))
}

// HasRegex checks if s is enclosed in unescaped forward slashes (e.g. "/pattern/"),
// consistent with the ModSecurity regex delimiter convention. It returns (true, pattern)
// where pattern is the content between the slashes. Escaped closing slashes (e.g. "/foo\/")
// are treated as plain strings and return (false, s).
func HasRegex(s string) (bool, string) {
	if len(s) < 2 || s[0] != '/' {
		return false, s
	}
	lastIdx := len(s) - 1
	if s[lastIdx] != '/' {
		return false, s
	}
	// "//" edge-case: empty pattern
	if lastIdx == 1 {
		return true, ""
	}
	// Count consecutive backslashes immediately before the closing '/'.
	// An even count (including zero) means the '/' is unescaped.
	backslashes := 0
	for i := lastIdx - 1; i >= 0 && s[i] == '\\'; i-- {
		backslashes++
	}
	if backslashes%2 == 0 {
		return true, s[1:lastIdx]
	}
	return false, s
}

// ToLower folds the case of a collection key. A key that is not valid UTF-8
// only gets its ASCII letters folded, so different undecodable bytes stay apart.
func ToLower(s string) string {
	if utf8.ValidString(s) {
		return strings.ToLower(s)
	}
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// TrimASCIISpace trims ASCII white space (space, \t, \n, \v, \f, \r) from both
// ends of s. Unlike strings.TrimSpace it keeps Unicode spaces such as U+00A0.
func TrimASCIISpace(s string) string {
	return strings.Trim(s, " \t\n\v\f\r")
}

// TextBlocks groups short immutable results from a single transaction.
// Previously returned strings remain valid after Reset. Never copy a
// non-empty TextBlocks or write to a previously published prefix.
type TextBlocks struct {
	shared     *TextBlocks
	offsets    [64]uint16
	buf        strings.Builder
	blockSize  int
	sharedLeft int
	used       int
	hint       int
}

// Batching reports whether this transaction has started a block or the
// previous transaction used enough short text to justify batching.
func (b *TextBlocks) Batching() bool { return b.hint > 0 || b.buf.Len() != 0 }

// Limit how much phase data can use the transaction's append-only block.
func (b *TextBlocks) ShareShortStorage(dst *TextBlocks) {
	b.blockSize = 512
	if dst.Batching() {
		b.shared = dst
		b.sharedLeft = b.blockSize
	}
}

func (b *TextBlocks) Join(parts ...string) string {
	n := 0
	var first, last byte
	for _, part := range parts {
		if len(part) > 256-n {
			return strings.Join(parts, "")
		}
		if len(part) > 0 {
			if n == 0 {
				first = part[0]
			}
			last = part[len(part)-1]
		}
		n += len(part)
	}

	if n == 0 {
		return ""
	}
	slot := b.slot(n, first, last)
	if old := b.previous(slot, n); old != "" && EqualParts(old, parts) {
		return old
	}
	start := b.reserve(slot, n)
	for _, part := range parts {
		b.buf.WriteString(part)
	}
	return b.buf.String()[start:]
}

func EqualParts(s string, parts []string) bool {
	for _, part := range parts {
		if !strings.HasPrefix(s, part) {
			return false
		}

		s = s[len(part):]
	}

	return len(s) == 0
}

// Lower uses the same case folding as ToLower, including for invalid UTF-8.
func (b *TextBlocks) Lower(s string) string {
	if len(s) > 256 {
		return ToLower(s)
	}
	var buf [256]byte
	changed := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 128 {
			return ToLower(s)
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
			changed = true
		}
		buf[i] = c
	}

	if !changed {
		return s
	}

	return b.Store(buf[:len(s)])
}

// Collisions require a full comparison before reuse. Offsets are
// one-based and belong to the current block, so no old block is retained.
func (b *TextBlocks) slot(n int, first, last byte) *uint16 {
	return &b.offsets[(31*(n+int(first))+int(last))%len(b.offsets)]
}

func (b *TextBlocks) previous(slot *uint16, n int) string {
	if pos := int(*slot); pos != 0 && pos-1+n <= b.buf.Len() {
		return b.buf.String()[pos-1 : pos-1+n]
	}
	return ""
}

func (b *TextBlocks) reserve(slot *uint16, n int) int {
	if b.buf.Cap()-b.buf.Len() < n {
		size := b.blockSize
		if size == 0 {
			size = 1024
		}
		if b.used == 0 {
			size = max(size, b.hint)
		}
		clear(b.offsets[:])
		b.buf.Reset()
		b.buf.Grow(max(n, size))
	}
	*slot = uint16(b.buf.Len() + 1)
	b.used += n
	return b.buf.Len()
}

func (b *TextBlocks) Reset() {
	*b = TextBlocks{}
}

// Only a bounded size estimate survives transaction reuse. Published
// strings keep their own backing storage.
func (b *TextBlocks) ResetForReuse() {
	used := b.used
	b.Reset()
	if used > 1024 {
		b.hint = min(used, 8192)
	}
}

func (b *TextBlocks) Len() int { return b.buf.Len() }

// Decimal batches formatted numbers when storage is already active.
// FormatInt supplies constant strings for small non-negative numbers.
func (b *TextBlocks) Decimal(n int64) string {
	if (n >= 0 && n < 100) || b == nil || (b.shared == nil && !b.Batching()) {
		return strconv.FormatInt(n, 10)
	}
	var buf [20]byte
	return b.Store(strconv.AppendInt(buf[:0], n, 10))
}

// Store copies a short scratch result into the current immutable block.
func (b *TextBlocks) Store(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	if len(data) > 256 {
		return string(data)
	}

	dst := b
	if len(data) <= b.sharedLeft {
		dst = b.shared
	}
	slot := dst.slot(len(data), data[0], data[len(data)-1])
	if old := dst.previous(slot, len(data)); old == string(data) {
		return old
	}
	if dst != b {
		b.sharedLeft -= len(data)
	}
	start := dst.reserve(slot, len(data))
	dst.buf.Write(data)
	return dst.buf.String()[start:]
}
