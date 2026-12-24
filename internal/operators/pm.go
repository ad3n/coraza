// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.disabled_operators.pm

package operators

import (
	"strings"
	"unicode/utf8"

	ahocorasick "github.com/petar-dambovaliev/aho-corasick"

	"github.com/ad3n/coraza/v3/experimental/plugins/plugintypes"
)

// Description:
// Performs case-insensitive pattern matching using the Aho-Corasick algorithm for efficient
// multi-pattern searching. Matches keywords separated by white space or patterns provided as arguments.
//
// Arguments:
// Keywords or patterns to match, separated by white space. Supports Snort data syntax like "A|42|C|44|F"
// for hex notation. ASCII letters match case-insensitively; other bytes match as written, and a phrase with
// non-ASCII bytes also matches in its lower-cased form.
//
// Returns:
// true if any of the patterns are found in the input, false otherwise
//
// Example:
// ```seclang
// # Detect known malicious user agents
// SecRule REQUEST_HEADERS:User-Agent "@pm WebZIP WebCopier Webster" "id:170,deny,log"
//
// # Match multiple attack patterns
// SecRule ARGS "@pm <script> javascript: onerror=" "id:171,deny"
// ```
type pm struct {
	matcher  ahocorasick.AhoCorasick
	extended *phraseFilter
	unique   []string
	minLen   int // length of the shortest pattern
	prefixes [32]uint64
}

var _ plugintypes.Operator = (*pm)(nil)

func newPM(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	data := options.Arguments

	dict := pmPatterns(pmDict(data))
	builder := ahocorasick.NewAhoCorasickBuilder(ahocorasick.Opts{
		AsciiCaseInsensitive: true,
		MatchOnlyWholeWords:  false,
		MatchKind:            ahocorasick.LeftMostLongestMatch,
		DFA:                  true,
	})

	m, _ := memoizeDo(options.Memoizer, memoizeKey("pm", dict...), func() (any, error) { return builder.Build(dict), nil })
	return newPhraseMatcher(m.(ahocorasick.AhoCorasick), dict), nil
}

// pmDict splits the argument into phrases, separated by runs of white space
// outside |hex| parts, and decodes the hex parts (see decodeHexContent).
func pmDict(data string) []string {
	return decodeHexContent(data, true)
}

func newPhraseMatcher(m ahocorasick.AhoCorasick, patterns []string) *pm {
	o := &pm{matcher: m, minLen: minPatternLen(patterns)}
	if o.minLen >= 2 {
		unique := len(patterns) <= 16
		// Large dictionaries often share three-byte prefixes. A second
		// check covers up to sixteen bytes without storing the phrases.
		if !unique && o.minLen >= 4 && o.minLen <= 128 {
			o.extended = &phraseFilter{entries: make([]phraseEntry, 0, min(len(patterns), 2048))}
		}
		for _, pattern := range patterns {
			h := phrasePrefix(pattern, o.minLen)
			if o.extended != nil {
				o.extended.add(h, pattern)
			}
			bit := uint64(1) << (h & 63)
			if len(pattern) > 128 || o.prefixes[h>>6]&bit != 0 {
				unique = false
			}
			o.prefixes[h>>6] |= bit
		}
		if unique {
			// Clone short phrases so slices cannot pin a large source file.
			o.unique = make([]string, len(patterns))
			for i, pattern := range patterns {
				o.unique[i] = strings.Clone(pattern)
			}
		}
	}
	return o
}

// Setting the ASCII case bit can merge distinct bytes. Collisions only
// trigger a full search, which still decides the match and capture.
func phrasePrefix(s string, shortest int) uint32 {
	h := uint32(s[0]|32)*31 + uint32(s[1]|32)
	if shortest >= 3 {
		h = h*31 + uint32(s[2]|32)
	}
	return h & 2047
}

// A bucket can contain several lengths, even when phrases share their
// first three bytes. Store one signature per phrase, without retaining
// the dictionary. Links are one-based so an empty bucket needs no setup.
type phraseFilter struct {
	entries []phraseEntry
	heads   [2048]uint16
}

type phraseEntry struct {
	hash   uint32
	next   uint16
	length uint8
}

func phraseHash(s string) uint32 {
	var h uint32
	for i := 0; i < len(s); i++ {
		h = h*16777619 ^ uint32(s[i]|32)
	}
	return h
}

func (f *phraseFilter) add(prefix uint32, pattern string) {
	// An empty chain forces a full search when the bounded index fills.
	if len(f.entries) == cap(f.entries) {
		f.heads[prefix] = 0
		return
	}
	n := min(len(pattern), 16)
	f.entries = append(f.entries, phraseEntry{hash: phraseHash(pattern[:n]), next: f.heads[prefix], length: uint8(n)})
	f.heads[prefix] = uint16(len(f.entries))
}

func (f *phraseFilter) possible(prefix uint32, value string) bool {
	// Bound work on dense buckets. A collision or a long chain sends
	// the whole input through Aho-Corasick for selection and capture.
	link := f.heads[prefix]
	if link == 0 {
		return true
	}
	for i := 0; link != 0 && i < 8; i++ {
		entry := f.entries[link-1]
		if len(value) >= int(entry.length) && phraseHash(value[:entry.length]) == entry.hash {
			return true
		}
		link = entry.next
	}
	return link != 0
}

func (o *pm) Evaluate(tx plugintypes.TransactionState, value string) bool {
	if len(value) < o.minLen {
		return false
	}
	// Bound the extra scan for large bodies and bypass short phrases.
	if o.minLen >= 2 && len(value) <= 16<<10 {
		for i := 0; i <= len(value)-o.minLen; i++ {
			h := phrasePrefix(value[i:], o.minLen)
			if o.prefixes[h>>6]&(1<<(h&63)) != 0 {
				if o.extended != nil && !o.extended.possible(h, value[i:]) {
					continue
				}
				// No earlier position can match. With distinct prefix hashes
				// there cannot be a longer match at this position either.
				for _, phrase := range o.unique {
					if strings.HasPrefix(value[i:], phrase) {
						tx.CaptureField(0, value[i:i+len(phrase)])
						return true
					}
				}
				return pmEvaluate(o.matcher, tx, value)
			}
		}
		return false
	}
	return pmEvaluate(o.matcher, tx, value)
}

// pmPatterns returns each phrase as written, plus its lower-cased form when the
// phrase has a non-ASCII byte (the matcher folds only ASCII letters).
func pmPatterns(phrases []string) []string {
	patterns := make([]string, 0, len(phrases))
	for _, p := range phrases {
		patterns = append(patterns, p)
		// strings.ToLower turns an invalid byte into U+FFFD, a phrase nobody wrote.
		if lower := strings.ToLower(p); lower != p && !isASCII(p) && utf8.ValidString(p) {
			patterns = append(patterns, lower)
		}
	}
	return patterns
}

// minPatternLen returns the length of the shortest pattern.
// If any pattern is empty it returns 0 immediately, disabling short-circuiting:
// an empty pattern matches every input, so no input can be safely skipped.
// If there are no patterns, it returns 0.
func minPatternLen(patterns []string) int {
	min := 0
	for _, p := range patterns {
		if len(p) == 0 {
			return 0
		}
		if min == 0 || len(p) < min {
			min = len(p)
		}
	}
	return min
}

func pmEvaluate(matcher ahocorasick.AhoCorasick, tx plugintypes.TransactionState, value string) bool {
	m := matcher.Iter(value).Next()
	if m == nil {
		return false
	}
	// Only the first phrase is captured, as TX.0. TX.1 to TX.9 belong to @rx groups.
	tx.CaptureField(0, value[m.Start():m.End()])
	return true
}

func init() {
	Register("pm", newPM)
}
