// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import (
	"fmt"
	"strings"

	"github.com/ad3n/coraza/v3/experimental/plugins/plugintypes"
	utils "github.com/ad3n/coraza/v3/internal/strings"
)

// Step binds an optional short-output implementation to the registered
// function. Register replaces both so a plugin override always takes effect.
type Step struct {
	Function       plugintypes.Transformation
	short          func(string, *utils.TextBlocks) (string, bool, error)
	standardBase64 bool
	boundedOutput  bool // Output fits in a short block regardless of input length.
}

func (s Step) Apply(input string, blocks *utils.TextBlocks) (string, bool, error) {
	if s.short != nil && blocks != nil && (len(input) <= 256 || s.boundedOutput) {
		return s.short(input, blocks)
	}
	return s.Function(input)
}

// MaxCacheBytes limits the prefix cache and multiMatch results together.
// Entries past the limit are recomputed.
const MaxCacheBytes = 4 << 20

// PhaseCache tracks the shared budget and standard Base64 results.
// The rule group resets it alongside the phase's prefix cache.
type PhaseCache struct {
	decoded map[string]string
	Bytes   int
}

func (c *PhaseCache) Reset() {
	clear(c.decoded)
	c.Bytes = 0
}

// ApplyMulti preserves every intermediate result, including the changed
// flag reported by base64Decode even when the output equals the input.
func (s Step) ApplyMulti(input string, blocks *utils.TextBlocks, cache *PhaseCache) (string, bool, error) {
	if !s.standardBase64 || cache == nil || len(input) <= 256 || len(input) > MaxCacheBytes {
		return s.Apply(input, blocks)
	}
	if value, ok := cache.decoded[input]; ok {
		return value, true, nil
	}
	// Charge the entry, input and maximum decoded length to the phase.
	// Bound the reusable table independently of the byte budget.
	if len(cache.decoded) >= 128 {
		return s.Function(input)
	}
	cost := 64 + len(input) + len(input)*3/4
	if cache.Bytes+cost > MaxCacheBytes {
		return s.Function(input)
	}
	if cache.decoded == nil {
		cache.decoded = make(map[string]string)
	}
	value := doBase64decode(input, false)
	cache.decoded[input] = value
	cache.Bytes += cost
	return value, true, nil
}

var transformations = map[string]Step{}

// Register registers a transformation by name
// If the transformation is already registered, it will be overwritten
func Register(name string, trans plugintypes.Transformation) {
	transformations[strings.ToLower(name)] = Step{Function: trans}
}

// GetTransformation returns a transformation by name
// If the transformation is not found, it returns an error
func GetTransformation(name string) (plugintypes.Transformation, error) {
	step, err := Lookup(name)
	return step.Function, err
}

func Lookup(name string) (Step, error) {
	if t, ok := transformations[strings.ToLower(name)]; ok {
		return t, nil
	}
	return Step{}, fmt.Errorf("invalid transformation name %q", name)
}

func init() {
	transformations["base64decode"] = Step{Function: base64decode, short: shortBase64, standardBase64: true}
	transformations["base64decodeext"] = Step{Function: base64decodeext, short: shortBase64Ext}
	Register("base64Encode", base64encode)
	transformations["cmdline"] = Step{Function: cmdLine, short: shortCmdLine}
	Register("compressWhitespace", compressWhitespace)
	Register("cssDecode", cssDecode)
	Register("escapeSeqDecode", escapeSeqDecode)
	Register("hexDecode", hexDecode)
	Register("hexEncode", hexEncode)
	Register("htmlEntityDecode", htmlEntityDecode)
	Register("jsDecode", jsDecode)
	transformations["length"] = Step{Function: length, short: shortLength, boundedOutput: true}
	transformations["lowercase"] = Step{Function: lowerCase, short: shortLowerCase}
	Register("md5", md5T)
	Register("none", none)
	Register("normalisePath", normalisePath)
	Register("normalisePathWin", normalisePathWin)
	Register("normalizePath", normalisePath)
	Register("normalizePathWin", normalisePathWin)
	Register("removeComments", removeComments)
	Register("removeCommentsChar", removeCommentsChar)
	Register("removeNulls", removeNulls)
	transformations["removewhitespace"] = Step{Function: removeWhitespace, short: shortRemoveWhitespace}
	Register("replaceComments", replaceComments)
	Register("replaceNulls", replaceNulls)
	Register("sha1", sha1T)
	Register("uppercase", upperCase)
	Register("urlDecode", urlDecode)
	Register("urlDecodeUni", urlDecodeUni)
	Register("urlEncode", urlEncode)
	Register("utf8toUnicode", utf8ToUnicode)
	Register("trim", trim)
	Register("trimLeft", trimLeft)
	Register("trimRight", trimRight)
}
