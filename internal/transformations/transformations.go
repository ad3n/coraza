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
	Function plugintypes.Transformation
	short    func(string, *utils.TextBlocks) (string, bool, error)
}

func (s Step) Apply(input string, blocks *utils.TextBlocks) (string, bool, error) {
	if s.short != nil && blocks != nil && len(input) <= 256 {
		return s.short(input, blocks)
	}
	return s.Function(input)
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
	transformations["base64decode"] = Step{Function: base64decode, short: shortBase64}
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
	Register("length", length)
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
	Register("removeWhitespace", removeWhitespace)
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
