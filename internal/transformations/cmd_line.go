// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import (
	"github.com/ad3n/coraza/v3/internal/strings"
)

/*
https://github.com/SpiderLabs/ModSecurity/blob/b66224853b4e9d30e0a44d16b29d5ed3842a6b11/src/actions/transformations/cmd_line.cc
Copied from modsecurity
deleting all backslashes [\]
deleting all double quotes ["]
deleting all single quotes [']
deleting all carets [^]
deleting spaces before a slash /
deleting spaces before an open parentesis [(]
replacing all commas [,] and semicolon [;] into a space
replacing all multiple spaces (including tab, newline, etc.) into one space
transform all characters to lowercase
*/
func cmdLine(data string) (string, bool, error) {
	pos := firstCMDChange(data)
	if pos == len(data) {
		return data, false, nil
	}
	res := doCMDLine(make([]byte, pos, len(data)), data, pos)
	return strings.WrapUnsafe(res), true, nil
}

func shortCmdLine(data string, blocks *strings.TextBlocks) (string, bool, error) {
	pos := firstCMDChange(data)
	if pos == len(data) {
		return data, false, nil
	}
	var buf [256]byte
	return blocks.Store(doCMDLine(buf[:pos], data, pos)), true, nil
}

// A single space, slash or parenthesis alone requires no output buffer.
// Include the preceding space when a deletion could expose a slash or '('.
func firstCMDChange(data string) int {
	for i := 0; i < len(data); i++ {
		if cmdCandidates[data[i]] {
			if data[i] == ' ' {
				if i+1 == len(data) {
					break
				}
				next := data[i+1]
				if next != '/' && next != '(' && !cmdCandidates[next] {
					continue
				}
			}
			return i
		}
	}
	return len(data)
}

func doCMDLine(ret []byte, input string, pos int) []byte {
	copy(ret, input[:pos])
	space := false
	for i := pos; i < len(input); i++ {
		a := input[i]
		switch a {
		case '"', '\'', '\\', '^':
			continue
		case ' ', ',', ';', '\t', '\r', '\n':
			if !space {
				ret = append(ret, ' ')
				space = true
			}
		case '/', '(':
			/* remove space before / or ( */
			if space {
				ret = ret[:len(ret)-1]
			}

			space = false

			ret = append(ret, a)
		default:
			// Copied from unicode.ToLower
			if 'A' <= a && a <= 'Z' {
				a += 'a' - 'A'
			}

			ret = append(ret, a)
			space = false
		}
	}

	return ret
}

var cmdCandidates = func() [256]bool {
	var table [256]bool
	for c := byte('A'); c <= 'Z'; c++ {
		table[c] = true
	}
	for _, c := range []byte{'"', '\'', '\\', '^', ' ', ',', ';', '\t', '\r', '\n'} {
		table[c] = true
	}
	return table
}()
