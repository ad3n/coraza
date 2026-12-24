// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package collections

import (
	"regexp"

	"github.com/ad3n/coraza/v3/collection"
	utils "github.com/ad3n/coraza/v3/internal/strings"
	"github.com/ad3n/coraza/v3/types"
	"github.com/ad3n/coraza/v3/types/variables"
)

type FieldValue struct {
	Key, Value string
	Variable   variables.RuleVariable
}

func AppendFieldValues(dst []FieldValue, col collection.Collection, key string, rx *regexp.Regexp, blocks *utils.TextBlocks) []FieldValue {
	switch c := col.(type) {
	case *Single:
		return append(dst, FieldValue{Variable: c.variable, Value: c.data})
	case *Map:
		return c.appendFieldValues(dst, key, rx, c.variable, false)
	case *NamedCollection:
		return c.appendFieldValues(dst, key, rx, c.variable, false)
	case *NamedCollectionNames:
		return c.collection.appendFieldValues(dst, key, rx, c.variable, true)
	case *SizeCollection:
		return append(dst, FieldValue{Variable: c.variable, Value: blocks.Decimal(int64(c.size()))})
	case *ConcatKeyed:
		for _, part := range c.data {
			switch part := part.(type) {
			case *NamedCollection:
				dst = part.appendFieldValues(dst, key, rx, c.variable, false)
			case *NamedCollectionNames:
				dst = part.collection.appendFieldValues(dst, key, rx, c.variable, true)
			default:
				start := len(dst)
				dst = AppendFieldValues(dst, part, key, rx, blocks)
				for i := start; i < len(dst); i++ {
					dst[i].Variable = c.variable
				}
			}
		}

		return dst
	}

	var matches []types.MatchData
	switch {
	case rx != nil:
		matches = col.(collection.Keyed).FindRegex(rx)
	case key != "":
		matches = col.(collection.Keyed).FindString(key)
	default:
		matches = col.FindAll()
	}

	for _, match := range matches {
		dst = append(dst, FieldValue{Variable: match.Variable(), Key: match.Key(), Value: match.Value()})
	}

	return dst
}

func (c *Map) appendFieldValues(dst []FieldValue, key string, rx *regexp.Regexp, variable variables.RuleVariable, names bool) []FieldValue {
	if len(c.data) == 0 && len(c.aliases) == 0 {
		return dst
	}

	if rx == nil && key != "" {
		if !names && !c.isCaseSensitive {
			key = utils.ToLower(key)
		}

		dst = appendValues(dst, c.data[key], variable, names)
		return appendValues(dst, c.aliases[key], variable, names)
	}

	for _, k := range c.keys {
		values := c.data[k]
		if rx == nil || utils.MatchKeyRegex(rx, k) {
			dst = appendValues(dst, values, variable, names)
		}
	}

	if names || rx != nil {
		for k, values := range c.aliases {
			if rx == nil || utils.MatchKeyRegex(rx, k) {
				dst = appendValues(dst, values, variable, names)
			}
		}
	}
	return dst
}

func appendValues(dst []FieldValue, values []keyValue, variable variables.RuleVariable, names bool) []FieldValue {
	for _, item := range values {
		value := item.value
		if names {
			value = item.key
		}

		dst = append(dst, FieldValue{Variable: variable, Key: item.key, Value: value})
	}

	return dst
}
