// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package collections

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/ad3n/coraza/v3/collection"
	"github.com/ad3n/coraza/v3/types"
	"github.com/ad3n/coraza/v3/types/variables"
)

type FieldValue struct {
	Key, Value string
	Variable   variables.RuleVariable
}

func AppendFieldValues(dst []FieldValue, col collection.Collection, key string, rx *regexp.Regexp) []FieldValue {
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
		return append(dst, FieldValue{Variable: c.variable, Value: strconv.Itoa(c.size())})
	case *ConcatKeyed:
		start := len(dst)
		for _, part := range c.data {
			dst = AppendFieldValues(dst, part, key, rx)
		}

		for i := start; i < len(dst); i++ {
			dst[i].Variable = c.variable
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
	if len(c.data) == 0 {
		return dst
	}

	if rx == nil && key != "" {
		if !names && !c.isCaseSensitive {
			key = strings.ToLower(key)
		}

		return appendValues(dst, c.data[key], variable, names)
	}

	for k, values := range c.data {
		if rx == nil || rx.MatchString(k) {
			dst = appendValues(dst, values, variable, names)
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
