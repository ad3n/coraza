// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import (
	"strings"

	"golang.org/x/net/html"
)

func htmlEntityDecode(data string) (string, bool, error) {
	if !mayHaveEntity(data) {
		return data, false, nil
	}
	transformedData := html.UnescapeString(data)
	// Compare the values, not their lengths: &nGt; and &nLt; decode one byte
	// longer, so a padded value can decode to a different string of the same length.
	return transformedData, transformedData != data, nil
}

// Without a semicolon only numeric references and legacy HTML names
// can decode, even as a prefix of a longer word. Check just the first
// three letters of those names and leave all decoding to x/net/html.
func mayHaveEntity(s string) bool {
	const legacy = "AEl AMP Aac Aci Agr Ari Ati Aum COP Cce ETH Eac Eci Egr Eum Iac Ici Igr Ium Nti Oac Oci Ogr Osl Oti Oum QUO REG THO Uac Uci Ugr Uum Yac " +
		"aac aci acu ael agr amp ari ati aum brv cce ced cen cop cur deg div eac eci egr eth eum fra iac ici iex igr iqu ium laq mac mic mid nbs not nti oac oci ogr ord osl oti oum par plu pou quo raq reg sec shy sup szl tho tim uac uci ugr uml uum yac yen yum"
	i := strings.IndexByte(s, '&')
	if i < 0 {
		return false
	}
	s = s[i+1:]
	if strings.IndexByte(s, ';') >= 0 {
		return true
	}
	// Bound the overhead on inputs containing many ampersands.
	for checked := 0; len(s) >= 2; checked++ {
		if checked == 8 {
			return true
		}
		if s[0] == '#' || s[:2] == "gt" || s[:2] == "lt" || s[:2] == "GT" || s[:2] == "LT" || len(s) >= 3 && strings.Contains(legacy, s[:3]) {
			return true
		}
		i = strings.IndexByte(s, '&')
		if i < 0 {
			break
		}
		s = s[i+1:]
	}
	return false
}
