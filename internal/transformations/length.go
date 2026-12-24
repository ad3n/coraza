// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import "github.com/ad3n/coraza/v3/internal/strings"

func length(data string) (string, bool, error) {
	return shortLength(data, nil)
}

func shortLength(data string, blocks *strings.TextBlocks) (string, bool, error) {
	return blocks.Decimal(int64(len(data))), true, nil
}
