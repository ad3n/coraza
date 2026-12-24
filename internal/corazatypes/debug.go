// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazatypes

import (
	"github.com/ad3n/coraza/v3/debuglog"
	"github.com/ad3n/coraza/v3/experimental/plugins/plugintypes"
)

// DebugEvent starts a single debug event without requesting a retained logger.
func DebugEvent(tx plugintypes.TransactionState) debuglog.Event {
	if t, ok := tx.(interface {
		DebugEventFor(plugintypes.TransactionState) debuglog.Event
	}); ok {
		return t.DebugEventFor(tx)
	}

	return tx.DebugLogger().Debug()
}
