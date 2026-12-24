// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package auditlog

import "github.com/ad3n/coraza/v3/experimental/plugins/plugintypes"

// noopWriter is used as a no operations audit log writer.
type noopWriter struct{}

func (noopWriter) Init(plugintypes.AuditLogConfig) error { return nil }
func (noopWriter) Write(plugintypes.AuditLog) error      { return nil }
func (noopWriter) Close() error                          { return nil }

var _ plugintypes.AuditLogWriter = (*noopWriter)(nil)

// Discards reports whether a built-in writer ignores every record.
// A plugin may write even when its configuration has an empty target.
func Discards(w plugintypes.AuditLogWriter) bool {
	switch w := w.(type) {
	case *serialWriter:
		return w.formatter == nil
	case noopWriter, *noopWriter:
		return true
	default:
		return false
	}
}
