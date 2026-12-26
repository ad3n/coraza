// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !coraza.disabled_operators.validateSchema

package operators

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ad3n/coraza/v3/experimental/plugins/plugintypes"
	"github.com/ad3n/coraza/v3/internal/memoize"
)

// A local server records any network access during schema compilation.
func TestValidateSchemaRemoteRefDisabled(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, `{"type":"string"}`)
	}))
	defer srv.Close()
	defer memoize.Release(1)
	cache := memoize.NewMemoizer(1)
	for _, ref := range []string{srv.URL + "/role.json", "https" + strings.TrimPrefix(srv.URL, "http") + "/role.json", srv.URL + "/role.json"} {
		schema := fmt.Sprintf(`{"properties":{"role":{"$ref":%q}}}`, ref)
		op, err := NewValidateSchema(plugintypes.OperatorOptions{
			Arguments: "s.json", Root: setupJSONSchema("s.json", schema), Memoizer: cache,
		})
		if op != nil || err == nil || !strings.Contains(err.Error(), "external JSON schema references are disabled") || strings.Contains(err.Error(), ref) {
			t.Fatal("remote reference did not return a safe configuration error")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("unexpected schema network access")
	}
}
