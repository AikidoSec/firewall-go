//go:build !integration

package http

import (
	"testing"

	"github.com/AikidoSec/firewall-go/internal/testutil"
)

func TestSidequest(t *testing.T) {
	testutil.TestSidequestMiddleware(t, WrapHandler)
}
