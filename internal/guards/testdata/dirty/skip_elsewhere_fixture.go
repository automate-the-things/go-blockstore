// A fixture, not real code: declarations that skip_handles_fixture.go uses, in
// a file of their own because the skip scanner has to read the whole package.

package dirty

import "testing"

type declaredElsewhere struct{}

type (
	benchElsewhere  = *testing.B
	fuzzElsewhere   = *testing.F
	handleElsewhere = testing.TB
)

func newHandleElsewhere() *testing.T { return nil }
