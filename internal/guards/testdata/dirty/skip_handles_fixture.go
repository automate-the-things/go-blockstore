// A fixture, not real code: runtime skips through a testing handle that the
// scanner has to recognize by its declared type, one form per function.

package dirty

import (
	check "testing"
)

func HandleParamT(ctx *check.T) {
	ctx.Skip("a *testing.T under another name")
}

func HandleParamB(bench *check.B) {
	bench.Skipf("a *testing.B under another %s", "name")
}

func HandleParamF(fuzz *check.F) {
	fuzz.SkipNow()
}

func HandleParamTB(handle check.TB) {
	handle.Skip("a testing.TB under another name")
}

func HandleVariables(ctx *check.T) {
	var declared check.TB = ctx
	declared.Skip("a declared variable")

	assigned := ctx
	assigned.Skip("an assigned variable")
}

func HandleSubtest(t *check.T) {
	t.Run("sub", func(sub *check.T) {
		sub.Skip("the parameter of a function literal")
	})
}

type handleSuite struct {
	t *check.T
}

func (s *handleSuite) HandleField() {
	s.t.Skip("a struct field")
}

type embeddedSuite struct {
	*check.T
}

func (s embeddedSuite) HandleEmbedded() {
	s.Skip("an embedded handle")
}

func HandleShort() bool {
	return check.Short()
}

// The receiver type and the constructor are declared in another file of the
// package.
func (s *declaredElsewhere) HandleUnresolved() {
	t := newHandleElsewhere()
	t.Skip("a type from another file under a conventional name")
}

type skipper interface {
	Skip(args ...any)
}

// An interface can hold a testing handle, so the conventional name still counts.
func HandleInterface(t skipper) {
	t.Skip("an interface under a conventional name")
}

// Each other conventional name, with a type from another file.
func HandleOtherNames(b benchElsewhere, f fuzzElsewhere, tb handleElsewhere) {
	b.Skip("b")
	f.Skip("f")
	tb.Skip("tb")
}

// The type is an alias of another file, and the name is not a conventional one.
func HandleUnusualName(handle handleElsewhere) {
	handle.SkipNow()
}
