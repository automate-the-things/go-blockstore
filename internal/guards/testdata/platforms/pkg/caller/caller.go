// A fixture, not real code: a file of every platform whose borrows only the definitions
// of an imported package tell from calls of an unrelated method.

package caller

import "github.com/jeremyhahn/go-blockstore/internal/guards/testdata/platforms/pkg/helper"

func onLinux() error { return helper.SealedOnLinux().WithBytes(nil) }

func onWindows() error { return helper.SealedOnWindows().WithBytes(nil) }

func onNeither() error { return helper.SealedOnNeither().WithBytes(nil) }
