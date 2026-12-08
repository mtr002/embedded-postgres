package embeddedpostgres

import (
	"fmt"
	"os"
	"testing"
)

// go test assigns its own GOCOVERDIR. Instrumented executables use a separate
// directory so their metadata is merged explicitly with native unit profiles.
func TestMain(m *testing.M) {
	if dir := os.Getenv("EP_COVERDIR"); dir != "" {
		_ = os.Setenv("GOCOVERDIR", dir)
	}
	if os.Getenv("EP_TEST_SELF_SUPERVISOR") == "1" {
		if handled, err := MaybeRunSupervisor(); handled {
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}
