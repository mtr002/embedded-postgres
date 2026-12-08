// embedded-postgres runs PostgreSQL for tests and supervises its process tree.
package main

import (
	"context"
	"fmt"
	"os"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres/v2"
	"github.com/fergusstrange/embedded-postgres/v2/internal/cli"
	"github.com/fergusstrange/embedded-postgres/v2/internal/platform"
)

func main() { os.Exit(run()) }
func run() int {
	if handled, err := embeddedpostgres.MaybeRunSupervisor(); handled {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	platform.IgnoreSIGPIPE()
	ctx, cancel := cli.NotifyContext(context.Background())
	defer cancel()
	executable, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return (cli.App{In: os.Stdin, Out: os.Stdout, Err: os.Stderr, Getenv: os.Getenv, Executable: executable}).Main(ctx, os.Args[1:])
}
