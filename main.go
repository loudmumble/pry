package main

import (
	"os"

	"github.com/loudmumble/proteus/cmd/proteus/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		os.Exit(1)
	}
}
