package main

import (
	"os"

	"github.com/loudmumble/pry/cmd/pry/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		os.Exit(1)
	}
}
