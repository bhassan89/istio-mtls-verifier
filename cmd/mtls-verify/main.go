package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "usage: mtls-verify scan -f <dir|file>")
	os.Exit(2)
}
