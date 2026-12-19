package main

import (
	"fmt"
	"os"
)

func main() {
	a := newApp(os.Stdout, os.Stderr, os.Getenv, osIfaceResolver{}, defaultDialer)
	root := a.buildRootCmd()
	if err := root.Execute(); err != nil {
		code := exitCodeOf(err)
		if code != ExitOK {
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		}
		os.Exit(code)
	}
}
