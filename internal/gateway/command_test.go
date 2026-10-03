package gateway

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

func TestExecCommandRunnerPassesArgumentsAndStdin(t *testing.T) {
	if os.Getenv("WG_MANAGER_COMMAND_HELPER") == "1" {
		input, err := io.ReadAll(os.Stdin)
		if err != nil {
			os.Exit(2)
		}
		fmt.Printf("arg=%s stdin=%s", os.Args[len(os.Args)-1], input)
		os.Exit(0)
	}

	t.Setenv("WG_MANAGER_COMMAND_HELPER", "1")
	runner := ExecCommandRunner{}
	output, err := runner.Run(
		context.Background(),
		strings.NewReader("configuration"),
		os.Args[0],
		"-test.run=TestExecCommandRunnerPassesArgumentsAndStdin",
		"peer-1",
	)
	if err != nil {
		t.Fatal(err)
	}

	if got, want := string(output), "arg=peer-1 stdin=configuration"; got != want {
		t.Fatalf("output = %q, want %q", got, want)
	}
}
