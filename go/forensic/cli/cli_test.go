package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func run(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), "ceg parse", args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestCLI(t *testing.T) {
	if code, out, _ := run("rlp", "0xc88363617483646f67"); code != ExitOK || !strings.Contains(out, "0x646f67") {
		t.Fatal(code, out)
	}
	if code, out, _ := run("rlp", "b80100"); code != ExitRejected || !strings.Contains(out, "NON_CANONICAL_LENGTH") {
		t.Fatal(code, out)
	}
	if code, _, _ := run("abi", "00"); code != ExitUsage {
		t.Fatal("abi without -sig")
	}
	if code, _, _ := run("zip", "00"); code != ExitUsage {
		t.Fatal("unknown parser")
	}
}
