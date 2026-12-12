package cli

import (
	"os"
	"testing"

	"github.com/Jest-Test-Team/web3.0-sec/agents/siem-connector/siem"
)

func TestExamplesParse(t *testing.T) {
	b, err := os.ReadFile("../examples/connector.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseConfig(b); err != nil {
		t.Fatal(err)
	}
	if _, err := siem.LoadConfig("../examples/rules.json"); err != nil {
		t.Fatal(err)
	}
}
