package collector_test

import (
	"encoding/json"

	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/collector"
)

func jsonLine(e collector.Event) (string, error) {
	b, err := json.Marshal(e)
	return string(b) + "\n", err
}
