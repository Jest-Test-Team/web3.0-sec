// Command run scores the heuristic baseline on the v1 benchmark and writes an HTML report.
//
//	go run ./examples/run -o report.html
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"

	investeval "github.com/Jest-Test-Team/web3.0-sec/go/invest-eval"
)

func main() {
	out := flag.String("o", "report.html", "HTML report path")
	flag.Parse()
	ctx := context.Background()
	e, err := investeval.New(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer e.Close(ctx)
	d, err := e.Generate(ctx, investeval.V1)
	if err != nil {
		log.Fatal(err)
	}
	answers, err := investeval.RunAgent(ctx, e, d, investeval.BaselineAgent(e), investeval.RunOptions{})
	if err != nil {
		log.Fatal(err)
	}
	r, err := e.Report(ctx, d, "heuristic-baseline", [][]investeval.Answer{answers})
	if err != nil {
		log.Fatal(err)
	}
	html, err := e.HTML(ctx, r)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, []byte(html), 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("overall %.3f over %d cases; report %s; digest %s\n", r.Overall, r.Cases, *out, r.Digest)
}
