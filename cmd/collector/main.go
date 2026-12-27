// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	sdkseed "github.com/eshu-hq/eshu-sdk/collector/seed"

	collector "github.com/eshu-hq/eshu-collector-package-registry/internal/collector"
	"github.com/eshu-hq/eshu-collector-package-registry/internal/scopecursor"
)

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv); err != nil {
		fmt.Fprintf(os.Stderr, "collector: %v\n", err)
		os.Exit(1)
	}
}

// run dispatches on the first argument: "seed" installs the binary and
// manifest, anything else serves one claim.
func run(
	ctx context.Context,
	args []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
) error {
	if len(args) > 0 && args[0] == "seed" {
		return runSeed(args[1:], stdout, getenv)
	}
	return runClaim(ctx, args, stdin, stdout, stderr, getenv, time.Now)
}

// runSeed implements `collector seed --dest DIR [--image-ref REF@sha256:DIGEST]`
// through the shared SDK seed command: it writes this binary (mode 0755) and
// the embedded manifest (mode 0644) into DIR atomically and idempotently, and
// stamps --image-ref, or COLLECTOR_IMAGE_REF when the flag is absent, into the
// manifest's artifact entry. An invalid reference fails before any file is
// written and the error never echoes it.
func runSeed(args []string, stdout io.Writer, getenv func(string) string) error {
	executable, err := os.Executable()
	if err != nil {
		return errors.New("seed: resolve own executable")
	}
	return sdkseed.Run(args, stdout, getenv, executable, collector.ManifestYAML)
}

func runClaim(
	ctx context.Context,
	args []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
	now func() time.Time,
) error {
	flags := flag.NewFlagSet("collector", flag.ContinueOnError)
	flags.SetOutput(stderr)
	// --sdk-stdio is the documented process-adapter argument. Serving one
	// claim from stdin is the only claim mode, so the flag only has to parse.
	flags.Bool("sdk-stdio", true, "read one collector SDK host request from stdin")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	request, err := collector.ParseRequest(stdin)
	if err != nil {
		return err
	}
	handler := collector.Handler{Getenv: getenv, Now: now, Log: stderr}
	outcome := handler.HandleClaim(ctx, request)
	// One bounded stderr line names the closed cursor decision; it never
	// carries a cursor value, URL, or credential.
	if outcome.Decision != "" {
		scopecursor.LogDecision(stderr, outcome.Decision, outcome.Reason)
	}
	if err := scopecursor.Encode(stdout, outcome.Result, outcome.Cursor); err != nil {
		return fmt.Errorf("write result: %w", err)
	}
	return nil
}
