// Command artex-release installs a signed release package on a node.
//
// A node never trusts the transport: it verifies the Ed25519 signature and the
// package hash, then applies the trusted-delivery policy (expiry, minimum
// version, signed revocation list and anti-rollback), and only then writes rule
// bodies. A failed check leaves the target directory untouched and exits
// non-zero, so an automated puller cannot mistake a forged, expired or revoked
// package for a successful install.
//
// Every load and status check is written to a JSONL audit log using the same
// policy.decision event shape as the platform's security timeline.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/security/release"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("artex-release", flag.ContinueOnError)
	fs.SetOutput(stderr)
	packagePath := fs.String("package", "", "path to the release package JSON")
	dir := fs.String("dir", "", "directory to install verified rules into")
	verifyOnly := fs.Bool("verify", false, "verify the signature without applying the trusted-delivery policy")
	statusOnly := fs.Bool("status", false, "check expiry/revocation/min-version against node state without writing")
	trust := fs.String("trust", "", "comma-separated hex public keys the package must be signed by")
	keyring := fs.String("keyring", "", "path to a keyring file; verified packages append their announced next key")
	statePath := fs.String("state", "", "node anti-rollback state file (default: <dir>/.release-state.json)")
	auditLog := fs.String("audit-log", "", "append JSONL audit events here (default: <dir>/release-audit.jsonl)")
	allowLegacy := fs.Bool("allow-legacy", false, "accept packages that predate the not_after/revocation fields")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *packagePath == "" || (!*verifyOnly && !*statusOnly && *dir == "") {
		fmt.Fprintln(stderr, "usage: artex-release -package <file> -dir <rules-dir> [-status|-verify] [-trust <keys>] [-keyring <file>] [-state <file>] [-audit-log <file>] [-allow-legacy]")
		return 2
	}
	if *verifyOnly && *statusOnly {
		fmt.Fprintln(stderr, "-verify and -status are mutually exclusive")
		return 2
	}

	trusted, code := loadTrust(*trust, *keyring, stderr)
	if code != 0 {
		return code
	}

	// Resolve where the node remembers what it has accepted, and where the audit
	// trail goes. Both default next to the install directory so a caller that
	// only passes -dir still gets rollback protection and evidence.
	state := *statePath
	if state == "" && *dir != "" {
		state = filepath.Join(*dir, ".release-state.json")
	}
	audit := *auditLog
	if audit == "" {
		switch {
		case *dir != "":
			audit = filepath.Join(*dir, "release-audit.jsonl")
		case state != "":
			audit = filepath.Join(filepath.Dir(state), "release-audit.jsonl")
		default:
			audit = "release-audit.jsonl"
		}
	}
	record := func(action string, st release.Status) {
		if err := release.AppendAuditEvent(audit, release.AuditEvent(action, *packagePath, st.PackageHash, st)); err != nil {
			fmt.Fprintf(stderr, "audit: %v\n", err)
		}
	}

	raw, err := os.ReadFile(*packagePath)
	if err != nil {
		fmt.Fprintf(stderr, "read package: %v\n", err)
		return 1
	}

	if *verifyOnly {
		payload, err := verify(raw, trusted)
		if err != nil {
			fmt.Fprintf(stderr, "verification failed: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "verified release v%d (%d rules, %d policies, %d asset policies)\n",
			payload.Version, len(payload.Rules), len(payload.Policies), len(payload.AssetPolicies))
		if len(trusted) == 0 {
			fmt.Fprintln(stderr, "warning: no trusted key configured; this proves integrity, not origin")
		}
		fmt.Fprintln(stderr, "note: -verify checks the signature only; use -status to enforce expiry, revocation and min-version")
		if *keyring != "" && payload.NextPublicKey != "" {
			if err := release.AppendTrustedKey(*keyring, payload.NextPublicKey); err != nil {
				fmt.Fprintf(stderr, "record next key: %v\n", err)
				return 1
			}
		}
		return 0
	}

	if *statusOnly {
		payload, err := verify(raw, trusted)
		if err != nil {
			st := release.Status{Accepted: false, Reason: release.ReasonVerificationFailed}
			printStatus(stdout, st)
			record(release.AuditActionStatus, st)
			fmt.Fprintf(stderr, "verification failed: %v\n", err)
			return 1
		}
		hash, err := release.Hash(payload)
		if err != nil {
			fmt.Fprintf(stderr, "hash package: %v\n", err)
			return 1
		}
		nodeState := release.NodeState{}
		if state != "" {
			nodeState, err = release.LoadNodeState(state)
			if err != nil {
				fmt.Fprintf(stderr, "read state: %v\n", err)
				return 1
			}
		}
		st := release.Evaluate(payload, nodeState, release.EvaluateOptions{
			Now: time.Now(), AllowLegacy: *allowLegacy,
		})
		st.PackageHash = hash
		printStatus(stdout, st)
		record(release.AuditActionStatus, st)
		if !st.Accepted {
			return 1
		}
		return 0
	}

	res, err := release.VerifyAndLoadWithOptions(raw, *dir, release.LoadOptions{
		Trusted: trusted, StatePath: state, AllowLegacy: *allowLegacy,
	})
	if err != nil {
		st := release.Status{Accepted: false, Reason: release.ReasonLoadFailed}
		var rejected *release.RejectedError
		var verification *release.VerificationError
		switch {
		case errors.As(err, &rejected):
			st = rejected.Status
		case errors.As(err, &verification):
			st.Reason = release.ReasonVerificationFailed
		}
		fmt.Fprintf(stderr, "load failed: %v\n", err)
		record(release.AuditActionLoad, st)
		return 1
	}
	fmt.Fprintf(stdout, "installed release v%d: %d rules, %d policies, %d asset policies into %s\n",
		res.Version, len(res.Rules), res.PolicyCount, res.AssetPolicyCount, *dir)
	if res.NotAfter != "" {
		fmt.Fprintf(stdout, "  valid until %s, revocation list v%d\n", res.NotAfter, res.RevocationVersion)
	}
	for _, rule := range res.Rules {
		fmt.Fprintf(stdout, "  %s v%d -> %s\n", rule.ExternalID, rule.Version, rule.Path)
	}
	if len(trusted) == 0 {
		fmt.Fprintln(stderr, "warning: no trusted key configured; this proves integrity, not origin")
	}
	record(release.AuditActionLoad, res.Decision)
	if *keyring != "" && res.NextPublicKey != "" {
		if err := release.AppendTrustedKey(*keyring, res.NextPublicKey); err != nil {
			fmt.Fprintf(stderr, "record next key: %v\n", err)
			return 1
		}
	}
	return 0
}

func verify(raw []byte, trusted []string) (release.Payload, error) {
	if len(trusted) > 0 {
		return release.VerifyPackageWithTrust(raw, trusted)
	}
	return release.VerifyPackage(raw)
}

func loadTrust(trust, keyring string, stderr io.Writer) ([]string, int) {
	trusted := []string{}
	for _, key := range strings.Split(trust, ",") {
		if key = strings.TrimSpace(key); key != "" {
			trusted = append(trusted, key)
		}
	}
	if keyring != "" {
		keys, err := release.LoadTrustedKeys(keyring)
		if err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(stderr, "read keyring: %v\n", err)
			return nil, 1
		}
		trusted = append(trusted, keys...)
	}
	return trusted, 0
}

func printStatus(w io.Writer, st release.Status) {
	body, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		fmt.Fprintf(w, "{\"accepted\":false,\"reason\":\"%s\"}\n", release.ReasonLoadFailed)
		return
	}
	fmt.Fprintln(w, string(body))
}
