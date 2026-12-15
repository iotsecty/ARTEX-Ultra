// Package sandbox is the single boundary for agent-controlled filesystem and
// subprocess access. It never falls back to host execution on failure.
package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Autumn-27/artex/security/policy"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	ModeEnv = "ARTEX_TOOL_SANDBOX"
	// EgressEnv selects how a strict sandbox reaches the network. Only read
	// together with ModeEnv=sandbox; "host" mode never widens egress.
	EgressEnv = "ARTEX_SANDBOX_EGRESS"
)

// Mode is read at this configuration boundary; callers pass only validated
// execution inputs inward. Strict isolation is opt-in; "host" remains the
// compatible default so existing networked command-line scanning keeps working.
func Mode() string {
	if strings.EqualFold(strings.TrimSpace(os.Getenv(ModeEnv)), "sandbox") {
		return "sandbox"
	}
	return "host"
}

func Enabled() bool { return Mode() == "sandbox" }

// EgressMode validates ARTEX_SANDBOX_EGRESS and returns "none" (default: the
// strict namespace has no network at all) or "broker" (per-task network
// namespace whose only exit is the local egress broker).
//
// A security-relevant setting is never silently ignored: asking for the broker
// without the sandbox, or using an unknown value, is an error rather than a
// quiet fallback to direct host egress.
func EgressMode() (string, error) {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(EgressEnv)))
	switch raw {
	case "", "none":
		return "none", nil
	case "broker":
		if Mode() != "sandbox" {
			return "", fmt.Errorf("%s=broker requires %s=sandbox; refusing to run because egress would bypass the broker", EgressEnv, ModeEnv)
		}
		return "broker", nil
	default:
		return "", fmt.Errorf("unsupported %s value %q (supported: none, broker)", EgressEnv, raw)
	}
}

// BrokerEgress reports whether the strict sandbox routes egress through the
// per-task broker. Invalid configuration reports false; Run still fails closed.
func BrokerEgress() bool {
	mode, err := EgressMode()
	return err == nil && mode == "broker"
}

type Request struct {
	WorkingDir string
	Env        []string
	Stdin      io.Reader
	Timeout    time.Duration
	Argv       []string
	Shell      string
}

// Run returns combined output. A command's non-zero status is part of its
// output; infrastructure and policy failures remain errors.
func Run(ctx context.Context, req Request) (string, error) {
	if !Enabled() {
		// Host mode stays byte-for-byte compatible, but a leftover broker setting
		// is surfaced instead of being ignored: the operator asked for egress
		// control that this mode does not provide.
		if _, err := EgressMode(); err != nil {
			return "", err
		}
		return runHost(ctx, req)
	}
	egress, err := EgressMode()
	if err != nil {
		return "", err
	}
	if names := policy.SecretEnvNamesIn(req.Env); len(names) > 0 {
		return "", fmt.Errorf("tool sandbox refuses secret environment variables: %s", strings.Join(names, ", "))
	}
	if runtime.GOOS != "linux" {
		return "", errors.New("tool sandbox is unavailable on this platform; refusing host execution (Linux bubblewrap required, or explicitly set ARTEX_TOOL_SANDBOX=host)")
	}
	if egress == "broker" {
		return runEgressBroker(ctx, req)
	}
	return runBubblewrap(ctx, req)
}

// Tools replaces every SDK default filesystem/process tool. The wrappers keep
// SDK permission semantics and delegate actual calls only after confinement.
func Tools() []actool.CoreTool {
	if !Enabled() {
		return actool.DefaultTools()
	}
	return []actool.CoreTool{
		fileTool(actool.NewRead(), "file_path"), fileTool(actool.NewWrite(), "file_path"),
		fileTool(actool.NewEdit(), "file_path"), fileTool(actool.NewMultiEdit(), "file_path"),
		fileTool(actool.NewLS(), "path"), fileTool(actool.NewGlob(), "path"), fileTool(actool.NewGrep(), "path"),
		bashTool(), actool.NewSleep(),
	}
}

func bashTool() actool.CoreTool {
	base := actool.NewBash()
	return actool.Build(actool.Spec{
		Name: "Bash", Description: base.Description() + bashConfinementNote(), Prompt: base.Prompt(), Schema: base.InputSchema(),
		Permissions: base.CheckPermissions,
		Run: func(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var in struct {
				Command         string `json:"command"`
				TimeoutMS       int    `json:"timeout_ms"`
				RunInBackground bool   `json:"run_in_background"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Result{}, err
			}
			if strings.TrimSpace(in.Command) == "" {
				return actool.Errorf("Error: command is required"), nil
			}
			if in.RunInBackground {
				return actool.Errorf("Error: background execution is disabled in sandbox mode"), nil
			}
			if decision := base.CheckPermissions(ctx, input, permission.Context{}); decision.Behavior == permission.Deny {
				return actool.Errorf("Error: " + decision.Message), nil
			}
			var dir string
			var env []string
			if tc != nil {
				dir, env = tc.WorkingDir, tc.Env
			}
			timeout := time.Duration(in.TimeoutMS) * time.Millisecond
			if timeout <= 0 || timeout > 600*time.Second {
				timeout = 120 * time.Second
				if in.TimeoutMS > 600000 {
					timeout = 600 * time.Second
				}
			}
			out, err := Run(ctx, Request{WorkingDir: dir, Env: env, Shell: in.Command, Timeout: timeout})
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			if out == "" {
				out = "(command produced no output)"
			}
			return actool.Text(actool.Capture(tc, out)), nil
		},
	})
}

// bashConfinementNote tells the model what the active sandbox actually allows;
// the broker mode is the only strict mode with a network path, and it is a proxy
// path rather than a general-purpose one.
func bashConfinementNote() string {
	if BrokerEgress() {
		return " Runs synchronously in a per-task Linux user/network namespace: only the working directory is writable and the only egress is the task egress broker exposed through HTTP_PROXY/HTTPS_PROXY/ALL_PROXY. Direct TCP/UDP/DNS from the namespace fails, and non-proxy-aware tools cannot reach the network."
	}
	return " Runs synchronously in an isolated Linux namespace with no network; only the working directory is writable."
}

func fileTool(base actool.CoreTool, field string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: base.Name(), Description: base.Description() + " Paths are confined to the working directory.", Prompt: base.Prompt(), Schema: base.InputSchema(),
		ReadOnly: base.IsReadOnly, Concurrent: base.IsConcurrencySafe, Permissions: base.CheckPermissions,
		Run: func(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(input, &fields); err != nil {
				return actool.Result{}, err
			}
			if tc == nil || tc.WorkingDir == "" {
				return actool.Errorf("Error: sandbox requires a working directory"), nil
			}
			root, err := workspace(tc.WorkingDir)
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			var rawPath string
			if raw, ok := fields[field]; ok {
				if err := json.Unmarshal(raw, &rawPath); err != nil {
					return actool.Result{}, err
				}
			}
			path, err := containedPath(root, rawPath, base.Name() == "Write" || base.Name() == "Edit" || base.Name() == "MultiEdit")
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			encoded, err := json.Marshal(path)
			if err != nil {
				return actool.Result{}, err
			}
			fields[field] = encoded
			rewritten, err := json.Marshal(fields)
			if err != nil {
				return actool.Result{}, err
			}
			safeContext := *tc
			safeContext.WorkingDir = root
			if base.Name() != "Grep" {
				return base.Call(ctx, rewritten, &safeContext)
			}
			var grep struct {
				Pattern    string `json:"pattern"`
				Glob       string `json:"glob"`
				Type       string `json:"type"`
				OutputMode string `json:"output_mode"`
				IgnoreCase bool   `json:"-i"`
				LineNums   *bool  `json:"-n"`
				After      int    `json:"-A"`
				Before     int    `json:"-B"`
				Context    int    `json:"-C"`
				Multiline  bool   `json:"multiline"`
				HeadLimit  *int   `json:"head_limit"`
				Offset     int    `json:"offset"`
			}
			if err := json.Unmarshal(input, &grep); err != nil {
				return actool.Result{}, err
			}
			args := []string{"rg", "--no-messages"}
			switch grep.OutputMode {
			case "", "files_with_matches":
				args = append(args, "--files-with-matches")
			case "count":
				args = append(args, "--count")
			default:
				if grep.LineNums == nil || *grep.LineNums {
					args = append(args, "--line-number")
				}
			}
			if grep.IgnoreCase {
				args = append(args, "--ignore-case")
			}
			if grep.Multiline {
				args = append(args, "--multiline")
			}
			if grep.Glob != "" {
				args = append(args, "--glob", grep.Glob)
			}
			if grep.Type != "" {
				args = append(args, "--type", grep.Type)
			}
			if grep.After > 0 {
				args = append(args, "--after-context", fmt.Sprint(grep.After))
			}
			if grep.Before > 0 {
				args = append(args, "--before-context", fmt.Sprint(grep.Before))
			}
			if grep.Context > 0 {
				args = append(args, "--context", fmt.Sprint(grep.Context))
			}
			if grep.Offset > 0 {
				args = append(args, "--offset", fmt.Sprint(grep.Offset))
			}
			if grep.HeadLimit != nil && *grep.HeadLimit > 0 {
				args = append(args, "--max-count", fmt.Sprint(*grep.HeadLimit))
			}
			out, err := Run(ctx, Request{WorkingDir: root, Argv: append(args, "--", grep.Pattern, path), Timeout: 120 * time.Second})
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			return actool.Text(actool.Capture(tc, out)), nil
		},
	})
}

func workspace(dir string) (string, error) {
	if dir == "" {
		return "", errors.New("tool sandbox requires a working directory")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create sandbox working directory: %w", err)
	}
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", fmt.Errorf("resolve sandbox working directory: %w", err)
	}
	if root, err = filepath.Abs(root); err != nil {
		return "", fmt.Errorf("resolve absolute sandbox working directory: %w", err)
	}
	return root, nil
}

func containedPath(root, name string, writing bool) (string, error) {
	var err error
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	if name == "" {
		return root, nil
	}
	path := name
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	path = filepath.Clean(path)
	if resolved, evalErr := filepath.EvalSymlinks(path); evalErr == nil {
		path = resolved
	} else if filepath.IsAbs(path) {
		parent, evalErr := filepath.EvalSymlinks(filepath.Dir(path))
		if evalErr == nil {
			path = filepath.Join(parent, filepath.Base(path))
		}
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes the sandbox working directory", name)
	}
	existing, remainder := path, []string{}
	for {
		if _, err = os.Lstat(existing); err == nil {
			break
		}
		if !os.IsNotExist(err) || !writing || existing == root {
			return "", err
		}
		remainder = append([]string{filepath.Base(existing)}, remainder...)
		existing = filepath.Dir(existing)
	}
	resolved, err := filepath.EvalSymlinks(existing)
	if err != nil {
		return "", err
	}
	rel, err = filepath.Rel(root, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q resolves outside the sandbox working directory", name)
	}
	for _, segment := range remainder {
		resolved = filepath.Join(resolved, segment)
	}
	return resolved, nil
}
