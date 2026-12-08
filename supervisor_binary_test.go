package embeddedpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fergusstrange/embedded-postgres/v2/internal/platform"
	"github.com/fergusstrange/embedded-postgres/v2/internal/supervisor"
)

func TestSupervisorAcquisition(t *testing.T) {
	content := []byte("verified executable fixture")
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])
	name := platform.Executable("embedded-postgres-test")
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if strings.HasSuffix(r.URL.Path, "checksums.txt") {
			fmt.Fprintf(w, "%s  %s\n", digest, name)
		} else {
			w.Write(content)
		}
	}))
	defer server.Close()
	cache := t.TempDir()
	for range 2 {
		p, e := cacheSupervisor(t.Context(), cache, "v2.0.0", name, server.URL, server.Client())
		if e != nil {
			t.Fatal(e)
		}
		b, e := os.ReadFile(p)
		if e != nil || string(b) != string(content) {
			t.Fatal("invalid installed binary", e)
		}
	}
	if requests != 2 {
		t.Fatalf("cache downloaded again: %d", requests)
	}
}
func TestSupervisorAcquisitionErrors(t *testing.T) {
	for _, mode := range []string{"status", "missing", "corrupt", "invalid-url", "lock", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch mode {
				case "status":
					w.WriteHeader(404)
				case "missing":
					fmt.Fprintln(w, "unknown checksum")
				default:
					fmt.Fprintln(w, strings.Repeat("0", 64), "helper")
				}
			}))
			defer server.Close()
			cache := t.TempDir()
			base := server.URL
			ctx := t.Context()
			if mode == "invalid-url" {
				base = ":bad"
			}
			if mode == "lock" {
				cache = filepath.Join(cache, "missing", "dir")
			}
			if mode == "cancel" {
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
			}
			if _, e := cacheSupervisor(ctx, cache, "v2.0.0", "helper", base, server.Client()); e == nil {
				t.Fatal("accepted", mode)
			}
		})
	}
}
func TestResolveSupervisorAndModuleIdentity(t *testing.T) {
	t.Setenv("EP_SUPERVISOR", "")
	if _, e := resolveSupervisor(t.Context(), DefaultConfig()); e == nil {
		t.Fatal("source build acquired arbitrary release")
	}
	path := filepath.Join(t.TempDir(), "helper")
	os.WriteFile(path, []byte("fixture"), 0755)
	for _, c := range []Config{DefaultConfig().Supervisor(path), DefaultConfig()} {
		t.Setenv("EP_SUPERVISOR", path)
		got, e := resolveSupervisor(t.Context(), c)
		if e != nil || got != path {
			t.Fatal(got, e)
		}
	}
	for _, path := range []string{t.TempDir(), "/no-such-embedded-postgres-helper"} {
		if _, e := resolveSupervisor(t.Context(), DefaultConfig().Supervisor(path)); e == nil {
			t.Fatal("invalid executable")
		}
	}
	info := &debug.BuildInfo{Deps: []*debug.Module{{Path: "other", Version: "v1.0.0"}, {Path: "github.com/fergusstrange/embedded-postgres/v2", Version: "v2.1.0"}}}
	if moduleVersion(info) != "v2.1.0" {
		t.Fatal("version not detected")
	}
	info.Deps[1].Replace = &debug.Module{Path: "local"}
	if moduleVersion(info) != "" {
		t.Fatal("replacement treated as release")
	}
}
func TestCopyInstallationBoundaries(t *testing.T) {
	source := t.TempDir()
	os.Mkdir(filepath.Join(source, "bin"), 0755)
	os.WriteFile(filepath.Join(source, "bin", "tool"), []byte("tool"), 0755)
	target := filepath.Join(t.TempDir(), "copied")
	if e := copyInstallation(t.Context(), source, target); e != nil {
		t.Fatal(e)
	}
	if b, e := os.ReadFile(filepath.Join(target, "bin", "tool")); e != nil || string(b) != "tool" {
		t.Fatal(string(b), e)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if e := copyInstallation(ctx, source, t.TempDir()); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if e := copyInstallation(t.Context(), "missing-source", t.TempDir()); e == nil {
		t.Fatal("missing source accepted")
	}
	if e := copyFile("missing", filepath.Join(t.TempDir(), "file"), 0600); e == nil {
		t.Fatal("missing file")
	}
	if e := copyFile(filepath.Join(source, "bin", "tool"), target, 0600); e == nil {
		t.Fatal("overwritten directory")
	}
	outside := filepath.Join(t.TempDir(), "outside")
	os.WriteFile(outside, []byte("private"), 0600)
	if e := os.Symlink(outside, filepath.Join(source, "escape")); e == nil {
		if e = copyInstallation(t.Context(), source, filepath.Join(t.TempDir(), "copy")); e == nil {
			t.Fatal("escaping symlink copied")
		}
		os.Remove(filepath.Join(source, "escape"))
	} else {
		t.Log("symlink creation unavailable", e)
	}
	if e := os.Symlink(filepath.Join(source, "bin", "tool"), filepath.Join(source, "inside")); e == nil {
		if e = copyInstallation(t.Context(), source, filepath.Join(t.TempDir(), "copy")); e != nil {
			t.Fatal(e)
		}
	}
}
func TestLogTailBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	text := strings.Repeat("x", 100<<10) + "tail"
	os.WriteFile(path, []byte(text), 0600)
	got := logTail(path)
	if len(got) != 32<<10 || !strings.HasSuffix(string(got), "tail") {
		t.Fatal("incorrect bounded tail")
	}
	if len(logTail("missing")) != 0 {
		t.Fatal("missing log")
	}
	if withoutPassword("postgresql://u:secret@localhost/db") != "postgresql://u@localhost/db" || withoutPassword(":broken") != "" {
		t.Fatal("URI sanitization")
	}
}

func TestPublishedSupervisorVersions(t *testing.T) {
	for _, version := range []string{"v2.0.0", "v2.0.0-alpha.1", "v2.1.2-rc.3"} {
		if !publishedVersion(version) {
			t.Errorf("release rejected: %s", version)
		}
	}
	for _, version := range []string{"", "(devel)", "v2.0.0-dev", "v1.8.0", "v2.0.0-20261005024047-69c76a8ace40", "v2.0.1-0.20261005120000-abcdef123456", "v2.0.0-alpha.1.0.20261005120000-abcdef123456"} {
		if publishedVersion(version) {
			t.Errorf("source build treated as published release: %s", version)
		}
	}
}

func TestSupervisorSourceModuleVersion(t *testing.T) {
	for _, source := range []string{
		"/go/pkg/mod/github.com/fergusstrange/embedded-postgres/v2@v2.0.0-alpha.1/supervisor_binary.go",
		"github.com/fergusstrange/embedded-postgres/v2@v2.0.0-alpha.1/supervisor_binary.go",
		`C:\Users\test\go\pkg\mod\github.com\fergusstrange\embedded-postgres\v2@v2.0.0-alpha.1\supervisor_binary.go`,
	} {
		if got := sourceModuleVersion(source); got != "v2.0.0-alpha.1" {
			t.Errorf("%s: got %q", source, got)
		}
	}
	for _, source := range []string{
		"/checkout/embedded-postgres/supervisor_binary.go",
		"github.com/fergusstrange/embedded-postgres/v2/supervisor_binary.go",
		"/app/vendor/github.com/fergusstrange/embedded-postgres/v2/supervisor_binary.go",
		"github.com/fergusstrange/embedded-postgres/v2@v2.0.0-20261005024047-69c76a8ace40/supervisor_binary.go",
		"github.com/fergusstrange/embedded-postgres/v2@v2.0.0-dev/supervisor_binary.go",
		"github.com/fergusstrange/embedded-postgres/v2@v2.0.0/supervisor_binary.go/other.go",
		"github.com/fergusstrange/embedded-postgres/v2@v2.0.0/other.go",
		"notgithub.com/fergusstrange/embedded-postgres/v2@v2.0.0/supervisor_binary.go",
		"github.com/fergusstrange/embedded-postgres/v2@v2.0.0",
	} {
		if got := sourceModuleVersion(source); got != "" {
			t.Errorf("unversioned or unrelated source %s selected release %q", source, got)
		}
	}
}

type panicIO struct{}

func (panicIO) Read([]byte) (int, error)  { panic("unexpected stdin read") }
func (panicIO) Write([]byte) (int, error) { panic("unexpected stdout write") }

func TestMaybeRunSupervisorUnhandled(t *testing.T) {
	if handled, err := MaybeRunSupervisor(); handled || err != nil {
		t.Fatalf("normal test invocation handled: (%v, %v)", handled, err)
	}
	cases := [][]string{
		nil,
		{},
		{"app"},
		{"app", "serve"},
		{"app", "--help"},
		{"app", supervisorArg, "extra"},
		{"app", commandArg, "extra"},
	}
	for _, args := range cases {
		signalsPrepared := false
		handled, err := runSupervisor(args, panicIO{}, panicIO{}, func() { signalsPrepared = true })
		if handled || err != nil {
			t.Errorf("runSupervisor(%q) = (%v, %v), want (false, nil)", args, handled, err)
		}
		if signalsPrepared {
			t.Errorf("runSupervisor(%q) touched signal handlers when unhandled", args)
		}
	}
}

func TestRunSupervisorDispatch(t *testing.T) {
	// Guard owns a Windows process Job; subprocess tests cover Windows dispatch.
	if runtime.GOOS == "windows" {
		t.Skip("Windows dispatch is covered by subprocess tests")
	}
	for _, arg := range []string{supervisorArg, commandArg} {
		t.Run(arg, func(t *testing.T) {
			signalsPrepared := 0
			handled, err := runSupervisor([]string{"app", arg}, strings.NewReader("invalid"), io.Discard, func() { signalsPrepared++ })
			if !handled || err == nil {
				t.Fatalf("runSupervisor(%q) = (%v, %v), want (true, non-nil)", arg, handled, err)
			}
			if signalsPrepared != 1 {
				t.Fatalf("prepareSignals called %d times, want 1", signalsPrepared)
			}
		})
	}
}

func TestSelfSupervisorChild(t *testing.T) {
	switch os.Getenv("EP_SELF_SUPERVISOR_MODE") {
	case "echo":
		fmt.Println("self-supervisor-ok")
	case "sleep":
		if err := os.WriteFile(os.Getenv("EP_SELF_SUPERVISOR_MARKER"), []byte("started"), 0600); err != nil {
			os.Exit(3)
		}
		time.Sleep(time.Minute)
	}
}

func TestMaybeRunSupervisorSelfReexec(t *testing.T) {
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		t.Skip("non-root self-supervisor subprocess tests")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	baseEnv := append(os.Environ(), "EP_TEST_SELF_SUPERVISOR=1")

	t.Run("normal", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, self, "-test.run=^TestSelfSupervisorChild$")
		cmd.Env = append(baseEnv, "EP_SELF_SUPERVISOR_MODE=echo")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("normal invocation failed: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), "self-supervisor-ok") {
			t.Fatalf("unexpected normal output: %s", out)
		}
	})

	t.Run("command", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, self, commandArg)
		cmd.Env = append(baseEnv, "EP_SELF_SUPERVISOR_MODE=echo")
		input, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		defer input.Close()
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		req := supervisor.Request{
			Protocol: supervisor.Protocol,
			Binary:   self,
			Args:     []string{"-test.run=^TestSelfSupervisorChild$"},
			DataDir:  t.TempDir(),
		}
		if err := json.NewEncoder(input).Encode(req); err != nil {
			input.Close()
			_ = cmd.Wait()
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("command self-reexec failed: %v\n%s", err, out.String())
		}
		if !strings.Contains(out.String(), "self-supervisor-ok") {
			t.Fatalf("unexpected command output: %s", out.String())
		}
	})

	t.Run("command-invalid", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, self, commandArg)
		cmd.Env = baseEnv
		cmd.Stdin = strings.NewReader("invalid")
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("invalid command request succeeded: %s", out)
		}
	})

	t.Run("supervise", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "started")
		logPath := filepath.Join(dir, "child.log")
		if err := os.WriteFile(logPath, nil, 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, self, supervisorArg)
		cmd.Env = append(baseEnv, "EP_SELF_SUPERVISOR_MODE=sleep", "EP_SELF_SUPERVISOR_MARKER="+marker)
		input, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		output, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			input.Close()
			if cmd.ProcessState == nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		}()
		req := supervisor.Request{
			Protocol:        supervisor.Protocol,
			Binary:          self,
			Args:            []string{"-test.run=^TestSelfSupervisorChild$"},
			DataDir:         dir,
			LogPath:         logPath,
			ShutdownTimeout: time.Second,
		}
		if err := json.NewEncoder(input).Encode(req); err != nil {
			t.Fatal(err)
		}
		var event supervisor.Event
		if err := json.NewDecoder(output).Decode(&event); err != nil {
			t.Fatalf("supervisor handshake failed: %v (stderr: %s)", err, stderr.String())
		}
		if event.Protocol != supervisor.Protocol || event.PID <= 0 {
			t.Fatalf("invalid supervisor event: %+v", event)
		}
		for {
			if _, err := os.Stat(marker); err == nil {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatalf("supervised child did not start (stderr: %s)", stderr.String())
			case <-time.After(10 * time.Millisecond):
			}
		}
		input.Close()
		_, _ = io.Copy(io.Discard, output)
		if err := cmd.Wait(); err != nil {
			t.Fatalf("supervisor exit failed: %v (stderr: %s)", err, stderr.String())
		}
	})
}

func TestSelfSupervisorPostgresLifecycle(t *testing.T) {
	bin := os.Getenv("EP_TEST_BIN")
	if bin == "" {
		t.Skip("set EP_TEST_BIN")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c := DefaultConfig().
		Port(0).
		StartTimeout(time.Minute).
		BinariesPath(filepath.Dir(bin)).
		Supervisor(self).
		Environment("EP_TEST_SELF_SUPERVISOR=1")
	if version := os.Getenv("EP_TEST_VERSION"); version != "" {
		c = c.Version(PostgresVersion(version))
	}
	if uid := os.Getenv("EP_TEST_UID"); uid != "" {
		u, err := strconv.ParseUint(uid, 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		g, err := strconv.ParseUint(os.Getenv("EP_TEST_GID"), 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		c = c.RunAs(User{UID: uint32(u), GID: uint32(g)})
	}
	pg := NewDatabase(c)
	if err := pg.Start(); err != nil {
		t.Fatal(err)
	}
	work := pg.Info().WorkDir
	if pg.GetPort() == 0 || pg.ConnectionURL() == "" {
		pg.Close()
		t.Fatal("missing endpoint")
	}
	if err := pg.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(work); !os.IsNotExist(err) {
		t.Fatal("workspace remains")
	}
}
