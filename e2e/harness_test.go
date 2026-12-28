package e2e

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

const (
	// waitTimeout bounds every single wait. It is generous because it only costs time on failure.
	waitTimeout = 20 * time.Second
	// runTimeout is a last resort that also kills the server and the browser.
	runTimeout = 4 * time.Minute
)

// ── GoUp server ──────────────────────────────────────────────────────

type server struct {
	base    string
	logPath string
}

func (s server) log() string {
	raw, _ := os.ReadFile(s.logPath)
	return string(raw)
}

func startServer(ctx context.Context, t *testing.T) server {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "goup")
	build := exec.CommandContext(ctx, "go", "build", "-o", bin, "./cmd/goup")
	build.Dir = ".."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build goup: %v\n%s", err, out)
	}

	// The base URL has to be known before the start, so the port is picked first. Another process
	// can grab it in between; then the server exits and the next attempt uses a new port.
	for attempt := 1; ; attempt++ {
		srv, err := tryStart(ctx, t, bin, filepath.Join(dir, fmt.Sprintf("run%d", attempt)))
		if err == nil {
			return srv
		}
		if attempt == 3 {
			t.Fatalf("start goup: %v\n%s", err, srv.log())
		}
	}
}

func tryStart(ctx context.Context, t *testing.T, bin, dir string) (server, error) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	srv := server{base: "http://" + addr, logPath: filepath.Join(dir, "server.log")}
	logFile, err := os.Create(srv.logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close() // the child keeps its own handle

	cmd := exec.CommandContext(ctx, bin)
	cmd.Dir = dir
	cmd.Stdout, cmd.Stderr = logFile, logFile
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GOUP_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env,
		"GOUP_ADDR="+addr,
		"GOUP_BASE_URL="+srv.base,
		"GOUP_DATA_DIR="+filepath.Join(dir, "data"),
		"GOUP_SESSION_KEY="+randomHex(),
		"GOUP_SSO_SECRET_KEY="+randomHex(),
		"GOUP_CONTROL_PLANE_ADMIN_KEY="+randomHex(),
	)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	var exitErr error
	go func() { exitErr = cmd.Wait(); close(exited) }()

	for deadline := time.Now().Add(waitTimeout); ; {
		select {
		case <-exited:
			return srv, fmt.Errorf("server exited early: %v", exitErr)
		case <-time.After(50 * time.Millisecond):
		}
		if resp, err := http.Get(srv.base + "/readyz"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			<-exited
			return srv, fmt.Errorf("/readyz not ok within %s", waitTimeout)
		}
	}

	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
			if exitErr != nil {
				t.Errorf("server did not stop cleanly: %v", exitErr)
			}
		case <-time.After(waitTimeout):
			_ = cmd.Process.Kill()
			<-exited
			t.Errorf("server did not stop within %s after SIGTERM", waitTimeout)
		}
	})
	return srv, nil
}

func randomHex() string {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	return hex.EncodeToString(raw)
}

// ── Browser ──────────────────────────────────────────────────────────

func findChrome(t *testing.T) string {
	t.Helper()
	candidates := []string{
		"google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Chromium.app/Contents/MacOS/Chromium",
	}
	if chosen := os.Getenv("E2E_CHROME"); chosen != "" {
		candidates = []string{chosen}
	}
	for _, name := range candidates {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	const msg = "no Chrome or Chromium found; install one or set E2E_CHROME to its path"
	if os.Getenv("CI") != "" {
		t.Fatal(msg)
	}
	t.Skip(msg)
	return ""
}

// allowedProblems are browser errors that are expected. Keep it short and explain every entry.
var allowedProblems = []*regexp.Regexp{}

// ui drives one browser tab. t is the running subtest, so failures land in the right step.
type ui struct {
	t    *testing.T
	ctx  context.Context
	base string

	mu       sync.Mutex
	problems []string
	confirms []bool // answers for the next confirm() dialogs
}

func startBrowser(ctx context.Context, t *testing.T, chrome, base string) *ui {
	t.Helper()
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(chrome),
		chromedp.UserDataDir(t.TempDir()),
		chromedp.Flag("accept-lang", "en-US"),     // the system language must not matter
		chromedp.WSURLReadTimeout(60*time.Second), // the first start on a busy CI runner is slow
	)
	if os.Getenv("CI") != "" {
		// Runners and containers often forbid the user namespaces the sandbox needs. The
		// browser only ever opens the server under test.
		opts = append(opts, chromedp.NoSandbox)
	}
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(ctx, opts...)
	t.Cleanup(cancelAlloc)

	u := &ui{t: t, base: base}
	tab, cancelTab := chromedp.NewContext(allocCtx, chromedp.WithListener(u.onEvent))
	t.Cleanup(cancelTab)
	u.ctx = tab
	// The first call starts the browser, so it must not have a timeout of its own. It also
	// enables the Page, Network, Log and Runtime events that onEvent reads.
	if err := chromedp.Do(tab); err != nil {
		t.Fatalf("start %s: %v", chrome, err)
	}
	command(u, emulation.SetFocusEmulationEnabled, emulation.SetFocusEmulationEnabledParams{Enabled: true})
	u.resize(1280, 900)
	return u
}

func (u *ui) onEvent(ev any) {
	switch ev := ev.(type) {
	case *runtime.EventExceptionThrown:
		text := ev.ExceptionDetails.Text
		if ev.ExceptionDetails.Exception != nil {
			text += " " + ev.ExceptionDetails.Exception.Description
		}
		u.problem("uncaught exception: %s (%s:%d)", text, ev.ExceptionDetails.URL, ev.ExceptionDetails.LineNumber+1)
	case *runtime.EventConsoleAPICalled:
		if ev.Type == runtime.ConsoleAPICalledTypeError || ev.Type == runtime.ConsoleAPICalledTypeAssert {
			var parts []string
			for _, arg := range ev.Args {
				parts = append(parts, string(arg.Value)+arg.Description)
			}
			u.problem("console.%s: %s", ev.Type, strings.Join(parts, " "))
		}
	case *log.EventEntryAdded: // includes CSP violations and failed subresources
		if ev.Entry.Level == log.EntryLevelError {
			u.problem("browser log (%s): %s %s", ev.Entry.Source, ev.Entry.Text, ev.Entry.URL)
		}
	case *network.EventResponseReceived:
		if ev.Response.Status >= 400 && strings.HasPrefix(ev.Response.URL, u.base) {
			u.problem("HTTP %d for %s", ev.Response.Status, ev.Response.URL)
		}
	case *network.EventLoadingFailed:
		// Canceled means the page went away while something was still loading.
		if !ev.Canceled && ev.ErrorText != "net::ERR_ABORTED" {
			u.problem("request failed: %s %s %s", ev.Type, ev.ErrorText, ev.BlockedReason)
		}
	case *page.EventJavascriptDialogOpening:
		u.mu.Lock()
		accept := false
		if len(u.confirms) > 0 {
			accept, u.confirms = u.confirms[0], u.confirms[1:]
		} else {
			u.problems = append(u.problems, "unexpected "+string(ev.Type)+" dialog: "+ev.Message)
		}
		u.mu.Unlock()
		// This func must not send commands, so the answer comes from another goroutine.
		go func() {
			_, _ = chromedp.Call(u.ctx, page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: accept})
		}()
	}
}

func (u *ui) problem(format string, args ...any) {
	text := fmt.Sprintf(format, args...)
	for _, allowed := range allowedProblems {
		if allowed.MatchString(text) {
			return
		}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !slices.Contains(u.problems, text) {
		u.problems = append(u.problems, text)
	}
}

// step runs one named scenario and then reports every browser problem seen during it.
func (u *ui) step(parent *testing.T, name string, fn func()) {
	parent.Helper()
	ok := parent.Run(name, func(t *testing.T) {
		u.t = t
		defer func() {
			u.mu.Lock()
			defer u.mu.Unlock()
			for _, problem := range u.problems {
				t.Error(problem)
			}
			if len(u.confirms) > 0 {
				t.Errorf("%d expected confirm dialog(s) did not appear", len(u.confirms))
			}
			u.problems, u.confirms = nil, nil
		}()
		fn()
	})
	u.t = parent
	if !ok {
		parent.FailNow() // later steps build on this one
	}
}

func (u *ui) run(what string, action chromedp.Action[chromedp.Void]) {
	u.t.Helper()
	ctx, cancel := context.WithTimeout(u.ctx, waitTimeout)
	defer cancel()
	if err := chromedp.Do(ctx, action); err != nil {
		u.t.Fatalf("%s: %v", what, err)
	}
}

// command sends one protocol command.
func command[P, R any](u *ui, cmd cdp.Command[P, R], params P) {
	u.t.Helper()
	ctx, cancel := context.WithTimeout(u.ctx, waitTimeout)
	defer cancel()
	if _, err := chromedp.Call(ctx, cmd, params); err != nil {
		u.t.Fatalf("%s: %v", cmd.Method, err)
	}
}

// eval returns the value of a JS expression.
func eval[T any](u *ui, js string) T {
	u.t.Helper()
	ctx, cancel := context.WithTimeout(u.ctx, waitTimeout)
	defer cancel()
	value, err := chromedp.Run(ctx, chromedp.Evaluate[T](js))
	if err != nil {
		u.t.Fatalf("evaluate %s: %v", js, err)
	}
	return value
}

func evalAsync[T any](u *ui, js string) T {
	u.t.Helper()
	ctx, cancel := context.WithTimeout(u.ctx, waitTimeout)
	defer cancel()
	value, err := chromedp.Run(ctx, chromedp.Evaluate[T](js, chromedp.EvalAwaitPromise))
	if err != nil {
		u.t.Fatalf("evaluate async %s: %v", js, err)
	}
	return value
}

// wait polls until the JS expression returns "" and fails with its last answer otherwise.
// Errors are retried too: during a navigation the page has no usable context.
func (u *ui) wait(what, js string) {
	u.t.Helper()
	ctx, cancel := context.WithTimeout(u.ctx, waitTimeout)
	defer cancel()
	last := "no answer"
	for {
		reason, err := chromedp.Run(ctx, chromedp.Evaluate[string](js))
		if err == nil && reason == "" {
			return
		}
		if err == nil {
			last = reason
		} else if ctx.Err() == nil {
			last = err.Error()
		}
		select {
		case <-ctx.Done():
			u.t.Fatalf("%s: gave up: %s", what, last)
		case <-time.After(30 * time.Millisecond):
		}
	}
}

// waitFor waits until a boolean JS expression is true.
func (u *ui) waitFor(js string) {
	u.t.Helper()
	u.wait("wait for "+js, `(`+js+`) ? "" : "still false at " + location.pathname`)
}

// click waits until the element can really be clicked (visible, enabled, not covered) and clicks
// it in the same JS turn, so a live update cannot replace it in between. target is a JS
// expression for the element.
func (u *ui) click(target string) {
	u.t.Helper()
	u.wait("click "+target, `(() => {
		const el = `+target+`;
		if (!el) return "not found at " + location.pathname;
		if (el.matches(":disabled")) return "disabled";
		el.scrollIntoView({ block: "center", behavior: "instant" });
		const r = el.getBoundingClientRect();
		if (!r.width || !r.height) return "not visible";
		const hit = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
		if (!hit || !el.contains(hit)) return "covered by " + (hit ? hit.outerHTML.slice(0, 120) : "nothing");
		el.click();
		return "";
	})()`)
}

// clickNav clicks and waits for the page that follows.
func (u *ui) clickNav(target string) {
	u.t.Helper()
	eval[bool](u, `window.e2eOldPage = true`)
	u.click(target)
	u.loaded()
}

func (u *ui) loaded() {
	u.t.Helper()
	u.wait("page load", `window.e2eOldPage ? "still on " + location.href : document.readyState === "complete" ? "" : document.readyState`)
	// The dashboard opens a WebSocket. Leaving while it still connects logs a console error,
	// and its scripts are bound once it is connected.
	u.wait("live connection", `(() => {
		const live = document.getElementById("live-ws-indicator");
		return !live || live.classList.contains("is-connected") ? "" : live.className;
	})()`)
	u.checkPage()
}

func (u *ui) open(path string) {
	u.t.Helper()
	if !strings.HasPrefix(path, "http") {
		path = u.base + path
	}
	u.run("open "+path, chromedp.Navigate(path))
	u.loaded()
}

func (u *ui) path() string {
	u.t.Helper()
	return eval[string](u, `location.pathname`)
}

// fill replaces the value of a text field with real text input.
func (u *ui) fill(selector, value string) {
	u.t.Helper()
	u.wait("focus "+selector, fmt.Sprintf(`(() => {
		const el = document.querySelector(%q);
		if (!el) return "not found at " + location.pathname;
		if (!el.getClientRects().length) return "not visible";
		el.focus();
		el.select();
		return document.activeElement === el ? "" : "no focus";
	})()`, selector))
	command(u, input.InsertText, input.InsertTextParams{Text: value})
	// Leaving the field fires "change".
	u.waitFor(fmt.Sprintf(`(document.querySelector(%[1]q).blur(), document.querySelector(%[1]q).value === %[2]q)`, selector, value))
}

func (u *ui) choose(selector, value string) {
	u.t.Helper()
	u.wait("choose "+value+" in "+selector, fmt.Sprintf(`(() => {
		const el = document.querySelector(%q);
		if (!el || !el.getClientRects().length) return "not visible";
		el.value = %q;
		if (el.value !== %[2]q) return "no such option";
		el.dispatchEvent(new Event("input", { bubbles: true }));
		el.dispatchEvent(new Event("change", { bubbles: true }));
		return "";
	})()`, selector, value))
}

func (u *ui) key(key string) {
	u.t.Helper()
	u.run("press key", chromedp.KeyEvent(key))
}

// answer queues the answers for the next confirm() dialogs.
func (u *ui) answer(accept bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.confirms = append(u.confirms, accept)
}

func (u *ui) resize(width, height int64) {
	u.t.Helper()
	command(u, emulation.SetDeviceMetricsOverride, emulation.SetDeviceMetricsOverrideParams{
		Width: width, Height: height, DeviceScaleFactor: 1, Mobile: width < 600,
	})
	u.waitFor(fmt.Sprintf(`matchMedia("(width: %dpx)").matches`, width))
}

// checkPage runs the checks that hold for every page: no error notice slips through unnoticed
// and form fields and controls have accessible names.
func (u *ui) checkPage() {
	u.t.Helper()
	bad := eval[[]string](u, `(() => {
		const bad = [];
		const text = (ids) => (ids || "").split(/\s+/).map((id) => document.getElementById(id)?.textContent || "").join("").trim();
		const name = (el) => (el.getAttribute("aria-label") || text(el.getAttribute("aria-labelledby")) || el.title || "").trim();
		const show = (el) => el.cloneNode(false).outerHTML.slice(0, 200);
		document.querySelectorAll("input:not([type=hidden]), select, textarea").forEach((el) => {
			const label = Array.from(el.labels || []).map((l) => l.textContent).join("").trim();
			if (!label && !name(el) && !el.closest("[aria-hidden=true]")) bad.push("field without label: " + show(el));
		});
		document.querySelectorAll("button, a[href], summary").forEach((el) => {
			const alt = Array.from(el.querySelectorAll("img[alt]")).map((img) => img.alt).join("");
			if (!el.textContent.trim() && !alt && !name(el) && !el.closest("[aria-hidden=true]")) bad.push("control without name: " + show(el));
		});
		return bad;
	})()`)
	for _, item := range bad {
		u.t.Errorf("%s: %s", u.path(), item)
	}
}

// checkWidths loads a page on a phone and on a desktop and checks that it does not scroll sideways
// and that the contrast is sufficient in both themes.
func (u *ui) checkWidths(paths ...string) {
	u.t.Helper()
	for _, width := range []int64{390, 1280} {
		u.resize(width, 900)
		for _, path := range paths {
			u.open(path)
			overflow := eval[string](u, fmt.Sprintf(`(() => {
				const root = document.documentElement;
				const width = Math.max(root.scrollWidth, document.body.scrollWidth);
				if (width <= %d) return "";
				const wide = Array.from(document.body.querySelectorAll("*")).filter((el) => el.getBoundingClientRect().right > %[1]d + 1);
				return width + "px wide, e.g. " + wide.slice(-3).map((el) => el.cloneNode(false).outerHTML.slice(0, 160)).join(" ");
			})()`, width))
			if overflow != "" {
				u.t.Errorf("%s overflows at %dpx: %s", path, width, overflow)
			}
			u.checkContrast()
		}
	}
}

// links returns the paths of all links inside the given container.
func (u *ui) links(selector string) []string {
	u.t.Helper()
	paths := eval[[]string](u, fmt.Sprintf(`Array.from(document.querySelectorAll(%q), (a) => new URL(a.href).pathname)`, selector+" a[href]"))
	if len(paths) == 0 {
		u.t.Fatalf("no links in %s", selector)
	}
	return paths
}

// saveArtifacts writes what is needed to understand a failure.
func (u *ui) saveArtifacts(t *testing.T, srv server) {
	dir := os.Getenv("E2E_ARTIFACTS")
	var err error
	if dir == "" {
		dir, err = os.MkdirTemp("", "goup-e2e-")
	} else {
		err = os.MkdirAll(dir, 0o755)
	}
	if err != nil {
		t.Errorf("artifact directory: %v", err)
		return
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	ctx, cancel := context.WithTimeout(u.ctx, waitTimeout)
	defer cancel()
	html, err1 := chromedp.Run(ctx, chromedp.Evaluate[string](`document.documentElement.outerHTML`))
	location, err2 := chromedp.Run(ctx, chromedp.Evaluate[string](`location.pathname`))
	shot, err3 := chromedp.Run(ctx, chromedp.CaptureScreenshot())
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Logf("page state incomplete: %v", err)
	}
	for name, data := range map[string][]byte{
		"screenshot.png": shot, "page.html": []byte(html), "server.log": []byte(srv.log()),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Errorf("save %s: %v", name, err)
		}
	}
	t.Logf("failed on page %s; screenshot, HTML and server log are in %s", location, dir)
}
