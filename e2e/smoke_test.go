// Package e2e drives a freshly built GoUp server through a real, headless Chrome.
//
//	cd e2e && go test ./...
//
// Environment: E2E_CHROME (browser binary), E2E_ARTIFACTS (directory for failure artifacts),
// CI (a missing browser is an error instead of a skip, and Chrome runs without its sandbox).
package e2e

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/chromedp/kb"
)

const (
	submit        = `document.querySelector("main form button[type=submit]")`
	adminPassword = "e2e-admin-password"
	userPassword  = "e2e-user-password"
)

func TestSmoke(t *testing.T) {
	chrome := findChrome(t)
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	t.Cleanup(cancel)

	var down atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if down.Load() {
			http.Error(w, "broken on purpose", http.StatusInternalServerError)
			return
		}
		fmt.Fprintln(w, "fine")
	}))
	t.Cleanup(target.Close)
	targetURL, _ := url.Parse(target.URL)

	srv := startServer(ctx, t)
	u := startBrowser(ctx, t, chrome, srv.base)
	t.Cleanup(func() { // runs before the browser and the server stop
		if t.Failed() {
			u.saveArtifacts(t, srv)
		}
	})

	u.step(t, "first setup", func() {
		u.open("/")
		if got := u.path(); got != "/admin/setup" {
			u.t.Fatalf("an empty installation opens %s, want /admin/setup", got)
		}
		match := regexp.MustCompile(`setup_token=(\S+)`).FindStringSubmatch(srv.log())
		if match == nil {
			u.t.Fatal("no setup token in the server log")
		}
		u.checkContrast()
		u.fill("#setup_token", match[1])
		u.fill("#username", "root")
		u.fill("#password", adminPassword)
		u.fill("#password_confirm", adminPassword)
		secret := eval[string](u, `document.getElementById("totp_secret").value`)
		u.fill("#totp_code", totp(u.t, secret))
		u.clickNav(submit)

		u.fill("#username", "root")
		u.fill("#password", adminPassword)
		u.clickNav(submit)
		u.fill("#otp", totp(u.t, secret))
		u.clickNav(submit)
		if got := u.path(); got != "/admin/" {
			u.t.Fatalf("admin login ended on %s", got)
		}
	})

	u.step(t, "tenant and user", func() {
		u.open("/admin/tenants")
		u.clickNav(`document.querySelector('main a[href="/admin/tenants/new"]')`)
		u.fill("#slug", "smoke")
		u.fill("#name", "Smoke Tenant")
		u.clickNav(submit)
		u.noError()

		u.open("/admin/tenants")
		users := eval[string](u, `Array.from(document.querySelectorAll("main a[href]"), (a) => a.getAttribute("href")).find((h) => /^\/admin\/tenants\/\d+\/local-users$/.test(h)) || ""`)
		if users == "" {
			// The tenant list links to the edit page; the scoped pages hang off the same id.
			users = eval[string](u, `(document.querySelector('main a[href^="/admin/tenants/"][href$="/edit"]')?.getAttribute("href") || "").replace(/edit$/, "local-users")`)
		}
		u.open(users)
		u.clickNav(fmt.Sprintf(`document.querySelector('main a[href="%s/new"]')`, users))
		u.fill("#login_name", "alice")
		u.fill("#display_name", "Alice")
		u.choose("#role", "admin")
		u.fill("#password", userPassword)
		u.clickNav(submit)
		u.noError()

		u.open("/admin/")
		u.checkWidths(u.links(".admin-console-nav")...)
	})

	u.step(t, "tenant login", func() {
		u.open("/smoke/")
		if got := u.path(); got != "/smoke/login" {
			u.t.Fatalf("logged out visitor ended on %s", got)
		}
		u.fill("#username", "alice")
		u.fill("#password", "wrong-password")
		u.clickNav(submit)
		if u.path() != "/smoke/login" || !u.has(".notice.error") {
			u.t.Fatal("a wrong password must stay on the login page and show an error")
		}
		u.checkContrast() // of the error, too
		u.fill("#username", "alice")
		u.fill("#password", userPassword)
		u.clickNav(submit)
		if !u.has("#dashboard-page") {
			u.t.Fatalf("login ended on %s", u.path())
		}
	})

	u.step(t, "dialog keyboard handling", func() {
		eval[string](u, `document.getElementById("open-create-monitor").focus(), ""`)
		u.key(kb.Enter)
		u.waitFor(`document.getElementById("monitor-modal").open && document.getElementById("monitor-modal").contains(document.activeElement)`)
		u.checkContrast()
		controls := eval[int](u, `document.querySelectorAll("#monitor-modal :is(input, select, button, summary)").length`)
		for range controls { // enough to go around at least once
			u.key(kb.Tab)
			// Between two rounds the focus may rest on the browser itself, which reads as <body>.
			outside := eval[string](u, `document.activeElement.closest("#monitor-modal, body").matches("#monitor-modal") || document.activeElement === document.body ? "" : document.activeElement.outerHTML`)
			if outside != "" {
				u.t.Fatalf("Tab left the open dialog: %s", outside)
			}
		}
		eval[string](u, `document.getElementById("monitor-name").focus(), ""`)
		// The "close" event comes a little after the dialog is gone and stops a running live test,
		// so the next step must not open the dialog again before it.
		eval[string](u, `document.getElementById("monitor-modal").addEventListener("close", () => { window.e2eClosed = true; }, { once: true }), ""`)
		u.key(kb.Escape)
		u.waitFor(`window.e2eClosed && !document.getElementById("monitor-modal").open`)
		u.waitFor(`document.activeElement.id === "open-create-monitor"`)
	})

	u.step(t, "create HTTP monitor", func() {
		u.click(`document.getElementById("open-create-monitor")`)
		u.choose("#monitor-http-scheme", "http")
		u.fill("#monitor-http-host", targetURL.Hostname())
		u.fill("#monitor-http-port", targetURL.Port())
		u.fill("#monitor-http-path", "/health")
		u.fill("#monitor-name", "Smoke HTTP")
		u.fill("#monitor-group", "Web, Production")

		down.Store(true)
		u.click(`document.getElementById("monitor-test")`)
		u.waitFor(`document.getElementById("monitor-test-status").matches(".is-down") && document.getElementById("monitor-bench").dataset.state === "result"`)
		down.Store(false)
		u.click(`document.getElementById("monitor-test")`)
		u.waitFor(`document.getElementById("monitor-test-status").matches(".is-up") && document.getElementById("monitor-bench").dataset.state === "result"`)

		u.clickNav(`document.getElementById("monitor-submit")`)
		u.noError()
		u.checkNow("Smoke HTTP")
		u.waitStatus("Smoke HTTP", "UP")
		down.Store(true)
		u.checkNow("Smoke HTTP")
		u.waitStatus("Smoke HTTP", "DOWN")
	})

	u.step(t, "export keeps live updates connected", func() {
		u.click(`document.querySelector('a[href="/smoke/monitors/export"]')`)
		connected := evalAsync[bool](u, `(async () => {
			await new Promise((resolve) => setTimeout(resolve, 500));
			return document.getElementById("live-ws-indicator")?.classList.contains("is-connected") === true;
		})()`)
		if !connected {
			u.t.Fatal("exporting monitors disconnected live updates")
		}
	})

	u.step(t, "events pagination survives a live update", func() {
		// Enough state events for a second page.
		for i := 0; i < 6; i++ {
			down.Store(false)
			u.checkNow("Smoke HTTP")
			u.waitStatus("Smoke HTTP", "UP")
			down.Store(true)
			u.checkNow("Smoke HTTP")
			u.waitStatus("Smoke HTTP", "DOWN")
		}

		u.open("/smoke/")
		// The dashboard's live panel holds the client-side paginated events table.
		u.click(`document.querySelector("#dashboard-live-state-events > summary")`)
		u.waitFor(`!document.getElementById("state-events-pagination")?.hidden`)
		u.click(`document.querySelector("#state-events-pagination .table-pagination-actions button:last-child")`)
		// Page 2 of 2: the previous button is enabled and the next one is not.
		u.waitFor(`(() => { const b = document.querySelectorAll("#state-events-pagination .table-pagination-actions button"); return !b[0].disabled && b[1].disabled; })()`)

		// A new event replaces the section through a live update; the reader stays on
		// their page instead of being yanked back to the first one.
		eval[string](u, `window.e2eOldSummary = document.querySelector("#state-events-pagination .table-pagination-summary").textContent, ""`)
		down.Store(false)
		u.checkNow("Smoke HTTP")
		u.waitStatus("Smoke HTTP", "UP")
		u.waitFor(`document.querySelector("#state-events-pagination .table-pagination-summary").textContent !== window.e2eOldSummary`)
		u.waitFor(`(() => { const b = document.querySelectorAll("#state-events-pagination .table-pagination-actions button"); return !b[0].disabled && b[1].disabled; })()`)

		u.click(`document.getElementById("state-events-search")`)
		u.fill("#state-events-search", "Smoke HTTP")
		paginationText := eval[string](u, `document.getElementById("state-events-pagination").textContent`)
		if strings.Contains(paginationText, "NaN") {
			u.t.Fatalf("event filtering produced an invalid page: %s", paginationText)
		}
		u.waitFor(`document.querySelector("#state-events-pagination .table-pagination-summary").textContent.includes("Page 2 of 2")`)
		u.click(`document.querySelector("#state-events-pagination .table-pagination-actions button:first-child")`)
		u.waitFor(`document.querySelector("#state-events-pagination .table-pagination-summary").textContent.includes("Page 1 of 2")`)

		// The later steps expect the monitor down again.
		down.Store(true)
		u.checkNow("Smoke HTTP")
		u.waitStatus("Smoke HTTP", "DOWN")
	})

	u.step(t, "edit, clone, pause, delete", func() {
		u.menu("Smoke HTTP", ".edit-monitor")
		u.waitFor(`document.getElementById("monitor-name").value === "Smoke HTTP" && document.getElementById("monitor-http-port").value === "` + targetURL.Port() + `"`)
		u.fill("#monitor-name", "Smoke Edited")
		u.clickNav(`document.getElementById("monitor-submit")`)
		u.noError()

		u.menu("Smoke Edited", ".clone-monitor")
		u.waitFor(`document.getElementById("monitor-modal").open && document.getElementById("monitor-id").value === ""`)
		u.fill("#monitor-name", "Smoke Copy")
		u.clickNav(`document.getElementById("monitor-submit")`)
		u.noError()
		u.waitFor(card("Smoke Edited") + ` && ` + card("Smoke Copy"))

		u.menu("Smoke Copy", `form[action$="monitors/enabled"] button`)
		u.waitStatus("Smoke Copy", "PAUSED")

		del := `form[action$="monitors/delete"] button`
		u.answer(false)
		u.menu("Smoke Copy", del)
		u.reload()
		u.waitFor(card("Smoke Copy")) // "cancel" keeps it
		u.answer(true)
		u.menu("Smoke Copy", del)
		u.waitFor(`!` + card("Smoke Copy"))
		u.reload()
		u.waitFor(card("Smoke Edited") + ` && !` + card("Smoke Copy"))
	})

	u.step(t, "maintenance and bulk delete", func() {
		u.menu("Smoke Edited", ".clone-monitor")
		u.waitFor(`document.getElementById("monitor-modal").open && document.getElementById("monitor-id").value === ""`)
		u.fill("#monitor-name", "Smoke Bulk")
		u.clickNav(`document.getElementById("monitor-submit")`)
		u.noError()
		u.menu("Smoke Bulk", "[value=maintenance_1h]")
		u.waitFor(`!!` + card("Smoke Bulk") + `?.querySelector(".monitor-status-pill[title]")`)

		u.click(`document.getElementById("bulk-toggle")`)
		u.click(card("Smoke Bulk") + `.querySelector(".bulk-select")`)
		u.answer(false)
		u.click(`document.querySelector("#bulk-form [value=delete]")`)
		u.reload()
		u.waitFor(card("Smoke Bulk")) // "cancel" keeps it
		u.click(`document.getElementById("bulk-toggle")`)
		u.click(card("Smoke Bulk") + `.querySelector(".bulk-select")`)
		u.answer(true)
		u.click(`document.querySelector("#bulk-form [value=delete]")`)
		u.waitFor(`!` + card("Smoke Bulk"))
		u.reload()
		u.waitFor(card("Smoke Edited") + ` && !` + card("Smoke Bulk"))
	})

	var detail string
	u.step(t, "detail page", func() {
		u.expand("Smoke Edited")
		u.clickNav(card("Smoke Edited") + `.querySelector(".monitor-detail-link")`)
		u.waitFor(`document.querySelector("h1").textContent === "Smoke Edited" && !!document.querySelector(".monitor-detail .status-pill.status-DOWN") && !!document.querySelector(".incident-cause")`)
		detail = u.path()
	})

	u.step(t, "menu survives a live update that is in flight", func() {
		u.open("/smoke/")
		u.expand("Smoke Edited")
		// A live snapshot can take a while (a large board, a slow link, the full resync after a
		// reconnect). A menu the user opens while it is in flight must not be closed by the update
		// it carries. Delay the response, so the click below lands in that window like it does on a
		// slow connection.
		u.wait("live snapshot delay", `(() => {
			if (window.e2eRealFetch) return "";
			window.e2eRealFetch = window.fetch;
			window.fetch = (input, init) => {
				const target = String(typeof input === "string" ? input : (input && input.url) || "");
				if (!target.includes("/live/snapshot")) return window.e2eRealFetch(input, init);
				return new Promise((resolve) => setTimeout(() => resolve(window.e2eRealFetch(input, init)), 700));
			};
			return "";
		})()`)
		eval[string](u, `document.dispatchEvent(new CustomEvent("goup:refresh-board")), ""`)
		eval[string](u, `(() => {
			const card = `+card("Smoke Edited")+`;
			card.querySelector(".action-menu-trigger").click();
			window.e2eMenu = { opened: card.querySelector(".action-menu").open, after: null };
			document.addEventListener("goup:board-updated", () => {
				const next = `+card("Smoke Edited")+`?.querySelector(".action-menu");
				window.e2eMenu.after = next ? next.open : "missing";
			}, { once: true });
			return "";
		})()`)
		u.wait("menu after the live update", `window.e2eMenu && window.e2eMenu.after !== null ? "" : "no board update yet"`)
		state := eval[string](u, `JSON.stringify(window.e2eMenu)`)
		kept := eval[bool](u, `window.e2eMenu.opened === true && window.e2eMenu.after === true`)
		eval[bool](u, `(() => { window.fetch = window.e2eRealFetch; delete window.e2eRealFetch; return true; })()`)
		if !kept {
			u.t.Fatalf("the action menu did not survive a live update that was in flight: %s", state)
		}
	})

	u.step(t, "whole board wins over pending groups", func() {
		u.open("/smoke/")
		evalAsync[bool](u, `(async () => {
			const { S } = await import("/static/dashboard/state.js");
			window.e2eLiveState = S;
			return true;
		})()`)
		u.click(`document.getElementById("open-create-monitor")`)
		u.waitFor(`document.getElementById("monitor-modal").open`)

		down.Store(false)
		status := evalAsync[int](u, `(async () => {
			const id = `+card("Smoke Edited")+`.dataset.monitorId;
			const response = await fetch("/smoke/monitors/check-now", {
				method: "POST",
				headers: { "Content-Type": "application/x-www-form-urlencoded" },
				body: new URLSearchParams({ id })
			});
			return response.status;
		})()`)
		if status != http.StatusOK {
			u.t.Fatalf("check-now status = %d", status)
		}
		u.waitFor(`window.e2eLiveState.livePendingBoardGroups.has("Web, Production")`)

		eval[bool](u, `(() => {
			window.e2eWholeBoardMessage = false;
			window.e2eLiveState.liveSocket.addEventListener("message", (event) => {
				const payload = JSON.parse(event.data);
				if (payload.type === "refresh" && payload.parts?.includes("board") && !payload.board_groups?.length) {
					window.e2eWholeBoardMessage = true;
				}
			});
			return true;
		})()`)
		status = evalAsync[int](u, `(async () => {
			const response = await fetch("/smoke/monitors/import/confirm", {
				method: "POST",
				headers: { "Content-Type": "application/x-www-form-urlencoded" },
				body: new URLSearchParams({
					count: "1", name_0: "Live Added", group_0: "Live Added", kind_0: "heartbeat",
					target_0: "heartbeat", interval_seconds_0: "86400", timeout_seconds_0: "600",
					enabled_0: "on", tls_mode_0: "none", cert_warning_days_0: "21", executor_kind_0: "local"
				})
			});
			return response.status;
		})()`)
		if status != http.StatusOK {
			u.t.Fatalf("add monitor status = %d", status)
		}
		u.waitFor(`window.e2eWholeBoardMessage`)

		eval[bool](u, `(() => {
			window.e2eRealFetch = window.fetch;
			window.e2eSnapshotURLs = [];
			window.fetch = (input, init) => {
				const target = String(typeof input === "string" ? input : (input && input.url) || "");
				if (!target.includes("/live/snapshot")) return window.e2eRealFetch(input, init);
				window.e2eSnapshotURLs.push(target);
				if (window.e2eSnapshotURLs.length === 1) {
					return new Promise((_, reject) => setTimeout(() => reject(new Error("e2e snapshot failure")), 8000));
				}
				return window.e2eRealFetch(input, init);
			};
			window.e2eGroupMessage = false;
			window.e2eLiveState.liveSocket.addEventListener("message", (event) => {
				const payload = JSON.parse(event.data);
				if (payload.type === "refresh" && payload.board_groups?.includes("Web, Production")) {
					window.e2eGroupMessage = true;
				}
			});
			return true;
		})()`)
		u.key(kb.Escape)
		u.waitFor(`!document.getElementById("monitor-modal").open`)
		u.waitFor(`window.e2eSnapshotURLs.length > 0`)
		firstURL, err := url.Parse(eval[string](u, `window.e2eSnapshotURLs[0]`))
		if err != nil {
			u.t.Fatal(err)
		}
		if firstURL.Query().Has("board_groups") {
			u.t.Fatalf("whole-board request was narrowed to groups: %s", firstURL)
		}

		down.Store(true)
		status = evalAsync[int](u, `(async () => {
			const id = `+card("Smoke Edited")+`.dataset.monitorId;
			const response = await fetch("/smoke/monitors/check-now", {
				method: "POST",
				headers: { "Content-Type": "application/x-www-form-urlencoded" },
				body: new URLSearchParams({ id })
			});
			return response.status;
		})()`)
		if status != http.StatusOK {
			u.t.Fatalf("second check-now status = %d", status)
		}
		u.waitFor(`window.e2eGroupMessage`)
		u.waitFor(card("Live Added"))
		urls := eval[[]string](u, `window.e2eSnapshotURLs`)
		if len(urls) < 2 {
			u.t.Fatalf("failed whole-board request was not retried: %q", urls)
		}
		for _, raw := range urls[1:] {
			retryURL, err := url.Parse(raw)
			if err != nil {
				u.t.Fatal(err)
			}
			if retryURL.Query().Has("board_groups") {
				u.t.Fatalf("retry lost the pending whole-board request: %s", retryURL)
			}
		}
		eval[bool](u, `(() => { window.fetch = window.e2eRealFetch; delete window.e2eRealFetch; return true; })()`)
	})

	u.step(t, "heartbeat monitor", func() {
		u.open("/smoke/")
		u.click(`document.getElementById("open-create-monitor")`)
		u.click(`document.querySelector("#monitor-kind-rail input[value=heartbeat]").closest("label")`)
		u.fill("#monitor-name", "Smoke Job")
		u.fill("#monitor-group", "Web, Production")
		u.clickNav(`document.getElementById("monitor-submit")`)
		u.noError()
		ping := eval[string](u, `document.getElementById("heartbeat-url")?.value || ""`)
		if !strings.HasPrefix(ping, srv.base+"/hb/smoke/") {
			u.t.Fatalf("heartbeat URL = %q", ping)
		}
		u.open("/smoke/")
		resp, err := http.Get(ping)
		if err != nil {
			u.t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			u.t.Fatalf("heartbeat ping: %s", resp.Status)
		}
		u.waitStatus("Smoke Job", "UP") // arrives over the live connection, without a reload
	})

	u.step(t, "keyboard on the dashboard", func() {
		u.open("/smoke/")
		u.click(`document.getElementById("open-create-monitor")`)
		u.click(`document.querySelector("#monitor-kind-rail input[value=heartbeat]").closest("label")`)
		u.fill("#monitor-name", "Other Job")
		u.fill("#monitor-group", "Other")
		u.clickNav(`document.getElementById("monitor-submit")`)
		u.noError()
		u.checkDashboardKeys("Smoke Edited", "Smoke Job")
	})

	u.step(t, "language and theme", func() {
		headings := map[string]string{}
		for _, lang := range []string{"de", "en"} {
			u.open("/smoke/settings/profile")
			u.choose("#preferred_language", lang)
			// Enter uses the first submit button. It must save, not send a test message.
			if eval[bool](u, `document.querySelector('form[action$="settings/profile/save"] [type=submit]').hasAttribute("formaction")`) {
				u.t.Error("Enter in the profile does not save")
			}
			u.clickNav(`document.querySelector('form[action$="settings/profile/save"] button.button:not([formaction]):not(.button-small)')`)
			u.noError()
			u.waitFor(`document.documentElement.lang === "` + lang + `"`)
			heading := eval[string](u, `document.querySelector("label[for=preferred_language]").textContent`)
			headings[lang] = heading
		}
		// The parser drops a form nested in another one, which silently redirects its buttons.
		if action := eval[string](u, `document.querySelector("#matrix-channel-card .button-danger").form.action`); !strings.HasSuffix(action, "/settings/profile/notifiers/delete") {
			u.t.Errorf("the button that removes the Matrix channel submits to %s", action)
		}
		if headings["de"] == headings["en"] {
			u.t.Errorf("both languages show %q", headings["de"])
		}

		colors := map[string]string{}
		for _, theme := range []string{"dark", "light"} {
			u.choose("#theme_preference", theme)
			u.reload() // the choice is stored
			u.waitFor(`document.documentElement.dataset.theme === "` + theme + `"`)
			color := eval[string](u, `getComputedStyle(document.body).color`)
			colors[theme] = color
		}
		if colors["dark"] == colors["light"] {
			u.t.Errorf("both themes use the text color %s", colors["dark"])
		}
	})

	u.step(t, "public status page", func() {
		u.open("/smoke/settings/status-page")
		form := `document.querySelector('form[action$="settings/status-page/save"]')`
		u.click(form + `.elements.enabled`)
		u.click(form + `.querySelector("input[type=checkbox][name^=monitor_]")`)
		u.fill("input[name=title]", "Smoke Status")
		u.fill("input[name=brand_color]", "#2563eb")
		u.fill("textarea[name=custom_css]", ".status-page h1 { letter-spacing: 7px; }")
		u.clickNav(form + `.querySelector("button[type=submit]")`)
		u.noError()

		u.open("/smoke/status")
		u.waitFor(`document.querySelector("h1").textContent === "Smoke Status" && document.querySelectorAll(".status-item").length === 1`)
		spacing := eval[string](u, `getComputedStyle(document.querySelector("h1")).letterSpacing`)
		if spacing != "7px" {
			u.t.Errorf("the custom CSS has no effect: letter-spacing is %s", spacing)
		}
	})

	u.step(t, "all pages at 390 and 1280 px", func() {
		u.open("/smoke/settings/profile")
		pages := append(u.links(".settings-nav"),
			"/smoke/", detail, "/smoke/status", "/offline", "/smoke/state-events", "/smoke/notification-events", "/smoke/monitors/import")
		slices.Sort(pages)
		u.checkWidths(slices.Compact(pages)...)
		u.open("/smoke/settings/profile") // still 1280 px wide; Tab reaches every kind of field here
		u.checkFocus(80, false)
		u.checkFocus(80, true)
		u.open("/smoke/monitors/import")
		u.fill("#import-paste", `{"version":1,"monitors":[{"name":"Imported","kind":"https","target":"https://example.com","interval_seconds":60,"timeout_seconds":10}]}`)
		u.clickNav(submit) // the preview is a table of fields; opening it checks their names
		u.checkContrast()
		u.wait("service worker", `navigator.serviceWorker.controller ? "" : "no active service worker"`)
	})

	u.step(t, "import 500 edited monitors", func() {
		records := make([]map[string]any, 500)
		for i := range records {
			records[i] = map[string]any{
				"name": fmt.Sprintf("Imported %03d", i), "group": "Bulk Import", "kind": "https",
				"target": fmt.Sprintf("http://127.0.0.1:1/%d", i), "interval_seconds": 60, "timeout_seconds": 10,
				"enabled": i == 0 || i == 499, "tls_mode": "none", "expected_status_code": 200, "expected_text": "ok",
				"http_method": "POST", "request_headers": "X-Test: value", "request_body": `{"ok":true}`,
				"json_path": "$.status", "json_path_expected": "ok", "check_mode": "http",
				"prom_query": "", "prom_expected_value": "", "prom_comparison": "", "grpc_service": "",
				"notify_on_recovery": true, "retry_count": 2, "retry_interval_seconds": 30,
				"confirm_after": 1, "remind_every_minutes": 60, "cert_warning_days": 21,
				"executor_kind": "local", "executor_ref": "",
			}
		}
		raw, err := json.Marshal(map[string]any{"version": 1, "monitors": records})
		if err != nil {
			u.t.Fatal(err)
		}
		u.open("/smoke/monitors/import")
		u.fill("#import-paste", string(raw))
		u.clickNav(submit)
		u.fill("input[name=name_0]", "Imported 000 edited")
		u.fill("input[name=group_0]", "Bulk Edited")
		u.fill("input[name=target_0]", "http://127.0.0.1:1/edited")
		u.fill("input[name=interval_seconds_0]", "120")
		u.fill("input[name=timeout_seconds_0]", "20")
		u.fill("input[name=name_499]", "Imported 499 edited")
		u.clickNav(`document.querySelector('form[action$="monitors/import/confirm"] button[type=submit]')`)
		u.waitFor(`document.querySelector(".notice.success")?.textContent.includes("500 monitor(s) imported")`)
		u.waitFor(card("Imported 000 edited") + ` && ` + card("Imported 499 edited"))
		detailURL := eval[string](u, card("Imported 000 edited")+`.querySelector(".monitor-detail-link").href`)
		u.open(detailURL)
		u.waitFor(`document.body.innerText.includes("Bulk Edited") && document.body.innerText.includes("http://127.0.0.1:1/edited")`)
	})

	// The browser only sees status codes; errors the server swallows are in its log.
	for line := range strings.Lines(srv.log()) {
		// The check-now step deliberately drives a DOWN transition; manual checks
		// now announce like scheduled ones, and the smoke tenant has no SMTP
		// server, so the email notification attempt fails. That is the test
		// environment, not a server bug.
		if strings.Contains(line, "smtp host/from not configured") {
			continue
		}
		if strings.Contains(line, "level=ERROR") || strings.Contains(line, "panic") {
			t.Errorf("server log: %s", line)
		}
	}
}

// ── Dashboard helpers ────────────────────────────────────────────────

// card is a JS expression for the monitor card with this name.
func card(name string) string {
	return fmt.Sprintf(`Array.from(document.querySelectorAll(".monitor-card")).find((c) => c.querySelector(".monitor-detail-link").textContent === %q)`, name)
}

// expand opens the group that holds the monitor.
func (u *ui) expand(name string) {
	u.t.Helper()
	u.waitFor(`!!` + card(name))
	open := eval[bool](u, card(name)+`.closest(".service-cluster").querySelector(".service-toggle").open`)
	if !open {
		// The trend button covers the middle of the summary, so click its title.
		u.click(card(name) + `?.closest(".service-cluster").querySelector(".service-toggle .service-title")`)
	}
}

func (u *ui) menu(name, item string) {
	u.t.Helper()
	u.expand(name)
	// An action leaves the menu open, and a live update can redraw it: open it only if needed.
	u.wait("menu of "+name, `(() => {
		const menu = `+card(name)+`?.querySelector(".action-menu");
		if (!menu) return "no menu";
		if (!menu.open) menu.querySelector(".action-menu-trigger").click();
		return menu.open ? "" : "closed";
	})()`)
	u.click(card(name) + `?.querySelector(` + "`" + item + "`" + `)`)
}

func (u *ui) checkNow(name string) {
	u.t.Helper()
	u.expand(name)
	u.click(card(name) + `?.querySelector(".monitor-cycle-trigger")`)
}

func (u *ui) waitStatus(name, status string) {
	u.t.Helper()
	u.wait(name+" is "+status, `(`+card(name)+`)?.dataset.status === "status-`+status+`" ? "" : "status is " + (`+card(name)+`)?.dataset.status`)
}

func (u *ui) reload() {
	u.t.Helper()
	u.open(u.path())
}

func (u *ui) has(selector string) bool {
	u.t.Helper()
	found := eval[bool](u, fmt.Sprintf(`!!document.querySelector(%q)`, selector))
	return found
}

func (u *ui) noError() {
	u.t.Helper()
	text := eval[string](u, `document.querySelector(".notice.error")?.textContent || ""`)
	if text != "" {
		u.t.Fatalf("%s shows an error: %s", u.path(), text)
	}
}

// totp computes the current RFC 6238 code. The server accepts the neighbouring windows as well.
func totp(t *testing.T, secret string) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatalf("TOTP secret: %v", err)
	}
	mac := hmac.New(sha1.New, key)
	_ = binary.Write(mac, binary.BigEndian, time.Now().Unix()/30)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[offset:])&0x7fffffff)%1_000_000)
}
