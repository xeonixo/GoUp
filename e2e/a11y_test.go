package e2e

import (
	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/chromedp/kb"
)

// contrastJS defines color helpers. They work on the rendered styles: translucent colors are laid
// over the backgrounds of the ancestors, like the browser does.
const contrastJS = `
	const still = new CSSStyleSheet(); // or a color would be read halfway through its transition
	still.replaceSync("*, *::before, *::after { transition: none !important; animation: none !important; }");
	document.adoptedStyleSheets = [still];
	const canvas = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
	const rgba = (text) => {
		if (!/^(rgb|color\(srgb )/.test(text)) { // oklch() and friends: let the browser convert them
			canvas.clearRect(0, 0, 1, 1);
			canvas.fillStyle = text;
			canvas.fillRect(0, 0, 1, 1);
			const [r, g, b, a] = canvas.getImageData(0, 0, 1, 1).data;
			return [r, g, b, a / 255];
		}
		const n = (text.match(/[\d.]+(e-?\d+)?/g) || [0, 0, 0, 0]).map(Number);
		const scale = text.startsWith("color(") ? 255 : 1;
		return [n[0] * scale, n[1] * scale, n[2] * scale, n[3] ?? 1];
	};
	const over = (top, under) => [0, 1, 2].map((i) => top[i] * top[3] + under[i] * (1 - top[3])).concat(1);
	const backdrop = (el) => {
		const layers = [];
		for (let at = el; at; at = at.parentElement) {
			const color = rgba(getComputedStyle(at).backgroundColor);
			if (color[3]) layers.push(color);
			if (color[3] === 1) break;
		}
		return layers.reverse().reduce((under, top) => over(top, under), [255, 255, 255, 1]);
	};
	const luminance = (c) => {
		const [r, g, b] = c.map((v) => (v /= 255) <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
		return 0.2126 * r + 0.7152 * g + 0.0722 * b;
	};
	// ratio of a CSS color drawn on top of an opaque one
	const ratio = (color, under, opacity = 1) => {
		const top = rgba(color);
		top[3] *= opacity;
		const [hi, lo] = [luminance(over(top, under)), luminance(under)].sort((a, b) => b - a);
		return (hi + 0.05) / (lo + 0.05);
	};
	const show = (el) => el.cloneNode(false).outerHTML.replace(/ (d|data-[\w-]+)="[^"]*"/g, "").slice(0, 140);
`

// checkContrast measures text, field borders, icons of controls and status shapes in both themes.
// Every :hover style counts as active in a second pass, so hover states are covered as well.
func (u *ui) checkContrast() {
	u.t.Helper()
	bad := eval[[]string](u, `(() => {`+contrastJS+`
		const root = document.documentElement;
		const hovers = [];
		const collect = (rules) => { for (const rule of rules) {
			if (rule.selectorText?.includes(":hover")) hovers.push([rule, rule.selectorText]);
			if (rule.cssRules) collect(rule.cssRules);
		} };
		for (const sheet of document.styleSheets) collect(sheet.cssRules);
		const seen = (el) => el.checkVisibility({ opacityProperty: true, visibilityProperty: true });
		const opacity = (el) => { let o = 1; for (; el; el = el.parentElement) o *= getComputedStyle(el).opacity; return o; };
		const inactive = ":disabled, [aria-disabled=true], :disabled *, .sr-only, .sr-only *, .skip-link";
		const bad = new Map();
		const report = (el, what, got, want, where) => {
			if (got < want) bad.set(where + what + show(el), where + ": " + what + " " + got.toFixed(2) + " < " + want + ": " + show(el));
		};
		const check = (where) => {
			const texts = new Set();
			const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
			while (walker.nextNode()) if (walker.currentNode.data.trim()) texts.add(walker.currentNode.parentElement);
			for (const el of texts) {
				const r = el.getBoundingClientRect();
				if (r.width < 2 || r.height < 2 || !seen(el) || el.matches(inactive) || el.matches("option, script, style")) continue;
				const css = getComputedStyle(el);
				const size = parseFloat(css.fontSize);
				const large = size >= 24 || (size >= 18.66 && css.fontWeight >= 700);
				report(el, "text", ratio(css.color, backdrop(el), opacity(el)), large ? 3 : 4.5, where);
			}
			for (const el of document.querySelectorAll("input, select, textarea")) {
				if (!seen(el) || el.matches(inactive) || !el.getClientRects().length) continue;
				const css = getComputedStyle(el);
				if (el.placeholder) report(el, "placeholder", ratio(getComputedStyle(el, "::placeholder").color, backdrop(el)), 4.5, where);
				if (el.matches("select, textarea, input:not([type=checkbox], [type=radio], [type=file], [type=color], [readonly])")) {
					report(el, "text", ratio(css.color, backdrop(el)), 4.5, where);
					const outside = backdrop(el.parentElement);
					// The nearest box with a visible border may be a wrapper, as in the search field.
					report(el, "border", Math.max(...[el, el.parentElement].map((e) => {
						const c = getComputedStyle(e);
						return parseFloat(c.borderBottomWidth) ? ratio(c.borderBottomColor, backdrop(e.parentElement)) : 1;
					})), 3, where);
				}
			}
			for (const el of document.querySelectorAll(":is(button, a, summary) svg")) {
				if (seen(el) && el.getClientRects().length && !el.matches(inactive)) report(el.closest("button, a, summary"), "icon", ratio(getComputedStyle(el).stroke, backdrop(el), opacity(el)), 3, where);
			}
			for (const el of document.querySelectorAll(".status-pill, .history-status-badge")) {
				if (!seen(el) || !el.getClientRects().length) continue;
				report(el, "status shape", ratio(getComputedStyle(el).getPropertyValue("--dot").trim(), backdrop(el)), 3, where);
			}
			for (const el of document.querySelectorAll(".trend-up, .trend-down, .trend-degraded, .attention-status-dot, .live-connection-dot")) {
				if (seen(el) && el.getClientRects().length) report(el, "status color", ratio(getComputedStyle(el).backgroundColor, backdrop(el.parentElement), opacity(el)), 3, where);
			}
		};
		const theme = root.getAttribute("data-theme");
		for (const name of ["dark", "light"]) {
			root.setAttribute("data-theme", name);
			check(name);
			for (const [rule, text] of hovers) rule.selectorText = text.replaceAll(":hover", ":not(.e2e)");
			check(name + " hover");
			for (const [rule, text] of hovers) rule.selectorText = text;
		}
		theme ? root.setAttribute("data-theme", theme) : root.removeAttribute("data-theme");
		return [...bad.values()];
	})()`)
	for _, item := range bad {
		u.t.Errorf("%s: %s", u.path(), item)
	}
}

// checkFocus walks through the page with the Tab key: every stop has to be on screen and show an
// outline that stands out from its surroundings.
func (u *ui) checkFocus(maxStops int, back bool) {
	u.t.Helper()
	eval[string](u, `document.activeElement.blur(), getSelection().removeAllRanges(), window.e2eStops = new Set(), window.e2eLast = null, ""`)
	for range maxStops {
		u.tab(back)
		got := eval[string](u, `(() => {`+contrastJS+`
			const el = document.activeElement;
			if (el === window.e2eLast) return ""; // date fields have several stops of their own
			window.e2eLast = el;
			if (el === document.body || window.e2eStops.has(el)) return "end";
			window.e2eStops.add(el);
			// The outline can sit on a wrapper: a label around a hidden radio, the search box.
			for (let at = el, i = 0; at && i < 3; at = at.parentElement, i++) {
				const css = getComputedStyle(at);
				if (css.outlineStyle === "none" || !parseFloat(css.outlineWidth)) continue;
				const root = document.documentElement;
				const theme = root.getAttribute("data-theme");
				for (const name of ["dark", "light"]) {
					root.setAttribute("data-theme", name);
					const got = ratio(css.outlineColor, backdrop(at.parentElement));
					theme ? root.setAttribute("data-theme", theme) : root.removeAttribute("data-theme");
					if (got < 3) return name + " focus ring contrast " + got.toFixed(2) + ": " + show(el);
				}
				const r = at.getBoundingClientRect();
				let hit;
				for (const x of [0.02, 0.25, 0.5, 0.75, 0.98]) for (const y of [0.1, 0.5, 0.9]) {
					hit = document.elementFromPoint(r.x + r.width * x, r.y + r.height * y) || hit;
					if (hit && (at.contains(hit) || hit.matches("label") && hit.contains(at))) return "";
				}
				return (hit ? "focus hidden behind " + show(hit) : "focus outside the screen") + ": " + show(el);
			}
			if (el.matches("[type^=date]")) return ""; // the ring is on the inner button
			return "no focus ring: " + show(el);
		})()`)
		if got == "end" {
			return
		}
		if got != "" {
			u.t.Errorf("%s: %s", u.path(), got)
		}
	}
}

func (u *ui) tab(back bool) {
	u.t.Helper()
	params := input.DispatchKeyEventParams{Type: input.DispatchKeyEventTypeRawKeyDown, Key: "Tab", Code: "Tab", WindowsVirtualKeyCode: 9}
	if back {
		params.Modifiers = 8 // Shift
	}
	command(u, input.DispatchKeyEvent, params)
	params.Type = input.DispatchKeyEventTypeKeyUp
	command(u, input.DispatchKeyEvent, params)
}

// checkMenuKeys opens a menu with the keyboard. Escape closes it and gives the focus back, and
// leaving it with Tab closes it as well.
func (u *ui) checkMenuKeys(trigger, isOpen string) {
	u.t.Helper()
	open := func() {
		u.t.Helper()
		u.wait("focus "+trigger, `(`+trigger+`.focus({ focusVisible: true }), document.activeElement === `+trigger+` ? "" : "no focus")`)
		u.key(kb.Enter)
		u.waitFor(isOpen)
	}
	open()
	u.tab(false)
	u.key(kb.Escape)
	u.waitFor(`!(` + isOpen + `) && document.activeElement === ` + trigger)
	open()
	u.tab(true)
	u.waitFor(`!(` + isOpen + `)`)
}

// checkDashboardKeys uses the dashboard without a mouse. The group must hold both monitors.
func (u *ui) checkDashboardKeys(first, second string) {
	u.t.Helper()
	u.open("/smoke/")
	u.expand(first)

	u.tab(false)
	u.key(kb.Enter) // the skip link
	u.waitFor(`document.activeElement.id === "main-content"`)

	trigger := card(first) + `.querySelector(".action-menu-trigger")`
	u.checkMenuKeys(trigger, card(first)+`.querySelector(".action-menu").open`)

	// A live update replaces the card. The focus has to stay on the same control.
	check := card(first) + `.querySelector(".monitor-cycle-trigger")`
	eval[string](u, `(window.e2eCard = `+card(first)+`, `+check+`.focus(), "")`)
	u.key(kb.Enter)
	u.waitFor(`!window.e2eCard.isConnected && document.activeElement === ` + check)

	// The same after an action in the menu, whose button is disabled while it runs. "Mute" becomes
	// "unmute", so the focus moves to the trigger of the menu.
	eval[string](u, `(`+card(first)+`.querySelector(".action-menu").open = true, `+card(first)+`.querySelector("[value=mute_1h]").focus(), "")`)
	u.key(kb.Enter)
	u.waitFor(`!!` + card(first) + `.querySelector("[value=unmute]") && document.activeElement === ` + trigger)
	u.waitFor(`!!document.querySelector("[role=status] > .board-toast")`)
	u.key(kb.Escape)

	eval[string](u, `(`+card(first)+`.querySelector(".action-menu").open = true, "")`)
	u.checkContrast() // with an open menu
	u.key(kb.Escape)

	// Sorting groups works without dragging.
	group := `document.querySelector(".service-cluster")`
	name := eval[string](u, group+`.dataset.group`)
	eval[string](u, `(`+group+`.querySelector(".action-menu").open = true, `+group+`.querySelector(".group-move[data-direction=down]").focus(), "")`)
	u.key(kb.Enter)
	u.waitFor(group + `.dataset.group !== "` + name + `" && document.activeElement.closest(".service-cluster")?.dataset.group === "` + name + `"`)
	u.key(kb.Escape)

	u.click(`document.getElementById("bulk-toggle")`)
	u.click(card(second) + `.querySelector(".bulk-select")`) // really clickable, not covered
	u.waitFor(`document.getElementById("bulk-count").textContent.startsWith("1 ")`)
	u.checkFocus(80, false)
	u.checkFocus(80, true)
	u.click(`document.querySelector("#bulk-form [value=pause]")`)
	u.waitStatus(second, "PAUSED")
	u.click(`document.querySelector("#bulk-form [value=enable]")`)
	u.waitFor(card(second) + `?.dataset.status !== "status-PAUSED"`)
	u.click(`document.getElementById("bulk-toggle")`)
}
