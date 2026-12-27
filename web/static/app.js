(() => {
  const scrollKey = `goup:scroll:${window.location.pathname}`;

  window.addEventListener('beforeunload', () => {
    try {
      sessionStorage.setItem(scrollKey, String(window.scrollY || 0));
    } catch (_) {
    }
  });

  // Registered right away, not on DOMContentLoaded: page scripts add submit handlers that send the
  // form with fetch, and they must run after this one to see a declined confirm as defaultPrevented.
  document.addEventListener('submit', (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) {
      return;
    }
    const message = form.dataset.confirm;
    if (!message) {
      return;
    }
    if (!window.confirm(message)) {
      event.preventDefault();
    }
  });

  window.addEventListener('DOMContentLoaded', () => {
    const languageTag = ((document.documentElement && document.documentElement.lang) || (navigator.languages && navigator.languages[0]) || navigator.language || 'en').toLowerCase();
    const durationUnits = (() => {
      if (languageTag.startsWith('de')) {
        return { day: 'T', hour: 'Std.', minute: 'Min.', second: 'Sek.' };
      }
      if (languageTag.startsWith('fr')) {
        return { day: 'j', hour: 'h', minute: 'min', second: 's' };
      }
      if (languageTag.startsWith('es')) {
        return { day: 'd', hour: 'h', minute: 'min', second: 's' };
      }
      return { day: 'd', hour: 'h', minute: 'min.', second: 'sec.' };
    })();

    const formatDurationCompact = (totalSeconds) => {
      const safeSeconds = Math.max(0, Math.floor(Number(totalSeconds) || 0));
      if (safeSeconds < 60) {
        return `${safeSeconds} ${durationUnits.second}`;
      }

      const minutes = Math.floor(safeSeconds / 60);
      const seconds = safeSeconds % 60;
      if (safeSeconds < 3600) {
        if (seconds > 0) {
          return `${minutes} ${durationUnits.minute} ${seconds} ${durationUnits.second}`;
        }
        return `${minutes} ${durationUnits.minute}`;
      }

      const hours = Math.floor(minutes / 60);
      const remMinutes = minutes % 60;
      if (safeSeconds < 86400) {
        if (remMinutes > 0) {
          return `${hours} ${durationUnits.hour} ${remMinutes} ${durationUnits.minute}`;
        }
        return `${hours} ${durationUnits.hour}`;
      }

      const days = Math.floor(hours / 24);
      const remHours = hours % 24;
      if (remMinutes > 0) {
        return `${days} ${durationUnits.day} ${remHours} ${durationUnits.hour} ${remMinutes} ${durationUnits.minute}`;
      }
      if (remHours > 0) {
        return `${days} ${durationUnits.day} ${remHours} ${durationUnits.hour}`;
      }
      return `${days} ${durationUnits.day}`;
    };

    const updateRelativeAgeLabels = () => {
      document.querySelectorAll('.js-relative-age[data-utc]').forEach((element) => {
        const raw = element.getAttribute('data-utc');
        if (!raw) {
          return;
        }
        const date = new Date(raw);
        if (Number.isNaN(date.getTime())) {
          return;
        }
        const elapsedSeconds = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000));
        element.textContent = formatDurationCompact(elapsedSeconds);
        element.setAttribute('title', date.toLocaleString());
      });
    };

    try {
      const currentURL = new URL(window.location.href);
      let changed = false;
      if (currentURL.searchParams.has('error')) {
        currentURL.searchParams.delete('error');
        changed = true;
      }
      if (currentURL.searchParams.has('notice')) {
        currentURL.searchParams.delete('notice');
        changed = true;
      }
      if (changed) {
        let next = currentURL.pathname;
        const qs = currentURL.searchParams.toString();
        if (qs) {
          next += `?${qs}`;
        }
        if (currentURL.hash) {
          next += currentURL.hash;
        }
        history.replaceState({}, '', next);
      }
    } catch (_) {
    }

    try {
      if (!window.location.hash) {
        const y = Number.parseInt(sessionStorage.getItem(scrollKey) || '0', 10);
        if (!Number.isNaN(y) && y > 0) {
          window.scrollTo({ top: y, behavior: 'auto' });
        }
      }
    } catch (_) {
    }

    document.querySelectorAll('.js-local-datetime[data-utc]').forEach((element) => {
      const raw = element.getAttribute('data-utc');
      if (!raw) {
        return;
      }
      const date = new Date(raw);
      if (Number.isNaN(date.getTime())) {
        return;
      }
      element.textContent = date.toLocaleString();
      element.setAttribute('title', raw);
    });

    updateRelativeAgeLabels();
    window.setInterval(updateRelativeAgeLabels, 30000);

    const sheetQuery = window.matchMedia('(max-width: 1024px)');
    const compactNavQuery = window.matchMedia('(max-width: 768px)');
    const hamburger = document.getElementById('topbar-hamburger');
    const collapsible = document.getElementById('topbar-collapsible');
    const backdrop = document.getElementById('topbar-sheet-backdrop');
    const sheetClose = document.getElementById('topbar-sheet-close');
    if (hamburger && collapsible) {
      const menuOpenLabel = String(hamburger.getAttribute('data-menu-open-label') || hamburger.getAttribute('aria-label') || 'Open menu');
      const menuCloseLabel = String(hamburger.getAttribute('data-menu-close-label') || 'Close menu');
      let returnFocus = null;
      const sheetIsOpen = () => collapsible.classList.contains('is-open');
      const focusableItems = () => Array.from(collapsible.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])'))
        .filter((element) => element.getClientRects().length > 0 && !element.closest('[hidden]'));
      const openMenu = () => {
        if (!sheetQuery.matches) {
          return;
        }
        returnFocus = document.activeElement;
        collapsible.classList.add('is-open');
        collapsible.inert = false;
        collapsible.setAttribute('aria-hidden', 'false');
        collapsible.setAttribute('role', 'dialog');
        collapsible.setAttribute('aria-modal', 'true');
        collapsible.setAttribute('aria-labelledby', 'topbar-sheet-title');
        hamburger.setAttribute('aria-expanded', 'true');
        hamburger.setAttribute('aria-label', menuCloseLabel);
        if (backdrop) {
          backdrop.hidden = false;
        }
        document.body.classList.add('mobile-sheet-open');
        if (sheetClose) {
          requestAnimationFrame(() => {
            if (sheetIsOpen()) {
              sheetClose.focus();
            }
          });
        }
      };
      const closeMenu = (restoreFocus = true) => {
        collapsible.classList.remove('is-open');
        hamburger.setAttribute('aria-expanded', 'false');
        hamburger.setAttribute('aria-label', menuOpenLabel);
        document.body.classList.remove('mobile-sheet-open');
        if (backdrop) {
          backdrop.hidden = true;
        }
        collapsible.removeAttribute('role');
        collapsible.removeAttribute('aria-modal');
        collapsible.removeAttribute('aria-labelledby');
        if (sheetQuery.matches) {
          collapsible.setAttribute('aria-hidden', 'true');
          collapsible.inert = true;
        } else {
          collapsible.removeAttribute('aria-hidden');
          collapsible.inert = false;
        }
        if (restoreFocus && returnFocus instanceof HTMLElement && returnFocus.getClientRects().length > 0) {
          returnFocus.focus();
        }
      };
      const movableNavs = Array.from(document.querySelectorAll('.admin-console-nav, .settings-nav')).map((nav) => ({
        nav,
        parent: nav.parentNode,
        next: nav.nextSibling
      }));
      const syncNavPlacement = () => {
        if (sheetIsOpen()) {
          closeMenu(false);
        }
        movableNavs.forEach(({ nav, parent, next }) => {
          if (compactNavQuery.matches) {
            const anchor = collapsible.querySelector('.topbar-nav');
            collapsible.insertBefore(nav, anchor);
            nav.classList.add('is-sheet-nav');
          } else if (nav.classList.contains('is-sheet-nav')) {
            parent.insertBefore(nav, next && next.parentNode === parent ? next : null);
            nav.classList.remove('is-sheet-nav');
          }
        });
      };
      const syncSheetMode = () => {
        if (sheetQuery.matches) {
          if (!sheetIsOpen()) {
            collapsible.setAttribute('aria-hidden', 'true');
            collapsible.inert = true;
          }
        } else {
          closeMenu(false);
        }
      };
      hamburger.addEventListener('click', (event) => {
        event.stopPropagation();
        if (sheetIsOpen()) {
          closeMenu();
        } else {
          openMenu();
        }
      });
      sheetClose?.addEventListener('click', () => closeMenu());
      backdrop?.addEventListener('click', () => closeMenu());
      collapsible.addEventListener('click', (event) => {
        if (sheetQuery.matches && event.target instanceof Element && event.target.closest('a[href]')) {
          closeMenu(false);
        }
      });
      document.addEventListener('click', (event) => {
        if (sheetIsOpen() && event.target instanceof Element && !collapsible.contains(event.target) && !hamburger.contains(event.target)) {
          closeMenu();
        }
      });
      document.addEventListener('keydown', (event) => {
        if (!sheetIsOpen()) {
          return;
        }
        if (event.key === 'Escape') {
          event.preventDefault();
          closeMenu();
          return;
        }
        if (event.key !== 'Tab') {
          return;
        }
        const items = focusableItems();
        if (items.length === 0) {
          event.preventDefault();
          return;
        }
        const first = items[0];
        const last = items[items.length - 1];
        if (event.shiftKey && document.activeElement === first) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && document.activeElement === last) {
          event.preventDefault();
          first.focus();
        }
      });
      sheetQuery.addEventListener('change', syncSheetMode);
      compactNavQuery.addEventListener('change', syncNavPlacement);
      syncNavPlacement();
      syncSheetMode();
    }
  });

  // ── PWA: service worker registration ───────────────────────────────
  // Only on secure contexts (HTTPS or localhost); scope "/" is allowed by the
  // Service-Worker-Allowed header of /sw.js.
  if ('serviceWorker' in navigator && window.isSecureContext) {
    window.addEventListener('load', () => {
      navigator.serviceWorker.register('/sw.js', { scope: '/' }).catch(() => {
      });
    });
  }

  // ── Refresh / reload buttons ───────────────────────────────────────
  // A page (e.g. the dashboard) can handle the refresh itself by listening for
  // "goup:refresh" and calling preventDefault(); otherwise the page reloads.
  document.addEventListener('click', (event) => {
    const target = event.target;
    if (!(target instanceof Element)) {
      return;
    }
    const trigger = target.closest('[data-action="refresh"], [data-action="reload"]');
    if (!trigger) {
      return;
    }
    event.preventDefault();
    if (trigger.getAttribute('data-action') === 'refresh') {
      const refreshEvent = new CustomEvent('goup:refresh', { cancelable: true });
      if (!window.dispatchEvent(refreshEvent)) {
        return;
      }
    }
    window.location.reload();
  });

  // ── Action menus ───────────────────────────────────────────────────
  // <details class="action-menu"> closes with Escape like the popover menus do. Both kinds also
  // close when the Tab key leaves them, or they would cover the control that has the focus.
  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') {
      return;
    }
    document.querySelectorAll('details.action-menu[open]').forEach((menu) => {
      if (menu.contains(document.activeElement)) {
        menu.querySelector('summary').focus();
      }
      menu.open = false;
    });
  });
  document.addEventListener('focusout', (event) => {
    const menu = event.target instanceof Element && event.target.closest('details.action-menu[open], .action-menu-list:popover-open');
    const next = event.relatedTarget;
    // A dialog opened from the menu gives the focus back to its menu item.
    if (!menu || !(next instanceof Element) || menu.contains(next) || next.closest('dialog')) {
      return;
    }
    if (menu instanceof HTMLDetailsElement) {
      menu.open = false;
    } else {
      menu.hidePopover();
    }
  });

  // ── Dialogs ────────────────────────────────────────────────────────
  // <button data-dialog-open="<dialog id>">; closing is native (method="dialog", Escape).
  document.addEventListener('click', (event) => {
    const trigger = event.target instanceof Element && event.target.closest('[data-dialog-open]');
    if (trigger) {
      const dialog = document.getElementById(trigger.dataset.dialogOpen);
      if (!(dialog instanceof HTMLDialogElement) || dialog.open) {
        return;
      }
      const popover = trigger.closest('[popover]');
      const returnFocus = popover instanceof HTMLElement
        ? Array.from(document.querySelectorAll('[popovertarget]')).find((element) => element.getAttribute('popovertarget') === popover.id) || trigger
        : trigger;
      if (popover instanceof HTMLElement && typeof popover.hidePopover === 'function') {
        popover.hidePopover();
      }
      dialog.addEventListener('close', () => {
        if (returnFocus instanceof HTMLElement && returnFocus.getClientRects().length > 0) {
          returnFocus.focus();
        }
      }, { once: true });
      dialog.showModal();
    }
  });

  // ── Copy-to-clipboard buttons ──────────────────────────────────────
  // <button data-action="copy" data-copy-target="<input id>" data-copied-label="...">
  document.addEventListener('click', (event) => {
    const target = event.target;
    if (!(target instanceof Element)) {
      return;
    }
    const trigger = target.closest('[data-action="copy"]');
    if (!trigger) {
      return;
    }
    const source = document.getElementById(trigger.getAttribute('data-copy-target') || '');
    if (!(source instanceof HTMLInputElement)) {
      return;
    }
    event.preventDefault();
    const original = Array.from(trigger.childNodes);
    const done = () => {
      const copiedLabel = trigger.getAttribute('data-copied-label');
      if (copiedLabel) {
        trigger.textContent = copiedLabel;
        window.setTimeout(() => { trigger.replaceChildren(...original); }, 2000);
      }
    };
    source.select();
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(source.value).then(done, () => {});
    } else if (document.execCommand && document.execCommand('copy')) {
      done();
    }
  });
})();
