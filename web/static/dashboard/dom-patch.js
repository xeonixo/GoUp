export const replaceSectionByID = (id, html) => {
  const current = document.getElementById(id);
  if (!current || typeof html !== 'string' || html.trim() === '') {
    return false;
  }
  if (current.outerHTML.trim() === html.trim()) {
    return false;
  }
  const wrapper = document.createElement('div');
  wrapper.innerHTML = html.trim();
  const next = wrapper.firstElementChild;
  if (!next) {
    return false;
  }
  if (current instanceof HTMLDetailsElement) {
    next.open = current.open;
  }
  // The filter fields of the event lists keep what the user entered.
  current.querySelectorAll('input[id], select[id]').forEach((field) => {
    const nextField = next.querySelector(`#${field.id}`);
    if (nextField) {
      nextField.value = field.value;
      nextField.checked = field.checked;
    }
  });
  current.replaceWith(next);
  return true;
};

// A live update replaces cards and sections as a whole, which drops the keyboard focus. Call this
// before the update and the returned function after it to put the focus back on the same control.
export const keepFocus = () => {
  const active = document.activeElement;
  const box = active?.closest('.monitor-card, .service-cluster, [id^="dashboard-live-"]');
  if (!box) {
    return () => {};
  }
  const cluster = `.service-cluster[data-group="${CSS.escape(box.dataset.group || '')}"]`;
  const selector = box.dataset.monitorId ? `.monitor-card[data-monitor-id="${CSS.escape(box.dataset.monitorId)}"]` : box.id ? `#${box.id}` : cluster;
  const name = (element) => element.id || element.getAttribute('aria-label') || element.textContent.trim();
  const activeName = name(active);
  const inMenu = Boolean(active.closest('.action-menu'));
  return () => {
    if (document.activeElement !== document.body) {
      return;
    }
    const next = document.querySelector(selector);
    const same = Array.from(next?.querySelectorAll('a[href], button, input, select, summary') || []).find((element) => name(element) === activeName);
    // "Pause" turned into "Enable", or the monitor is gone: stay as close as possible.
    const target = same || (inMenu && next?.querySelector('.action-menu-trigger')) || document.querySelector(`${cluster} summary`);
    target?.focus({ preventScroll: true });
  };
};

export const parseFragmentRoot = (html) => {
  if (typeof html !== 'string' || html.trim() === '') {
    return null;
  }
  const wrapper = document.createElement('div');
  wrapper.innerHTML = html.trim();
  return wrapper.firstElementChild;
};

export const applySafeGroupOptionsHTML = (target, html) => {
  if (!(target instanceof Element) || typeof html !== 'string') {
    return false;
  }
  const parser = new DOMParser();
  const parsed = parser.parseFromString(`<select>${html}</select>`, 'text/html');
  const select = parsed.querySelector('select');
  if (!(select instanceof HTMLSelectElement)) {
    return false;
  }

  const fragment = document.createDocumentFragment();
  Array.from(select.children).forEach((node) => {
    if (node instanceof HTMLOptGroupElement) {
      const nextGroup = document.createElement('optgroup');
      nextGroup.label = node.label || '';
      if (node.disabled) {
        nextGroup.disabled = true;
      }
      Array.from(node.children).forEach((child) => {
        if (!(child instanceof HTMLOptionElement)) {
          return;
        }
        const option = document.createElement('option');
        option.value = child.value || '';
        option.textContent = child.textContent || '';
        option.disabled = child.disabled;
        option.selected = child.selected;
        nextGroup.appendChild(option);
      });
      fragment.appendChild(nextGroup);
      return;
    }

    if (node instanceof HTMLOptionElement) {
      const option = document.createElement('option');
      option.value = node.value || '';
      option.textContent = node.textContent || '';
      option.disabled = node.disabled;
      option.selected = node.selected;
      fragment.appendChild(option);
    }
  });

  target.replaceChildren(fragment);
  return true;
};

export const patchMonitorGrid = (currentGrid, nextGrid) => {
  if (!(currentGrid instanceof Element) || !(nextGrid instanceof Element)) {
    return false;
  }

  let changed = false;
  const currentCards = Array.from(currentGrid.querySelectorAll(':scope > .monitor-card'));
  const nextCards = Array.from(nextGrid.querySelectorAll(':scope > .monitor-card'));
  const currentByID = new Map(currentCards.map((card) => [card.dataset.monitorId || '', card]));
  const nextIDs = new Set(nextCards.map((card) => card.dataset.monitorId || ''));

  currentCards.forEach((card) => {
    const id = card.dataset.monitorId || '';
    if (!nextIDs.has(id)) {
      card.remove();
      changed = true;
    }
  });

  nextCards.forEach((nextCard, index) => {
    const id = nextCard.dataset.monitorId || '';
    if (!id) {
      return;
    }
    const current = currentByID.get(id);
    if (!current) {
      const currentOrdered = Array.from(currentGrid.querySelectorAll(':scope > .monitor-card'));
      const reference = currentOrdered[index] || null;
      currentGrid.insertBefore(nextCard.cloneNode(true), reference);
      changed = true;
      return;
    }

    if (current.outerHTML !== nextCard.outerHTML) {
      current.replaceWith(nextCard.cloneNode(true));
      changed = true;
    }

    const orderedAfter = Array.from(currentGrid.querySelectorAll(':scope > .monitor-card'));
    const currentNode = orderedAfter.find((node) => (node.dataset.monitorId || '') === id);
    if (!currentNode) {
      return;
    }
    if (orderedAfter[index] !== currentNode) {
      currentGrid.insertBefore(currentNode, orderedAfter[index] || null);
      changed = true;
    }
  });

  return changed;
};
