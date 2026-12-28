(() => {
  window.addEventListener('DOMContentLoaded', () => {
    const form = document.getElementById('monitor-import-confirm');
    if (!(form instanceof HTMLFormElement)) {
      return;
    }

    form.addEventListener('submit', (event) => {
      if (event.defaultPrevented || form.dataset.compacted === 'true') {
        return;
      }
      const count = Number(form.querySelector('input[name="count"]')?.value || 0);
      if (!Number.isInteger(count) || count <= 0 || count > 500) {
        return;
      }
      event.preventDefault();

      const rows = Array.from({ length: count }, () => ({}));
      const compactedNames = new Set();
      for (const [name, value] of new FormData(form).entries()) {
        const match = /^(.+)_(\d+)$/.exec(name);
        if (!match) {
          continue;
        }
        const index = Number(match[2]);
        if (index < 0 || index >= count) {
          continue;
        }
        const key = match[1];
        if (!(key in rows[index])) {
          rows[index][key] = String(value);
        }
        compactedNames.add(name);
      }

      Array.from(form.elements).forEach((field) => {
        if (field instanceof Element && compactedNames.has(field.getAttribute('name'))) {
          field.removeAttribute('name');
        }
      });
      const payload = document.createElement('input');
      payload.type = 'hidden';
      payload.name = 'payload';
      payload.value = JSON.stringify(rows);
      form.appendChild(payload);
      form.dataset.compacted = 'true';
      HTMLFormElement.prototype.submit.call(form);
    });
  });
})();
