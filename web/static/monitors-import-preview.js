(() => {
  window.addEventListener('DOMContentLoaded', () => {
    const form = document.getElementById('monitor-import-confirm');
    if (!(form instanceof HTMLFormElement)) {
      return;
    }

    form.addEventListener('submit', (event) => {
      const count = Number(form.querySelector('input[name="count"]')?.value || 0);
      if (event.defaultPrevented || !Number.isInteger(count) || count <= 0 || count > 500) {
        return;
      }
      event.preventDefault();

      const rows = Array.from({ length: count }, () => ({}));
      for (const [name, value] of new FormData(form).entries()) {
        const match = /^(.+)_(\d+)$/.exec(name);
        const row = match && rows[Number(match[2])];
        if (row && !(match[1] in row)) {
          row[match[1]] = String(value);
        }
      }

      // Send a separate form: the preview keeps its fields, so going back and submitting again
      // sends the edits made then.
      const compact = document.createElement('form');
      compact.method = 'post';
      compact.action = form.action;
      compact.hidden = true;
      Object.entries({ count, payload: JSON.stringify(rows) }).forEach(([name, value]) => {
        const field = document.createElement('input');
        field.type = 'hidden';
        field.name = name;
        field.value = String(value);
        compact.append(field);
      });
      document.body.append(compact);
      compact.submit();
      compact.remove();
    });
  });
})();
