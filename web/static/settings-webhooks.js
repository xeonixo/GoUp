(() => {
  // The group and monitor lists only count when "selected" is chosen; hidden lists are not sent.
  window.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('form[data-webhook-form]').forEach((form) => {
      const scope = form.elements.namedItem('route_scope');
      if (!(scope instanceof HTMLSelectElement)) {
        return;
      }
      const apply = () => {
        form.querySelectorAll('fieldset[data-webhook-targets]').forEach((section) => {
          section.hidden = scope.value !== 'selected';
          section.disabled = section.hidden;
        });
      };
      scope.addEventListener('change', apply);
      apply();
    });
  });
})();
