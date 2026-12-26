// The board as an instrument: a local-time axis above the strips, and one time column that is
// highlighted through every row while pointing (or arrowing) at any bar.
(() => {
  const page = document.getElementById('dashboard-page');
  if (!page) {
    return;
  }
  let i18n = {};
  try {
    i18n = JSON.parse(document.getElementById('goup-dashboard-i18n')?.textContent || '{}');
  } catch (_) {
  }
  const lang = document.documentElement.lang || undefined;
  const format = (date, options) => new Intl.DateTimeFormat(lang, options).format(date);
  const clock = { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' };
  // Day and month buckets start at UTC midnight; label them with that date everywhere.
  const tickLabel = (date, unit) => {
    if (unit === 'hour') {
      return format(date, clock);
    }
    return format(date, unit === 'month' ? { month: 'short', timeZone: 'UTC' } : { day: 'numeric', month: 'short', timeZone: 'UTC' });
  };
  const slotLabel = (date, unit) => {
    if (unit === 'hour') {
      return `${format(date, { weekday: 'short', ...clock })} – ${format(new Date(date.getTime() + 3600000), clock)}`;
    }
    const options = unit === 'month' ? { month: 'long', year: 'numeric' } : { weekday: 'short', day: 'numeric', month: 'short' };
    return format(date, { ...options, timeZone: 'UTC' });
  };
  // 4 to 6 ticks, on round values and always including the latest ones.
  const isTick = (date, unit, index, count) => {
    if (unit === 'hour') {
      return date.getHours() % 4 === 0;
    }
    const step = unit === 'month' ? 2 : count > 7 ? 7 : 2;
    return (count - 1 - index) % step === 0;
  };

  const firstBars = () => Array.from(document.querySelector('#dashboard-live-board .trend-bars')?.children || []);

  const renderAxis = () => {
    const axis = document.querySelector('#dashboard-live-board .board-head-axis');
    const bars = firstBars();
    if (!axis) {
      return;
    }
    axis.textContent = '';
    bars.forEach((bar, index) => {
      const date = new Date(bar.dataset.bucket);
      const unit = bar.dataset.format === 'date' ? 'day' : bar.dataset.format;
      if (!isTick(date, unit, index, bars.length)) {
        return;
      }
      const tick = document.createElement('span');
      tick.className = 'board-tick';
      tick.textContent = tickLabel(date, unit);
      // Centered on its column; the two outermost stay inside the strip.
      const center = (index + 0.5) / bars.length;
      tick.style.left = `${center * 100}%`;
      tick.style.transform = `translateX(-${center < 0.06 ? 0 : center > 0.94 ? 100 : 50}%)`;
      axis.appendChild(tick);
    });
  };

  const make = (className) => {
    const element = document.createElement('div');
    element.className = className;
    element.hidden = true;
    return element;
  };
  const column = make('board-column');
  const marker = make('board-marker');
  const tip = make('board-tip');
  column.setAttribute('aria-hidden', 'true');
  marker.setAttribute('aria-hidden', 'true');
  tip.setAttribute('role', 'status');
  tip.hidden = false;
  document.body.appendChild(tip);

  let pointer = null; // last mouse position, so the column survives a live patch
  let keyed = null; // {trigger, index} while arrowing through a focused strip
  let frame = 0;
  let shown = '';

  // Ticks under the marker step aside instead of peeking out half-covered.
  const coverTicks = (head, from, to) => {
    head?.querySelectorAll('.board-tick').forEach((tick) => {
      const rect = tick.getBoundingClientRect();
      tick.style.visibility = rect.right > from && rect.left < to ? 'hidden' : '';
    });
  };

  const hide = () => {
    coverTicks(document.querySelector('#dashboard-live-board .board-head'), 0, 0);
    shown = '';
    column.hidden = true;
    marker.hidden = true;
    tip.classList.remove('is-visible');
  };

  const show = (trigger, index) => {
    const board = document.getElementById('dashboard-live-board');
    const bar = trigger?.querySelector('.trend-bars')?.children[index];
    const head = board?.querySelector('.board-head');
    if (!board || !bar || !bar.dataset.bucket) {
      hide();
      return;
    }
    const barRect = bar.getBoundingClientRect();
    const boardRect = board.getBoundingClientRect();
    const unit = bar.dataset.format === 'date' ? 'day' : bar.dataset.format;
    const slot = slotLabel(new Date(bar.dataset.bucket), unit);
    const key = `${trigger.dataset.monitorId || trigger.dataset.monitorName}:${bar.dataset.bucket}:${bar.dataset.label}:${barRect.left}:${barRect.top}:${boardRect.height}`;
    if (key === shown && column.isConnected && !column.hidden) {
      return;
    }
    shown = key;

    if (!column.isConnected || !marker.isConnected) {
      board.appendChild(column);
      (head || board).appendChild(marker);
    }
    const left = barRect.left - boardRect.left - board.clientLeft;
    column.hidden = false;
    column.style.width = `${barRect.width + 4}px`;
    column.style.transform = `translateX(${left - 2}px)`;

    if (head && head.offsetParent !== null) {
      marker.hidden = false;
      marker.textContent = slot;
      const headRect = head.getBoundingClientRect();
      const half = marker.offsetWidth / 2;
      const axis = head.querySelector('.board-head-axis').getBoundingClientRect();
      const center = Math.min(Math.max(barRect.left + barRect.width / 2, axis.left + half), axis.right - half);
      marker.style.transform = `translateX(${center - headRect.left - half}px)`;
      coverTicks(head, center - half - 6, center + half + 6);
    }

    const data = bar.dataset;
    const status = bar.classList.contains('trend-up') ? 'Up' : bar.classList.contains('trend-down') ? 'Down' : bar.classList.contains('trend-degraded') ? 'Degraded' : 'None';
    const lines = [slot, i18n[`status${status}`] || status];
    if (status !== 'None') {
      const facts = [`${data.uptimePct}% ${i18n.boardUptime || 'uptime'}`, `${data.checks} ${i18n.boardChecks || 'checks'}`];
      if (Number(data.latencyChecks) > 0) {
        facts.push(`${i18n.boardAvg || 'avg'} ${data.avgMs} ms`);
      }
      lines.push(facts.join(' · '));
    }
    tip.textContent = '';
    lines.forEach((line, i) => {
      const row = document.createElement('span');
      row.className = ['board-tip-time', `board-tip-status is-${status.toLowerCase()}`, 'board-tip-facts'][i];
      row.textContent = line;
      tip.appendChild(row);
    });
    tip.classList.add('is-visible');
    const x = Math.min(Math.max(8, barRect.left + barRect.width / 2 - tip.offsetWidth / 2), window.innerWidth - tip.offsetWidth - 8);
    const above = barRect.top - tip.offsetHeight - 10;
    // Below the bar when above would cover the axis (or leave the viewport).
    const ceiling = head && head.offsetParent !== null ? head.getBoundingClientRect().bottom : 8;
    tip.style.transform = `translate(${Math.round(x)}px, ${Math.round(above < ceiling ? barRect.bottom + 10 : above)}px)`;
  };

  const update = () => {
    frame = 0;
    if (keyed) {
      // A live patch keeps the strip button and replaces its bars, or replaces the whole card.
      const trigger = keyed.trigger.isConnected ? keyed.trigger : document.activeElement?.closest?.('.dashboard-board .trend-trigger');
      show(trigger, keyed.index);
      return;
    }
    const hit = pointer && document.elementFromPoint(pointer.x, pointer.y);
    const trigger = hit?.closest('.dashboard-board .trend-trigger');
    const bars = trigger?.querySelector('.trend-bars');
    if (!bars) {
      hide();
      return;
    }
    const rect = bars.getBoundingClientRect();
    const count = bars.children.length;
    show(trigger, Math.min(count - 1, Math.max(0, Math.floor(((pointer.x - rect.left) / rect.width) * count))));
  };
  const schedule = () => {
    if (!frame) {
      frame = requestAnimationFrame(update);
    }
  };

  page.addEventListener('pointermove', (event) => {
    if (event.pointerType === 'touch') {
      return;
    }
    pointer = { x: event.clientX, y: event.clientY };
    keyed = null;
    schedule();
  }, { passive: true });
  page.addEventListener('pointerleave', () => {
    pointer = null;
    schedule();
  });
  window.addEventListener('scroll', () => {
    if (pointer || keyed) {
      schedule();
    }
  }, { passive: true });

  page.addEventListener('keydown', (event) => {
    const trigger = event.target.closest?.('.dashboard-board .trend-trigger');
    if (!trigger || !['ArrowLeft', 'ArrowRight', 'Escape'].includes(event.key)) {
      return;
    }
    event.preventDefault();
    pointer = null;
    if (event.key === 'Escape') {
      keyed = null;
    } else {
      const last = trigger.querySelector('.trend-bars').children.length - 1;
      const from = keyed?.trigger === trigger ? keyed.index + (event.key === 'ArrowLeft' ? -1 : 1) : last;
      keyed = { trigger, index: Math.min(last, Math.max(0, from)) };
    }
    schedule();
  });
  page.addEventListener('focusout', () => {
    if (keyed) {
      keyed = null;
      schedule();
    }
  });
  // The strip opens the detail dialog; take the tooltip out of the way.
  page.addEventListener('click', (event) => {
    if (event.target.closest?.('.trend-trigger, .action-menu')) {
      pointer = null;
      keyed = null;
      hide();
    }
    if (event.target.closest?.('.js-open-create')) {
      event.stopPropagation();
      document.getElementById('open-create-monitor')?.click();
    }
  });

  document.addEventListener('goup:board-updated', () => {
    renderAxis();
    shown = '';
    if (pointer || keyed) {
      schedule();
    }
  });
  renderAxis();
})();
