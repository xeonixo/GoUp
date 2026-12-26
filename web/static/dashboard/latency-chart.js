// Latency line chart shared by the trend sheet and the monitor detail page. Standalone: strings and
// the endpoint come from data attributes of the [data-latency-panel] element.
import { buildLatencyTimelineSlots, normalizeLatencyRange } from './latency-timeline.js';

const lang = document.documentElement.lang || 'en';
const format = (options) => new Intl.DateTimeFormat(lang, options);
const clock = format({ hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
const day = format({ day: 'numeric', month: 'short' });
const tickFormats = {
  time: clock,
  weekday: format({ weekday: 'short', day: 'numeric' }),
  day,
  month: format({ month: 'short' })
};
const HOUR = 3600000;
const DAY = 24 * HOUR;

export const formatMS = (value) => {
  if (!Number.isFinite(value) || value < 0) {
    return '—';
  }
  if (value > 0 && value < 1) {
    return '<1 ms';
  }
  return value < 1000 ? `${Math.round(value)} ms` : `${(value / 1000).toFixed(value % 1000 ? 2 : 0)} s`;
};

// Round local-time ticks between two instants, at most `max` of them.
export const timeTicks = (startMS, endMS, max = 5) => {
  const span = endMS - startMS;
  const steps = [5 * 60000, 10 * 60000, 15 * 60000, 30 * 60000, HOUR, 2 * HOUR, 3 * HOUR, 4 * HOUR, 6 * HOUR, 12 * HOUR,
    DAY, 2 * DAY, 3 * DAY, 7 * DAY, 14 * DAY];
  const step = steps.find((candidate) => span / candidate <= max);
  const ticks = [];
  const cursor = new Date(startMS);
  if (!step) {
    const months = [1, 2, 3, 6].find((count) => span / (count * 30 * DAY) <= max) || 12;
    cursor.setHours(0, 0, 0, 0);
    cursor.setDate(1);
    while (cursor.getTime() <= endMS) {
      if (cursor.getTime() >= startMS && cursor.getMonth() % months === 0) {
        ticks.push({ ms: cursor.getTime(), label: tickFormats.month.format(cursor) });
      }
      cursor.setMonth(cursor.getMonth() + 1);
    }
    return ticks;
  }
  if (step >= DAY) {
    cursor.setHours(0, 0, 0, 0);
    const days = step / DAY;
    cursor.setDate(cursor.getDate() + 1);
    for (; cursor.getTime() <= endMS; cursor.setDate(cursor.getDate() + days)) {
      const kind = span <= 8 * DAY ? 'weekday' : 'day';
      ticks.push({ ms: cursor.getTime(), label: tickFormats[kind].format(cursor) });
    }
    return ticks;
  }
  const midnight = new Date(startMS).setHours(0, 0, 0, 0);
  for (let ms = midnight + Math.ceil((startMS - midnight) / step) * step; ms <= endMS; ms += step) {
    const date = new Date(ms);
    const isMidnight = date.getHours() === 0 && date.getMinutes() === 0;
    ticks.push({ ms, label: (isMidnight ? day : clock).format(date) });
  }
  return ticks;
};

// Absolutely positioned axis labels; labels near an end are aligned inwards.
export const renderTimeAxis = (container, startMS, endMS) => {
  if (!container || !(endMS > startMS)) {
    return;
  }
  const max = Math.max(4, Math.min(6, Math.floor((container.clientWidth || 600) / 96)));
  container.replaceChildren(...timeTicks(startMS, endMS, max).map((tick) => {
    const label = document.createElement('span');
    const fraction = (tick.ms - startMS) / (endMS - startMS);
    label.textContent = tick.label;
    label.style.left = `${fraction * 100}%`;
    label.style.transform = `translateX(${fraction < 0.05 ? 0 : fraction > 0.95 ? -100 : -50}%)`;
    return label;
  }));
};

// Upper end of the y axis: two equal round steps that cover the data.
const niceStep = (max) => {
  const raw = Math.max(max, 2) / 2;
  const magnitude = 10 ** Math.floor(Math.log10(raw));
  return [1, 2, 2.5, 5, 10].map((factor) => factor * magnitude).find((step) => step >= raw);
};

const svgNS = 'http://www.w3.org/2000/svg';
const svg = (tag, attributes = {}, parent = null) => {
  const element = document.createElementNS(svgNS, tag);
  Object.entries(attributes).forEach(([key, value]) => element.setAttribute(key, value));
  parent?.appendChild(element);
  return element;
};

const chartSlotMS = { '7d': 2 * HOUR };
let gradientCount = 0;

export const initLatencyPanel = (panel, onData = () => {}) => {
  if (!panel) {
    return null;
  }
  const plot = panel.querySelector('[data-latency-plot]');
  const axis = panel.querySelector('[data-latency-axis]');
  const caption = panel.querySelector('[data-latency-caption]');
  const ranges = panel.querySelector('[data-latency-ranges]');
  const buttons = Array.from(panel.querySelectorAll('[data-range]'));
  const text = panel.dataset;
  let monitorID = 0;
  let range = '24h';
  let data = null;
  let request = 0;
  let hover = null;

  const message = (value) => {
    plot.classList.toggle('is-empty', Boolean(value));
    caption.textContent = value;
    caption.hidden = !value;
  };

  const press = () => {
    buttons.forEach((button) => {
      const active = button.dataset.range === range;
      button.classList.toggle('button-secondary', !active);
      button.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
  };

  const draw = () => {
    hover = null;
    if (!data) {
      return;
    }
    const timeline = buildLatencyTimelineSlots(data.points, range, chartSlotMS[range]);
    const { slots } = timeline;
    const { slotMS } = timeline.config;
    const valued = slots.filter((slot) => slot.hasValue);
    const known = slots.filter((slot) => slot.totalChecks > 0);
    if (!known.length) {
      plot.replaceChildren();
      axis.replaceChildren();
      message(text.msgEmpty.replace('{range}', range));
      return;
    }
    message('');

    const width = plot.clientWidth;
    const height = plot.clientHeight;
    if (!width || !height) {
      return;
    }
    const left = 0;
    const right = width - 52;
    const top = 8;
    const bottom = height - 4;
    const startMS = slots[0].startMS + slotMS / 2;
    const endMS = slots[slots.length - 1].startMS + slotMS / 2;
    const step = niceStep(Math.max(0, ...valued.map((slot) => Math.max(slot.latencyMS, slot.latencyMaxMS))));
    const x = (slot) => left + ((slot.startMS + slotMS / 2 - startMS) / Math.max(1, endMS - startMS)) * (right - left);
    const y = (value) => bottom - (value / (step * 2)) * (bottom - top);

    const root = svg('svg', { width, height, viewBox: `0 0 ${width} ${height}`, 'aria-hidden': 'true' });
    const gradientID = `latency-fill-${++gradientCount}`;
    const gradient = svg('linearGradient', { id: gradientID, x1: 0, y1: 0, x2: 0, y2: 1 }, svg('defs', {}, root));
    svg('stop', { offset: 0, class: 'lc-stop', 'stop-opacity': 0.2 }, gradient);
    svg('stop', { offset: 1, class: 'lc-stop', 'stop-opacity': 0 }, gradient);

    [0, 1, 2].forEach((index) => {
      const lineY = Math.round(y(step * index)) + 0.5;
      svg('line', { x1: left, x2: right, y1: lineY, y2: lineY, class: 'lc-grid' }, root);
      svg('text', { x: width, y: lineY + 4, class: 'lc-label', 'text-anchor': 'end' }, root).textContent = formatMS(step * index);
    });

    // Outages: shaded, and the line stops at them.
    const slotWidth = (right - left) / Math.max(1, slots.length - 1);
    slots.filter((slot) => slot.downChecks > 0 && !slot.hasValue).forEach((slot) => {
      const from = Math.max(left, x(slot) - slotWidth / 2);
      const to = Math.min(right, x(slot) + slotWidth / 2);
      svg('rect', { x: from, y: top, width: Math.max(0.5, to - from), height: bottom - top, class: 'lc-down' }, root);
    });

    // A gap is an outage or a hole clearly wider than the usual distance between samples.
    const spacing = known.slice(1).map((slot, index) => slot.startMS - known[index].startMS).sort((a, b) => a - b);
    const maxGap = Math.max(slotMS * 1.5, (spacing[Math.floor(spacing.length / 2)] || slotMS) * 2.5);
    const segments = [];
    let previous = null;
    let broken = true;
    slots.forEach((slot) => {
      if (slot.hasValue) {
        if (broken || slot.startMS - previous.startMS > maxGap) {
          segments.push([]);
        }
        segments[segments.length - 1].push(slot);
        previous = slot;
        broken = false;
      } else if (slot.downChecks > 0) {
        broken = true;
      }
    });

    segments.forEach((segment) => {
      if (segment.length === 1) {
        svg('circle', { cx: x(segment[0]), cy: y(segment[0].latencyMS), r: 2, class: 'lc-dot' }, root);
        return;
      }
      const points = (key, list = segment) => list.map((slot) => `${x(slot).toFixed(1)},${y(slot[key]).toFixed(1)}`).join(' L');
      if (segment.some((slot) => slot.latencyMaxMS > slot.latencyMinMS)) {
        svg('path', { d: `M${points('latencyMaxMS')} L${points('latencyMinMS', [...segment].reverse())} Z`, class: 'lc-band' }, root);
      }
      const line = points('latencyMS');
      svg('path', { d: `M${line} L${x(segment[segment.length - 1]).toFixed(1)},${bottom} L${x(segment[0]).toFixed(1)},${bottom} Z`, fill: `url(#${gradientID})` }, root);
      svg('path', { d: `M${line}`, class: 'lc-line' }, root);
    });

    const cross = svg('g', { class: 'lc-cross', visibility: 'hidden' }, root);
    const crossLine = svg('line', { y1: top, y2: bottom }, cross);
    const crossDot = svg('circle', { r: 3.5 }, cross);
    const tooltip = document.createElement('div');
    tooltip.className = 'lc-tooltip';
    tooltip.setAttribute('role', 'status');
    tooltip.hidden = true;
    plot.replaceChildren(root, tooltip);
    axis.style.marginRight = `${width - right}px`;
    renderTimeAxis(axis, startMS, endMS);

    const stamp = timeline.config.slotMS >= DAY
      ? day
      : format({ weekday: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
    const targets = known;
    const show = (index) => {
      const slot = targets[index];
      hover = index;
      const position = x(slot);
      crossLine.setAttribute('x1', position);
      crossLine.setAttribute('x2', position);
      crossDot.setAttribute('cx', position);
      crossDot.setAttribute('cy', slot.hasValue ? y(slot.latencyMS) : bottom);
      crossDot.classList.toggle('is-down', !slot.hasValue);
      cross.setAttribute('visibility', 'visible');
      const when = document.createElement('span');
      when.textContent = stamp.format(slot.startMS);
      const rows = slot.hasValue
        ? [[text.labelAvg, formatMS(slot.latencyMS)], [text.labelMin, formatMS(slot.latencyMinMS)], [text.labelMax, formatMS(slot.latencyMaxMS)]]
        : [[text.labelDown, '']];
      tooltip.replaceChildren(when, ...rows.map(([label, value]) => {
        const row = document.createElement('div');
        const name = document.createElement('span');
        const figure = document.createElement('b');
        name.textContent = label;
        figure.textContent = value;
        row.append(name, figure);
        return row;
      }));
      tooltip.hidden = false;
      const offset = position + 12 + tooltip.offsetWidth > width ? position - 12 - tooltip.offsetWidth : position + 12;
      tooltip.style.left = `${Math.max(0, offset)}px`;
    };
    const hide = () => {
      hover = null;
      cross.setAttribute('visibility', 'hidden');
      tooltip.hidden = true;
    };
    const point = (event) => {
      const pointer = event.clientX - plot.getBoundingClientRect().left;
      let best = 0;
      targets.forEach((slot, index) => {
        if (Math.abs(x(slot) - pointer) < Math.abs(x(targets[best]) - pointer)) {
          best = index;
        }
      });
      show(best);
    };
    plot.onpointermove = point;
    plot.onpointerdown = point;
    // Touch keeps the tooltip until the next tap elsewhere (blur).
    plot.onpointerleave = (event) => {
      if (event.pointerType !== 'touch') {
        hide();
      }
    };
    plot.onblur = hide;
    plot.onfocus = () => {
      if (hover === null && plot.matches(':focus-visible')) {
        show(targets.length - 1);
      }
    };
    plot.onkeydown = (event) => {
      const last = targets.length - 1;
      const next = { ArrowLeft: (hover ?? last + 1) - 1, ArrowRight: (hover ?? -1) + 1, Home: 0, End: last }[event.key];
      if (next !== undefined) {
        event.preventDefault();
        show(Math.max(0, Math.min(last, next)));
      }
    };
  };

  const load = async (id, rangeValue) => {
    monitorID = id;
    range = normalizeLatencyRange(rangeValue);
    press();
    const current = ++request;
    plot.setAttribute('aria-busy', 'true');
    try {
      const response = await fetch(`${text.url}?monitor_id=${encodeURIComponent(id)}&range=${range}`, {
        headers: { Accept: 'application/json' }
      });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
      const payload = await response.json();
      if (current !== request) {
        return;
      }
      data = { points: payload?.points || [] };
      draw();
      onData(data.points, range);
    } catch (_) {
      if (current !== request) {
        return;
      }
      data = null;
      plot.replaceChildren();
      axis.replaceChildren();
      message(text.msgFailed);
    } finally {
      if (current === request) {
        plot.removeAttribute('aria-busy');
      }
    }
  };

  const clear = () => {
    request += 1;
    data = null;
    plot.replaceChildren();
    axis.replaceChildren();
    message('');
  };

  buttons.forEach((button) => button.addEventListener('click', () => load(monitorID, button.dataset.range)));
  if (ranges) {
    ranges.hidden = false;
  }
  let lastWidth = 0;
  new ResizeObserver(() => {
    if (plot.clientWidth !== lastWidth) {
      lastWidth = plot.clientWidth;
      draw();
    }
  }).observe(plot);

  return { load, clear };
};
