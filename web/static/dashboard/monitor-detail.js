// Monitor detail page: local times, 90-day strip ticks and tooltip, latency chart.
import { initLatencyPanel, renderTimeAxis } from './latency-chart.js';

const lang = document.documentElement.lang || 'en';
const dateTime = new Intl.DateTimeFormat(lang, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
const fullDate = new Intl.DateTimeFormat(lang, { dateStyle: 'medium' });
// Day buckets are UTC days, so their date must not shift with the local zone.
const bucketDate = new Intl.DateTimeFormat(lang, { dateStyle: 'medium', timeZone: 'UTC' });

document.querySelectorAll('time.client-time').forEach((element) => {
  const date = new Date(element.getAttribute('datetime') || '');
  if (!Number.isNaN(date.getTime())) {
    element.textContent = (element.dataset.format === 'date' ? fullDate : dateTime).format(date);
    element.title = date.toLocaleString(lang);
  }
});

const strip = document.querySelector('.detail-day-bars');
if (strip) {
  const bars = Array.from(strip.children);
  const tooltip = strip.parentElement.querySelector('.lc-tooltip');
  // The server title is "2026-01-31 · 99.00%"; it stays as the fallback without JS.
  const values = bars.map((bar) => bar.title.split(' · ').slice(1).join(' · '));
  bars.forEach((bar) => bar.removeAttribute('title'));
  let current = -1;
  const show = (index) => {
    current = Math.max(0, Math.min(bars.length - 1, index));
    const bar = bars[current];
    tooltip.textContent = `${bucketDate.format(new Date(bar.dataset.bucket))} · ${values[current]}`;
    tooltip.hidden = false;
    const centre = bar.offsetLeft + bar.offsetWidth / 2 - tooltip.offsetWidth / 2;
    tooltip.style.left = `${Math.max(0, Math.min(strip.offsetWidth - tooltip.offsetWidth, centre))}px`;
  };
  const hide = () => {
    current = -1;
    tooltip.hidden = true;
  };
  const point = (event) => {
    const box = strip.getBoundingClientRect();
    show(Math.floor(((event.clientX - box.left) / box.width) * bars.length));
  };
  strip.tabIndex = 0;
  strip.setAttribute('role', 'group');
  strip.setAttribute('aria-label', strip.closest('section').querySelector('h2').textContent);
  strip.addEventListener('pointermove', point);
  strip.addEventListener('pointerdown', point);
  strip.addEventListener('pointerleave', (event) => {
    if (event.pointerType !== 'touch') {
      hide();
    }
  });
  strip.addEventListener('blur', hide);
  strip.addEventListener('keydown', (event) => {
    const next = { ArrowLeft: (current < 0 ? bars.length : current) - 1, ArrowRight: current + 1, Home: 0, End: bars.length - 1 }[event.key];
    if (next !== undefined) {
      event.preventDefault();
      show(next);
    }
  });

  const start = Date.parse(bars[0]?.dataset.bucket || '');
  const axis = document.querySelector('.detail-day-axis');
  if (!Number.isNaN(start)) {
    const draw = () => renderTimeAxis(axis, start, start + bars.length * 86400000);
    new ResizeObserver(draw).observe(axis);
  }
}

const latency = document.querySelector('.detail-latency');
if (latency) {
  initLatencyPanel(latency.querySelector('[data-latency-panel]'))?.load(latency.dataset.monitorId, '24h');
}
