import { appBase, currentTrend } from './config.js';
import { bindDialogBackdropClose } from './dom-utils.js';
import { formatBucket, formatElapsedCompact, formatters } from './formatting.js';
import { entriesLabelFallback, tr } from './i18n.js';
import { formatMS, initLatencyPanel, renderTimeAxis } from './latency-chart.js';
import { buildLatencyTimelineSlots } from './latency-timeline.js';

const lang = document.documentElement.lang || 'en';
const periodFormats = {
  minute: new Intl.DateTimeFormat(lang, { weekday: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }),
  hour: new Intl.DateTimeFormat(lang, { weekday: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })
};
// Day and month buckets are UTC days; formatBucket keeps them in UTC (no "Nov 30" for Dec 1).
const period = (value, format) => {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return '—';
  }
  const formatter = periodFormats[format];
  return formatter ? formatter.format(date) : formatBucket(date, format);
};

const byId = (id) => document.getElementById(id);
const modal = byId('trend-detail-modal');
const historyBody = byId('trend-detail-history');
const panelElement = modal?.querySelector('[data-latency-panel]');
let panel = null;
let returnTo = '';

const uptime = (up, total) => `${(Math.floor((up * 10000) / total) / 100).toFixed(2)}%`;

const setText = (id, value) => {
  const element = byId(id);
  element.textContent = value;
  return element;
};

// rows: newest first, {when, state: up|degraded|down, uptime, avg, checks}
const renderHistory = (rows) => {
  setText('trend-detail-history-summary', rows.length ? `${rows.length} ${tr('paginationEntries', entriesLabelFallback)}` : '');
  if (!rows.length) {
    const row = document.createElement('tr');
    const empty = row.insertCell();
    empty.colSpan = 4;
    empty.className = 'muted';
    empty.textContent = historyBody.dataset.empty;
    historyBody.replaceChildren(row);
    return;
  }
  historyBody.replaceChildren(...rows.map((entry) => {
    const row = document.createElement('tr');
    [entry.when, entry.uptime, entry.avg, entry.checks].forEach((value) => {
      row.insertCell().textContent = value;
    });
    if (entry.state !== 'up') {
      const badge = document.createElement('span');
      badge.className = `history-mark is-${entry.state}`;
      badge.setAttribute('role', 'img');
      badge.setAttribute('aria-label', tr(entry.state === 'down' ? 'statusDown' : 'statusDegraded', entry.state));
      row.cells[1].prepend(badge);
    }
    return row;
  }));
};

const historyFromLatency = (points, range) => {
  const timeline = buildLatencyTimelineSlots(points, range);
  setText('trend-detail-history-title', `${byId('trend-detail-history-title').dataset.title} ${range}`);
  renderHistory(timeline.slots.filter((slot) => slot.totalChecks > 0).reverse().map((slot) => ({
    when: period(slot.startMS, timeline.config.format),
    state: slot.status,
    uptime: uptime(slot.upChecks, slot.totalChecks),
    avg: slot.latencyChecks ? formatMS(slot.latencyMS) : '—',
    checks: String(slot.totalChecks)
  })));
};

export const openTrendDetail = (trigger) => {
  if (!modal) {
    return;
  }
  const monitorID = Number.parseInt(trigger.dataset.monitorId || '', 10) || 0;
  const bars = Array.from(trigger.querySelectorAll('.trend-bar'));
  const number = (bar, key) => Number(bar.dataset[key] || '0');
  returnTo = monitorID ? `.trend-trigger[data-monitor-id="${monitorID}"]` : '';

  setText('trend-detail-title', trigger.dataset.monitorName || tr('trendTitleFallback', 'Trend details'));
  const statusSource = trigger.closest('.monitor-card') || trigger.parentElement?.querySelector('.service-cluster-header .status-pill');
  const statusClass = (statusSource?.className.match(/status-[A-Z]+/) || ['status-UNKNOWN'])[0];
  const status = setText('trend-detail-status', trigger.dataset.status || tr('statusUnknown', 'Unknown'));
  status.className = `status-pill ${statusClass}`;

  const target = monitorID ? trigger.dataset.target : '';
  setText('trend-detail-subtitle', [trigger.dataset.monitorKind, target].filter(Boolean).join(' · '));
  const message = setText('trend-detail-message', trigger.dataset.lastMessage || '');
  message.hidden = !message.textContent || (monitorID > 0 && statusClass === 'status-UP');
  const open = byId('trend-detail-open');
  open.hidden = !monitorID;
  if (monitorID) {
    open.href = `${appBase}monitors/${monitorID}`;
  }

  // The server label reads "98.33% Uptime / 24h"; the figure is enough, the range is on the strip.
  const label = trigger.dataset.uptime || '';
  setText('trend-detail-uptime', (label.match(/^[\d.,]+\s*%/) || ['—'])[0]);
  const measured = bars.filter((bar) => number(bar, 'latencyChecks') > 0);
  const latencyChecks = measured.reduce((sum, bar) => sum + number(bar, 'latencyChecks'), 0);
  const average = measured.reduce((sum, bar) => sum + number(bar, 'avgMs') * number(bar, 'latencyChecks'), 0) / latencyChecks;
  setText('trend-detail-avg', latencyChecks ? formatMS(Math.round(average)) : '—');
  setText('trend-detail-min', latencyChecks ? formatMS(Math.min(...measured.map((bar) => number(bar, 'minMs')))) : '—');
  setText('trend-detail-max', latencyChecks ? formatMS(Math.max(...measured.map((bar) => number(bar, 'maxMs')))) : '—');
  const checks = bars.reduce((sum, bar) => sum + number(bar, 'checks'), 0);
  setText('trend-detail-checks', checks ? String(checks) : '—');
  const lastCheck = new Date(trigger.dataset.lastCheck || '');
  const known = !Number.isNaN(lastCheck.getTime());
  const lastCheckCell = setText('trend-detail-last-check', known ? formatElapsedCompact(lastCheck) : '—');
  lastCheckCell.title = known ? formatters.datetime.format(lastCheck) : '';
  lastCheckCell.parentElement.hidden = !monitorID;

  const rangeTitle = byId('trend-detail-range-title');
  rangeTitle.dataset.title ||= rangeTitle.textContent;
  rangeTitle.textContent = `${rangeTitle.dataset.title} ${trigger.dataset.trendLabel || ''}`.trim();
  const historyTitle = byId('trend-detail-history-title');
  historyTitle.dataset.title ||= historyTitle.textContent;
  historyTitle.textContent = `${historyTitle.dataset.title} ${trigger.dataset.trendLabel || ''}`.trim();

  byId('trend-detail-bars').replaceChildren(...bars.map((bar) => {
    const clone = document.createElement('span');
    clone.className = bar.className;
    clone.title = bar.title;
    return clone;
  }));

  // Groups have no latency chart; their history comes from the strip.
  panelElement.hidden = !monitorID;
  panel.clear();
  if (monitorID) {
    historyBody.replaceChildren();
    setText('trend-detail-history-summary', '');
  } else {
    renderHistory(bars.filter((bar) => number(bar, 'checks') > 0).reverse().map((bar) => ({
      when: period(bar.dataset.bucket, bar.dataset.format),
      state: ['down', 'degraded'].find((state) => bar.classList.contains(`trend-${state}`)) || 'up',
      uptime: (bar.dataset.label || '—').match(/^[\d.,]+\s*%|.*/)[0],
      avg: number(bar, 'latencyChecks') ? formatMS(number(bar, 'avgMs')) : '—',
      checks: bar.dataset.checks
    })));
  }

  modal.showModal();
  modal.scrollTop = 0;

  // Ticks need the laid-out width, so they come after showModal.
  const times = bars.map((bar) => Date.parse(bar.dataset.bucket || ''));
  if (times.length > 1) {
    renderTimeAxis(byId('trend-detail-bar-ticks'), times[0], times[times.length - 1] * 2 - times[times.length - 2]);
  }
  if (monitorID) {
    panel.load(monitorID, currentTrend);
  }
};

export function initTrendDetail() {
  if (!modal) {
    return;
  }
  panel = initLatencyPanel(panelElement, historyFromLatency);
  bindDialogBackdropClose(modal);
  byId('trend-detail-close').addEventListener('click', () => modal.close());
  // Live updates may have replaced the strip that opened the sheet; keep focus on its successor.
  modal.addEventListener('close', () => {
    if (returnTo && document.activeElement === document.body) {
      document.querySelector(returnTo)?.focus();
    }
  });
}
