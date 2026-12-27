// Comfort layer of the monitor dialog: type rail, interval presets, address splitting, inline
// validation, disclosure summaries, the live test and the unsaved-changes guard.
// The form fields stay the source of truth; nothing here changes what gets saved.

import {
  dialog, kindField, monitorForm as form, nameField, intervalField, timeoutField, monitorExecutorField,
  httpHostField, httpPortField, httpPathField, httpSchemeField, tcpHostField, tcpPortField, mailHostField,
  mailPortField, udpHostField, udpPortField, dnsHostField, sdnsHostField, targetField
} from './dom.js';
import { appBase } from './config.js';
import { tr } from './i18n.js';
import { composeHTTPSMonitorTarget, formatHostPort, sdnsEndpointHost } from './monitor-target.js';

const byId = (id) => document.getElementById(id);
const lang = document.documentElement.lang || 'en';
const t = (key, values) => tr(`mf_${key}`, key, values);
const isHidden = (element) => Boolean(element.closest('[hidden]'));

const submitButton = byId('monitor-submit');
const testButton = byId('monitor-test');
const bench = byId('monitor-bench');
const idleText = byId('monitor-test-idle');
const headline = byId('monitor-test-headline');
const statusWord = byId('monitor-test-status');
const latency = byId('monitor-test-latency');
const stale = byId('monitor-test-stale');
const meta = byId('monitor-test-meta');
const progress = byId('monitor-test-progress');
const elapsed = byId('monitor-test-elapsed');
const historyStrip = byId('monitor-test-history');
const discardBar = byId('monitor-discard');
const saveError = byId('monitor-form-error');

let mode = 'create';
let baseline = '';
let autoName = false;
let intervalTouched = false;
let pending = false;
let result = null; // last test: { data, signature } or { error }
let history = [];
let running = null; // { controller, timer }

// ── Addresses ────────────────────────────────────────────────────────

const stripBrackets = (value) => value.replace(/^\[/, '').replace(/\]$/, '');

// Parts of a pasted URL or host:port. null = leave the text alone; {credentials} = never strip silently.
export const splitAddress = (value) => {
  const text = String(value || '').trim();
  if (!text || /\s/.test(text)) return null;
  const scheme = text.match(/^([a-z][a-z0-9+.-]*):\/\//i)?.[1].toLowerCase();
  if (/^[^/?#]*@/.test(scheme ? text.slice(scheme.length + 3) : text)) return { credentials: true };
  if (scheme) {
    try {
      const url = new URL(text);
      let path = `${url.pathname}${url.search}`;
      if (path === '/' && !/^[a-z]+:\/\/[^/?#]+\//i.test(text)) path = '';
      return url.hostname ? { scheme, host: stripBrackets(url.hostname), port: url.port, path } : null;
    } catch (_) {
      return null;
    }
  }
  const match = text.match(/^\[([^\]\s/]+)\](?::(\d{1,5}))?([/?].*)?$/) || text.match(/^([^\s/:?#[\]]+)(?::(\d{1,5}))?([/?].*)?$/);
  return match ? { scheme: '', host: match[1], port: match[2] || '', path: match[3] || '' } : null;
};

const addressFields = () => [
  [httpHostField, httpPortField, httpPathField],
  [tcpHostField, tcpPortField],
  [mailHostField, mailPortField],
  [udpHostField, udpPortField],
  [dnsHostField],
  [sdnsHostField],
  [kindField.value === 'prometheus' ? null : targetField]
].filter(([host]) => host && !isHidden(host));

const setValue = (field, value, type = 'input') => {
  if (!field || field.value === value) return;
  field.value = value;
  field.dispatchEvent(new Event(type, { bubbles: true }));
};

const splitField = (host) => {
  const entry = addressFields().find(([field]) => field === host);
  if (!entry) return;
  const [, port, path] = entry;
  const parts = splitAddress(host.value);
  if (!parts || parts.credentials) return;
  // Fields without a port only reduce real URLs; "1.1.1.1:53" style input stays as typed.
  if (!port && !parts.scheme) return;
  const isHTTP = host === httpHostField;
  if (!isHTTP && !parts.scheme && !parts.port && !parts.path && !host.value.trim().startsWith('[')) return;
  setValue(host, parts.host);
  if (port && parts.port) setValue(port, parts.port);
  if (path && (parts.scheme || parts.path)) setValue(path, parts.path);
  if (isHTTP && (parts.scheme === 'http' || parts.scheme === 'https')) setValue(httpSchemeField, parts.scheme, 'change');
};

const splitAll = () => addressFields().forEach(([host]) => splitField(host));

const suggestName = (host) => {
  if (!autoName || mode !== 'create') return;
  const parts = splitAddress(host);
  // A bare IPv6 address has several colons and is not split, but still names the monitor.
  const suggestion = parts?.host || (/^[0-9a-f]*:[0-9a-f:.]*:[0-9a-f.]*$/i.test(host.trim()) ? host.trim() : '');
  nameField.value = suggestion;
  if (suggestion) validate(nameField, false);
};

// ── Validation ───────────────────────────────────────────────────────

const fieldMessage = (field) => {
  const { validity } = field;
  if (validity.valid) return '';
  if (validity.customError) return field.validationMessage;
  const id = field.id;
  if (id.endsWith('-port')) return t('err_port');
  if (validity.valueMissing) {
    if (field === nameField) return t('err_name');
    if (id.endsWith('-host')) return t('err_host');
    if (field === targetField) return t('err_target');
    if (id === 'monitor-sdns-endpoint') return t('err_endpoint');
    if (id === 'monitor-prom-query') return t('err_query');
    return t('err_required');
  }
  if (field.min && field.max) return t('err_range', { min: field.min, max: field.max });
  if (field.min) return t('err_min', { min: field.min });
  return field.validationMessage;
};

const hostRules = () => {
  const hosts = [httpHostField, tcpHostField, mailHostField, udpHostField, dnsHostField, sdnsHostField, targetField];
  hosts.forEach((field) => {
    let message = '';
    const value = field.value.trim();
    if (value && !isHidden(field) && !(field === targetField && kindField.value === 'prometheus')) {
      if (splitAddress(value)?.credentials) message = t('err_credentials');
      else if (/[\s/]/.test(value) && !(field === targetField && kindField.value === 'whois')) message = t('err_host_chars');
    }
    field.setCustomValidity(message);
  });
};

const errorFor = (field) => byId(`${field.id}-error`);

const validate = (field, show) => {
  if (!field.willValidate || !field.id) return;
  let error = errorFor(field);
  const message = isHidden(field) ? '' : fieldMessage(field);
  if (!message) {
    error?.remove();
    field.removeAttribute('aria-invalid');
    field.removeAttribute('aria-describedby');
    return;
  }
  if (!error) {
    if (!show) return;
    error = document.createElement('small');
    error.id = `${field.id}-error`;
    error.className = 'mf-error';
    error.setAttribute('aria-hidden', 'true'); // read through aria-describedby, not as part of the label
    (field.closest('label') || field.parentElement).append(error);
  }
  error.textContent = message;
  field.setAttribute('aria-invalid', 'true');
  field.setAttribute('aria-describedby', error.id);
};

const clearErrors = () => {
  form.querySelectorAll('.mf-error').forEach((error) => error.remove());
  form.querySelectorAll('[aria-invalid]').forEach((field) => {
    field.removeAttribute('aria-invalid');
    field.removeAttribute('aria-describedby');
  });
};

const openDisclosure = (field) => {
  const details = field.closest('details');
  if (details) details.open = true;
};

const reveal = (field) => {
  openDisclosure(field);
  field.focus();
};

// ── Type rail and interval presets ───────────────────────────────────

const syncRail = () => {
  const radio = form.querySelector(`input[name="monitor_kind_rail"][value="${kindField.value}"]`);
  if (!radio) return;
  radio.checked = true;
  // Not scrollIntoView: that would also scroll the dialog itself.
  const rail = byId('monitor-kind-rail');
  const row = radio.parentElement;
  if (row.offsetTop < rail.scrollTop || row.offsetTop + row.offsetHeight > rail.scrollTop + rail.clientHeight) {
    rail.scrollTop = row.offsetTop - rail.clientHeight / 2;
  }
};

const syncPresets = () => {
  const heartbeat = kindField.value === 'heartbeat';
  byId('monitor-presets').hidden = heartbeat;
  byId('monitor-presets-heartbeat').hidden = !heartbeat;
  const group = byId(heartbeat ? 'monitor-presets-heartbeat' : 'monitor-presets');
  const radios = Array.from(group.querySelectorAll('input'));
  const match = radios.find((radio) => radio.value === intervalField.value) || radios[radios.length - 1];
  match.checked = true;
  byId('monitor-interval-row').hidden = match.value !== 'custom';
};

// ── Summaries and the idle sentence ──────────────────────────────────

const duration = (seconds) => {
  const units = [[86400, 'd'], [3600, 'h'], [60, 'min'], [1, 's']];
  const [size, unit] = units.find(([step]) => seconds % step === 0) || units[3];
  return `${seconds / size} ${unit}`;
};

const every = (seconds) => {
  const units = [[86400, 'day'], [3600, 'hour'], [60, 'minute'], [1, 'second']];
  const [size, unit] = units.find(([step]) => seconds % step === 0) || units[3];
  const n = seconds / size;
  return n === 1 ? t(`every_${unit}`) : t(`every_${unit}s`, { n });
};

const headerCount = (value) => {
  const text = value.trim();
  if (!text) return 0;
  if (text.startsWith('{')) {
    try {
      return Object.keys(JSON.parse(text)).length;
    } catch (_) {
      return 1;
    }
  }
  return text.split('\n').filter((line) => line.trim()).length;
};

const visible = (id) => {
  const element = byId(id);
  return element && !isHidden(element) ? element : null;
};

const summaries = () => {
  const headers = headerCount(byId('monitor-request-headers').value);
  const request = [byId('monitor-http-method').value,
    headers === 0 ? t('sum_no_headers') : headers === 1 ? t('sum_header') : t('sum_headers', { n: headers })];
  if (visible('https-body-row') && byId('monitor-request-body').value.trim()) request.push(t('sum_body'));
  byId('monitor-sum-request').textContent = request.join(', ');

  const after = Number(byId('monitor-confirm-after').value) || 1;
  const remind = Number(byId('monitor-remind-every').value) || 0;
  const retries = Number(byId('monitor-retry-count').value) || 0;
  const alerts = byId('monitor-notify').checked
    ? [after === 1 ? t('sum_after_one') : t('sum_after', { n: after }),
      remind ? t('sum_repeat', { interval: duration(remind * 60) }) : t('sum_no_repeat')]
    : [t('sum_muted')];
  if (retries) alerts.push(retries === 1 ? t('sum_retry') : t('sum_retries', { n: retries }));
  byId('monitor-sum-alerts').textContent = alerts.join(', ');

  const cert = [];
  if (visible('monitor-cert-warning-days')) cert.push(t('sum_warn', { n: byId('monitor-cert-warning-days').value }));
  const skip = ['monitor-http-skip-cert', 'monitor-sdns-skip-cert', 'monitor-mail-verify-cert'].map(visible).find(Boolean);
  const verify = visible('monitor-verify-cert');
  if (skip || verify) cert.push((skip ? skip.checked : !verify.checked) ? t('sum_unverified') : t('sum_verified'));
  // gRPC shares the TCP family select, so it must appear in the summary too.
  const family = ['https', 'tcp', 'grpc', 'mail', 'sdns', 'udp', 'icmp']
    .map((kind) => visible(`monitor-${kind === 'grpc' ? 'tcp' : kind}-family`))
    .find(Boolean);
  if (family) cert.push(family.value === 'dual' ? t('sum_dual') : family.value === 'ipv6' ? 'IPv6' : 'IPv4');
  byId('monitor-sum-cert').textContent = cert.join(', ');

  const execSummary = byId('monitor-sum-exec');
  if (execSummary) execSummary.textContent = monitorExecutorField.selectedOptions[0]?.textContent.trim() || '';
};

const targetText = () => {
  const value = (field) => field.value.trim();
  switch (kindField.value) {
    case 'https': return value(httpHostField) ? composeHTTPSMonitorTarget() : '';
    case 'tcp':
    case 'grpc': return formatHostPort(tcpHostField.value, tcpPortField.value);
    case 'smtp':
    case 'imap': return formatHostPort(mailHostField.value, mailPortField.value);
    case 'udp': return formatHostPort(udpHostField.value, udpPortField.value);
    case 'dns': return value(dnsHostField);
    case 'sdns': return sdnsEndpointHost(byId('monitor-sdns-transport').value, byId('monitor-sdns-endpoint').value);
    default: return value(targetField);
  }
};

const notTestable = () => {
  if (kindField.value === 'heartbeat') {
    return byId('monitor-heartbeat-url').value ? 'idle_heartbeat' : 'idle_heartbeat_new';
  }
  return monitorExecutorField && monitorExecutorField.value !== 'local' ? 'idle_remote' : '';
};

const idleSentence = () => {
  const reason = notTestable();
  if (reason) return t(reason);
  const kind = kindField.value;
  const bad = [httpHostField, tcpHostField, mailHostField, udpHostField, dnsHostField, sdnsHostField, targetField]
    .some((field) => field.validity.customError);
  const target = bad ? '' : targetText();
  const name = sdnsHostField.value.trim();
  if (!target || (kind === 'sdns' && !name)) return t('idle_empty');
  const values = { target, name, every: every(Number(intervalField.value) || 60), probe: byId('monitor-udp-check').value.toUpperCase() };
  if (kind === 'https' && byId('monitor-check-mode').value === 'tls') return t('idle_tls', values);
  if (kind === 'https') {
    const code = byId('monitor-expected-status').value;
    values.expect = code ? t('expect_status', { code }) : t('expect_ok');
  }
  return t(`idle_${kind === 'smtp' || kind === 'imap' ? 'mail' : kind}`, values);
};

// ── Live test ────────────────────────────────────────────────────────

// Fields that cannot change the outcome of a single check.
const irrelevant = ['id', 'name', 'group', 'enabled', 'notify_on_recovery', 'confirm_after', 'remind_every',
  'retry_count', 'retry_interval_seconds', 'interval_seconds'];

const serialize = (skip = []) => {
  const data = new URLSearchParams(new FormData(form));
  skip.forEach((key) => data.delete(key));
  return data.toString();
};

const renderBench = () => {
  const reason = notTestable();
  if (testButton) testButton.disabled = Boolean(reason) || Boolean(running);
  const shown = running ? 'running' : reason ? 'blocked' : result?.data ? 'result' : result?.error ? 'error' : 'idle';
  bench.dataset.state = shown;
  progress.hidden = shown !== 'running';
  headline.hidden = shown !== 'result';
  meta.hidden = shown !== 'result';
  idleText.hidden = shown !== 'idle' && shown !== 'blocked' && shown !== 'error';
  historyStrip.hidden = history.length === 0 || Boolean(reason);
  if (shown === 'idle' || shown === 'blocked') idleText.textContent = idleSentence();
  if (shown === 'error') idleText.textContent = result.error;
  if (shown === 'result') {
    const outdated = result.signature !== serialize(irrelevant);
    stale.hidden = !outdated;
    bench.classList.toggle('is-stale', outdated);
  }
};

const renderResult = (data) => {
  const state = data.status === 'up' || data.status === 'degraded' ? data.status : 'down';
  bench.dataset.result = state;
  statusWord.className = `mf-status is-${state}`;
  statusWord.textContent = tr(`status${state[0].toUpperCase()}${state.slice(1)}`, state);
  latency.textContent = Number.isFinite(data.latency_ms) ? `${data.latency_ms < 1 ? '<1' : new Intl.NumberFormat(lang).format(data.latency_ms)} ms` : '';
  const parts = [data.message];
  if (data.http_status && !String(data.message).includes(String(data.http_status))) parts.push(`HTTP ${data.http_status}`);
  if (Number.isFinite(data.tls_days_remaining)) {
    parts.push(data.tls_days_remaining < 0 ? t('cert_expired')
      : t(kindField.value === 'whois' ? 'domain_days' : 'cert_days', { days: data.tls_days_remaining }));
  }
  const checked = new Date(data.checked_at || Date.now());
  if (!Number.isNaN(checked.getTime())) parts.push(checked.toLocaleTimeString(lang, { hourCycle: 'h23' }));
  meta.textContent = parts.filter(Boolean).join(' · ');
  meta.title = data.message || '';
  history = [...history, state].slice(-12);
  historyStrip.replaceChildren(...history.map((entry) => {
    const bar = document.createElement('span');
    bar.className = `mf-bar is-${entry}`;
    return bar;
  }));
};

const stopTest = () => {
  if (!running) return;
  window.clearInterval(running.timer);
  running.controller.abort();
  running = null;
};

const runTest = async () => {
  if (running || !testButton || notTestable()) return;
  splitAll();
  hostRules();
  const invalid = Array.from(form.querySelectorAll('input, select, textarea'))
    .filter((field) => field !== nameField && field.willValidate && !isHidden(field) && !field.validity.valid);
  if (invalid.length) {
    invalid.forEach((field) => validate(field, true));
    reveal(invalid[0]);
    result = { error: t('fix_first') };
    renderBench();
    return;
  }
  const body = new URLSearchParams(new FormData(form));
  if (!body.get('name')) body.set('name', splitAddress(targetText())?.host || 'test');
  const signature = serialize(irrelevant);
  const controller = new AbortController();
  const started = performance.now();
  const tick = () => { elapsed.textContent = t('running', { ms: Math.round(performance.now() - started) }); };
  running = { controller, timer: window.setInterval(tick, 100) };
  const mine = running;
  result = null;
  tick();
  renderBench();
  let next;
  try {
    const response = await fetch(new URL('test', form.action), {
      method: 'POST', body, signal: controller.signal, headers: { Accept: 'application/json' }
    });
    const data = await response.json().catch(() => null);
    if (response.ok && data?.status) next = { data, signature };
    else if (response.status === 404) next = { error: t('unavailable') };
    else next = { error: data?.error || t('failed') };
  } catch (_) {
    next = { error: t('failed') };
  }
  if (running !== mine) return; // cancelled, or the dialog was closed
  stopTest();
  result = next;
  renderBench();
  if (next.data) {
    renderResult(next.data);
    renderBench();
  }
};

// ── Open, close, submit ──────────────────────────────────────────────

const showSaveError = (message) => {
  if (!saveError) return;
  saveError.textContent = message || '';
  saveError.hidden = !message;
};

// The session may end while the dialog is open: the input stays, and the login opens in a new tab
// so nothing typed is lost.
const showSessionExpired = () => {
  if (!saveError) return;
  saveError.replaceChildren(document.createTextNode(`${t('session_expired')} `));
  const link = document.createElement('a');
  link.href = `${appBase}login`;
  link.target = '_blank';
  link.rel = 'noopener';
  link.textContent = tr('liveLogin', 'Log in again');
  saveError.appendChild(link);
  saveError.hidden = false;
};

const refresh = () => {
  hostRules();
  const timeout = Number(timeoutField.value);
  byId('monitor-timeout-warn').hidden = kindField.value === 'heartbeat' || !timeout || timeout < Number(intervalField.value);
  summaries();
  renderBench();
};

const showDiscard = (show) => {
  discardBar.hidden = !show;
  discardBar.parentElement.classList.toggle('is-confirming', show);
  if (show) byId('monitor-discard-keep').focus();
};

export const requestClose = () => {
  if (serialize() === baseline) dialog.close();
  else showDiscard(true);
};

const setMode = (next) => {
  mode = next;
  submitButton.textContent = submitButton.dataset[next === 'clone' ? 'copy' : next];
  baseline = serialize();
};

const resetPending = () => {
  pending = false;
  submitButton.disabled = false;
  submitButton.removeAttribute('aria-busy');
  if (submitButton.dataset[mode]) submitButton.textContent = submitButton.dataset[mode];
};

const saveViaFetch = async () => {
  pending = true;
  submitButton.disabled = true;
  submitButton.setAttribute('aria-busy', 'true');
  submitButton.textContent = submitButton.dataset.busy;
  showSaveError('');
  try {
    // urlencoded, not FormData: the server reads the save form with ParseForm.
    const response = await fetch(form.action, {
      method: 'POST',
      body: serialize(),
      credentials: 'same-origin',
      headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' }
    });
    if (response.redirected && response.url.includes('/login')) {
      resetPending();
      showSessionExpired();
      return;
    }
    const payload = await response.json().catch(() => null);
    if (!response.ok || !payload || payload.ok === false) {
      // Keep the dialog and everything typed; the server says what is wrong.
      resetPending();
      showSaveError(payload?.error || t('save_failed'));
      return;
    }
    window.location.assign(payload.redirect || form.action);
  } catch (_) {
    resetPending();
    showSaveError(t('save_failed'));
  }
};

export const onDialogOpen = (next) => {
  stopTest();
  resetPending();
  clearErrors();
  showSaveError('');
  showDiscard(false);
  result = null;
  history = [];
  historyStrip.replaceChildren();
  autoName = next === 'create';
  intervalTouched = false;
  form.querySelectorAll('.mf-disc').forEach((details) => { details.open = false; });
  syncRail();
  syncPresets();
  setMode(next);
  refresh();
  form.querySelector('.dialog-body').scrollTop = 0;
  // Touch devices: do not pop up the keyboard before the user picked a field.
  const first = window.matchMedia('(pointer: fine)').matches
    ? Array.from(form.querySelectorAll('.form-section input')).find((field) => !isHidden(field) && !field.readOnly)
    : null;
  (first || byId('monitor-close')).focus();
};

export const initFormUX = () => {
  if (!form || !dialog || !submitButton) return;

  const onEdit = (event) => {
    const field = event.target;
    if (field.name === 'monitor_kind_rail') {
      if (event.type === 'change') setValue(kindField, field.value, 'change');
      return;
    }
    if (field.name?.startsWith('monitor_preset')) {
      if (event.type !== 'change') return;
      intervalTouched = true;
      byId('monitor-interval-row').hidden = field.value !== 'custom';
      if (field.value === 'custom') intervalField.focus();
      else setValue(intervalField, field.value);
      return;
    }
    if (field === kindField && event.type === 'change') {
      stopTest();
      result = null;
      history = [];
      historyStrip.replaceChildren();
      clearErrors();
      if (mode === 'create' && !intervalTouched) intervalField.value = kindField.value === 'heartbeat' ? '3600' : '60';
      syncRail();
      syncPresets();
    }
    if (field === nameField) autoName = false;
    if (field === intervalField && event.isTrusted) intervalTouched = true;
    if (addressFields().some(([host]) => host === field) || (field === targetField && !isHidden(field))) suggestName(field.value);
    if (field.id) validate(field, false);
    refresh();
  };
  form.addEventListener('input', onEdit);
  form.addEventListener('change', (event) => {
    if (addressFields().some(([host]) => host === event.target)) splitField(event.target);
    onEdit(event);
  });
  form.addEventListener('paste', (event) => {
    const field = event.target;
    window.setTimeout(() => {
      if (addressFields().some(([host]) => host === field)) splitField(field);
    });
  });
  form.addEventListener('focusout', (event) => {
    const field = event.target;
    if (!field.willValidate || !dialog.open) return;
    // Do not nag about a field the user only tabbed through.
    if (field.value !== '' || errorFor(field)) validate(field, true);
  });
  form.addEventListener('invalid', (event) => {
    event.preventDefault();
    const field = event.target;
    validate(field, true);
    openDisclosure(field);
    if (field === form.querySelector('input:invalid, select:invalid, textarea:invalid')) reveal(field);
  }, true);

  form.addEventListener('submit', (event) => {
    if (event.defaultPrevented || event.submitter?.hasAttribute('formaction')) return;
    if (pending) {
      event.preventDefault();
      return;
    }
    if (typeof window.fetch !== 'function') {
      return; // Without fetch the browser posts the form and the page reloads with the outcome.
    }
    event.preventDefault();
    saveViaFetch();
  });
  document.addEventListener('goup:session-expired', () => {
    if (dialog.open) showSessionExpired();
  });
  window.addEventListener('pageshow', (event) => {
    if (event.persisted) {
      resetPending();
      setMode(mode);
    }
  });

  testButton?.addEventListener('click', runTest);
  byId('monitor-test-cancel').addEventListener('click', () => {
    stopTest();
    renderBench();
    testButton.focus();
  });
  dialog.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && (event.metaKey || event.ctrlKey)) {
      event.preventDefault();
      runTest();
    } else if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      if (discardBar.hidden) requestClose();
      else {
        showDiscard(false);
        byId('monitor-cancel').focus();
      }
    }
  });
  // Back gesture and other close requests that are not a key press.
  dialog.addEventListener('cancel', (event) => {
    event.preventDefault();
    requestClose();
  });
  dialog.addEventListener('close', stopTest);
  byId('monitor-discard-keep').addEventListener('click', () => {
    showDiscard(false);
    nameField.focus();
  });
  byId('monitor-discard-yes').addEventListener('click', () => dialog.close());
  document.addEventListener('goup:monitor-cloned', () => {
    autoName = false;
    setMode('clone');
    refresh();
  });
};
