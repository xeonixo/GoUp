import {
  dnsHostField, dnsRecordTypeField, dnsServerField, httpHostField, httpPathField, httpPortField,
  httpSchemeField
} from './dom.js';

export const isLiteralIP = (value) => {
  const text = String(value || '').trim();
  if (!text) {
    return false;
  }
  const ipv4Pattern = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
  if (ipv4Pattern.test(text)) {
    return true;
  }
  if (text.includes(':')) {
    let compact = text.replace(/^\[/, '').replace(/\]$/, '');
    // netip.ParseAddr accepts a scope zone (fe80::1%lo0); the server classifies such literals
    // as IPs, so the form must too.
    const zoneIndex = compact.indexOf('%');
    if (zoneIndex >= 0) {
      if (!compact.slice(zoneIndex + 1)) {
        return false;
      }
      compact = compact.slice(0, zoneIndex);
    }
    const ipv6Pattern = /^[0-9a-fA-F:]+$/;
    return ipv6Pattern.test(compact);
  }
  return false;
};

export const parseHostPort = (value) => {
  const text = String(value || '').trim();
  if (!text) {
    return { host: '', port: '' };
  }
  if (text.startsWith('[')) {
    const closeIndex = text.indexOf(']');
    if (closeIndex > 0) {
      const host = text.slice(1, closeIndex).trim();
      const rest = text.slice(closeIndex + 1);
      if (rest.startsWith(':')) {
        return { host, port: rest.slice(1).trim() };
      }
    }
  }
  const firstColon = text.indexOf(':');
  const lastColon = text.lastIndexOf(':');
  if (firstColon > 0 && firstColon === lastColon) {
    return { host: text.slice(0, firstColon).trim(), port: text.slice(firstColon + 1).trim() };
  }
  return { host: text, port: '' };
};

export const formatHostPort = (hostValue, portValue) => {
  const host = String(hostValue || '').trim().replace(/^\[/, '').replace(/\]$/, '');
  const port = String(portValue || '').trim();
  if (!host || !port) {
    return '';
  }
  const normalizedHost = host.includes(':') ? `[${host}]` : host;
  return `${normalizedHost}:${port}`;
};

export const normalizeDNSRecordType = (value) => {
  const raw = String(value || '').trim().toLowerCase();
  if (raw === 'a' || raw === 'aaaa' || raw === 'cname' || raw === 'mx' || raw === 'txt' || raw === 'ns' || raw === 'srv' || raw === 'caa' || raw === 'soa') {
    return raw;
  }
  return 'mixed';
};

// Shows the stored record type in its select. Unknown legacy values get an option of their own
// instead of being displayed (and later saved) as "mixed": the server rejects them on save.
export const selectDNSRecordType = (field, value) => {
  if (!field) {
    return;
  }
  const raw = String(value || '').trim().toLowerCase();
  if (!raw) {
    field.value = 'mixed';
    return;
  }
  const known = normalizeDNSRecordType(raw) === raw;
  if (!known && !Array.from(field.options).some((option) => option.value === raw)) {
    const option = document.createElement('option');
    option.value = raw;
    option.textContent = raw;
    option.dataset.legacy = '1';
    field.append(option);
  }
  field.value = raw;
};

export const parseDNSTarget = (value) => {
  const raw = String(value || '').trim();
  if (!raw) {
    return { host: '', recordType: 'mixed', server: '' };
  }
  const parts = raw.split('|');
  if (parts.length === 1) {
    return { host: raw, recordType: 'mixed', server: '' };
  }
  return {
    host: String(parts[0] || '').trim(),
    // Verbatim: an unknown legacy token must stay visible and reach the server unchanged.
    recordType: String(parts[1] || '').trim().toLowerCase(),
    server: String(parts.slice(2).join('|') || '').trim()
  };
};

export const normalizeSDNSTransport = (value) => {
  const raw = String(value || '').trim().toLowerCase();
  if (raw === 'dot' || raw === 'doq' || raw === 'doh3') {
    return raw;
  }
  return 'doh';
};

export const sdnsUsesHTTP = (transport) => {
  const normalized = normalizeSDNSTransport(transport);
  return normalized === 'doh' || normalized === 'doh3';
};

// Mirrors monitor.ParseSDNSMode: the suffixes (_insecure, _get/_post, _ipv4/_ipv6/_dual) may
// appear in any order, so "doh_insecure_get" must keep its skipped certificate check.
export const parseSDNSMode = (value) => {
  let raw = String(value || '').trim().toLowerCase();
  let family = 'dual';
  let method = 'post';
  let skipCert = false;
  for (;;) {
    if (raw.endsWith('_ipv4')) {
      family = 'ipv4';
      raw = raw.slice(0, -'_ipv4'.length);
    } else if (raw.endsWith('_ipv6')) {
      family = 'ipv6';
      raw = raw.slice(0, -'_ipv6'.length);
    } else if (raw.endsWith('_dual')) {
      family = 'dual';
      raw = raw.slice(0, -'_dual'.length);
    } else if (raw.endsWith('_insecure')) {
      skipCert = true;
      raw = raw.slice(0, -'_insecure'.length);
    } else if (raw.endsWith('_get')) {
      method = 'get';
      raw = raw.slice(0, -'_get'.length);
    } else if (raw.endsWith('_post')) {
      method = 'post';
      raw = raw.slice(0, -'_post'.length);
    } else {
      break;
    }
  }
  return {
    transport: normalizeSDNSTransport(raw),
    method,
    skipCert,
    family
  };
};

export const parseSDNSTarget = (value) => {
  const parts = String(value || '').split('|');
  return {
    host: String(parts[0] || '').trim(),
    // Verbatim like parseDNSTarget: the server validates the token.
    recordType: String(parts[1] || '').trim().toLowerCase(),
    endpoint: String(parts[2] || '').trim(),
    sni: String(parts.slice(3).join('|') || '').trim()
  };
};

export const sdnsEndpointHost = (transport, endpoint) => {
  const raw = String(endpoint || '').trim();
  if (!raw) {
    return '';
  }
  if (sdnsUsesHTTP(transport)) {
    try {
      return new URL(raw).hostname;
    } catch (_) {
      return '';
    }
  }
  const withoutScheme = raw.replace(/^(tls|dot|quic|doq):\/\//i, '');
  return parseHostPort(withoutScheme).host;
};

export const composeDNSTarget = () => {
  const host = String(dnsHostField?.value || '').trim();
  if (!host) {
    return '';
  }
  // Use the selected value verbatim, never a normalized one: a legacy option must reach the
  // server unchanged so it is rejected instead of silently becoming "mixed".
  const recordType = String(dnsRecordTypeField?.value || '').trim().toLowerCase() || 'mixed';
  const server = String(dnsServerField?.value || '').trim();
  if (recordType === 'mixed' && !server) {
    return host;
  }
  return `${host}|${recordType}|${server}`;
};

const TLS_MODE_BASES = ['none', 'tls', 'tls_insecure', 'starttls', 'starttls_insecure'];

// Splits an HTTPS/Prometheus/TCP/gRPC tls_mode into its base and address family, mirroring
// https_mode.go and tcp_mode.go. known is false for values the server rejects.
export const parseTLSMode = (value) => {
  const raw = String(value || '').trim().toLowerCase();
  let family = 'dual';
  let base = raw;
  if (raw.endsWith('_ipv4')) {
    family = 'ipv4';
    base = raw.slice(0, -'_ipv4'.length);
  } else if (raw.endsWith('_ipv6')) {
    family = 'ipv6';
    base = raw.slice(0, -'_ipv6'.length);
  } else if (raw.endsWith('_dual')) {
    base = raw.slice(0, -'_dual'.length);
  }
  return { base, family, known: TLS_MODE_BASES.includes(base) };
};

// Bases that check without certificate verification for HTTPS, Prometheus, TCP and gRPC.
// Not for mail: there "starttls" means verified STARTTLS.
export const isInsecureTLSBase = (base) => base === 'tls_insecure' || base === 'starttls_insecure' || base === 'starttls';

// Keeps an insecure base the monitor already had, so an unrelated edit does not turn it into
// verified TLS; anything else falls back to the given base.
export const keepInsecureTLSBase = (value, fallback) => {
  const { base } = parseTLSMode(value);
  return isInsecureTLSBase(base) ? base : fallback;
};

// The tls-mode select only lists the visible mail choices. HTTPS, Prometheus, TCP and gRPC keep
// their raw base in it, so add a hidden option when the value is not offered.
export const setTLSModeValue = (field, value) => {
  if (!field) {
    return;
  }
  const base = String(value || '').trim().toLowerCase();
  if (!base) {
    return;
  }
  if (!Array.from(field.options).some((option) => option.value === base)) {
    const option = document.createElement('option');
    option.value = base;
    option.textContent = base;
    option.hidden = true;
    option.dataset.dynamic = '1';
    field.append(option);
  }
  field.value = base;
};

// Credentials of the edited target (API- or import-created monitors may have them). The form has
// no fields for them, so they are kept aside and put back when the target is composed.
let httpUserinfo = '';

export const setHTTPUserinfo = (value) => {
  httpUserinfo = String(value || '');
};

export const parseHTTPURLTarget = (value) => {
  const raw = String(value || '').trim();
  if (!raw) {
    return { scheme: 'https', host: '', port: '', path: '', userinfo: '' };
  }
  try {
    const parsed = new URL(raw);
    const protocol = String(parsed.protocol || '').toLowerCase();
    const scheme = protocol === 'http:' ? 'http' : 'https';
    const path = `${parsed.pathname || ''}${parsed.search || ''}`;
    // username and password stay percent-encoded, so the value round-trips unchanged.
    const userinfo = parsed.username ? `${parsed.username}${parsed.password ? `:${parsed.password}` : ''}@` : '';
    return {
      scheme,
      userinfo,
      // new URL() keeps the brackets around IPv6; the host field holds the bare address.
      host: String(parsed.hostname || '').trim().replace(/^\[/, '').replace(/\]$/, ''),
      port: String(parsed.port || '').trim(),
      // Do not invent a "/" the stored target never had.
      path: path === '/' && !/^[a-z]+:\/\/[^/?#]+\//i.test(raw) ? '' : path
    };
  } catch (_) {
    return { scheme: 'https', host: '', port: '', path: '', userinfo: '' };
  }
};

const formatHTTPHostPort = (hostValue, portValue) => {
  const host = String(hostValue || '').trim().replace(/^\[/, '').replace(/\]$/, '');
  const port = String(portValue || '').trim();
  if (!host) {
    return '';
  }
  // Two colons or more: an IPv6 address. One colon is a host:port that was not split yet.
  const bracketed = host.indexOf(':') !== host.lastIndexOf(':') ? `[${host}]` : host;
  return port ? `${bracketed}:${port}` : bracketed;
};

export const composeHTTPSMonitorTarget = () => {
  const hostPort = formatHTTPHostPort(httpHostField?.value, httpPortField?.value);
  if (!hostPort) {
    return '';
  }
  let path = String(httpPathField?.value || '').trim();
  if (path && !path.startsWith('/') && !path.startsWith('?')) {
    path = `/${path}`;
  }
  const scheme = String(httpSchemeField?.value || 'https').toLowerCase() === 'http' ? 'http://' : 'https://';
  return `${scheme}${httpUserinfo}${hostPort}${path}`;
};

export const normalizeUDPCheck = (value) => {
  const raw = String(value || '').trim().toLowerCase();
  if (raw === 'dns' || raw === 'ntp' || raw === 'wireguard') {
    return raw;
  }
  return 'dns';
};

// The UDP probe select only lists the visible choices. Legacy rows use the (then implicit)
// WireGuard tunnel probe, which is stored as "none"; keep that kind in a hidden option of its own
// so editing an unrelated field does not turn the monitor into a DNS probe and drop the tunnel
// probe stored in the expected-text field.
export const selectUDPCheck = (field, value) => {
  if (!field) {
    return;
  }
  const check = normalizeUDPCheck(value);
  if (!Array.from(field.options).some((option) => option.value === check)) {
    const option = document.createElement('option');
    option.value = check;
    option.textContent = check === 'wireguard' ? 'WireGuard' : check;
    option.hidden = true;
    option.dataset.dynamic = '1';
    field.append(option);
  }
  field.value = check;
};

export const defaultUDPPortForCheck = (check) => {
  switch (normalizeUDPCheck(check)) {
    case 'ntp':
      return '123';
    case 'wireguard':
      return '51820';
    default:
      return '53';
  }
};
