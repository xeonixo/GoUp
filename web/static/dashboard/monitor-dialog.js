import {
  checkModeField, dialog, dnsHostField, dnsRecordTypeField, dnsServerField, enabledField,
  expectedStatusField, expectedTextField, groupField, grpcServiceField, httpHostField, httpMethodField, httpPathField,
  httpPortField, httpSchemeField, httpSkipVerifyField, httpsFamilyField, icmpFamilyField, idField,
  intervalField, jsonPathExpectedField, jsonPathField, kindField, mailFamilyField, mailHostField,
  mailPortField, mailVerifyField, monitorExecutorField, nameField, notifyField, promComparisonField,
  promExpectedValueField, promQueryField, requestBodyField,
  requestHeadersField, retryCountField, retryIntervalField, sdnsEndpointField, sdnsFamilyField,
  sdnsHostField, sdnsMethodField, sdnsRecordTypeField, sdnsSNIField, sdnsSkipCertField,
  sdnsTransportField, targetField, tcpFamilyField, tcpHostField, tcpPortField, timeoutField, title,
  tlsModeField, udpCheckField, udpFamilyField, udpHostField, udpPortField, updatedAtField,
  useHTTPSField, verifyCertField
} from './dom.js';
import { monitorCreateTitleFallback, monitorEditTitleFallback, tr } from './i18n.js';
import { fillHeartbeat, resetHeartbeat } from './monitor-heartbeat.js';
import { applyKindRules } from './monitor-kind-rules.js';
import { onDialogOpen } from './monitor-form-ux.js';
import {
  defaultUDPPortForCheck, isInsecureTLSBase, parseDNSTarget,
  parseHTTPURLTarget, parseHostPort, parseSDNSMode, parseSDNSTarget, parseTLSMode,
  selectDNSRecordType, selectUDPCheck, setHTTPUserinfo, setTLSModeValue
} from './monitor-target.js';

// Alert and certificate fields that have no kind rules of their own. `data` is the edit
// button's dataset, empty for a new monitor.
const fillAdvanced = (data) => {
  const set = (id, value) => {
    const field = document.getElementById(id);
    if (field) {
      field.value = value;
    }
  };
  set('monitor-cert-warning-days', data.certWarningDays || '7');
  set('monitor-confirm-after', data.confirmAfter || '1');
  set('monitor-remind-every', data.remindEvery || '0');
};

export const openCreate = () => {
  if (!title || !idField || !nameField || !groupField || !kindField || !tlsModeField || !targetField || !intervalField || !timeoutField || !expectedStatusField || !expectedTextField || !enabledField || !notifyField || !dialog) {
    return;
  }
  title.textContent = tr('monitorCreateTitle', monitorCreateTitleFallback);
  idField.value = '';
  if (updatedAtField) {
    updatedAtField.value = '';
  }
  nameField.value = '';
  groupField.value = '';
  kindField.value = 'https';
  if (monitorExecutorField) {
    monitorExecutorField.value = 'local';
  }
  tlsModeField.value = 'tls';
  if (icmpFamilyField) {
    icmpFamilyField.value = 'ipv4';
  }
  if (httpsFamilyField) {
    httpsFamilyField.value = 'dual';
  }
  if (tcpFamilyField) {
    tcpFamilyField.value = 'dual';
  }
  if (mailFamilyField) {
    mailFamilyField.value = 'dual';
  }
  if (udpFamilyField) {
    udpFamilyField.value = 'dual';
  }
  if (udpCheckField) {
    udpCheckField.value = 'dns';
  }
  targetField.value = '';
  setHTTPUserinfo('');
  if (httpHostField) {
    httpHostField.value = '';
  }
  if (httpSchemeField) {
    httpSchemeField.value = 'https';
  }
  if (httpPortField) {
    httpPortField.value = '';
  }
  if (httpPathField) {
    httpPathField.value = '';
  }
  if (httpSkipVerifyField) {
    httpSkipVerifyField.checked = false;
  }
  if (tcpHostField) {
    tcpHostField.value = '';
  }
  if (tcpPortField) {
    tcpPortField.value = '';
  }
  if (dnsHostField) {
    dnsHostField.value = '';
  }
  if (dnsRecordTypeField) {
    dnsRecordTypeField.querySelectorAll('option[data-legacy]').forEach((option) => option.remove());
    dnsRecordTypeField.value = 'mixed';
  }
  if (dnsServerField) {
    dnsServerField.value = '';
  }
  if (sdnsHostField) {
    sdnsHostField.value = '';
  }
  if (sdnsRecordTypeField) {
    sdnsRecordTypeField.querySelectorAll('option[data-legacy]').forEach((option) => option.remove());
    sdnsRecordTypeField.value = 'mixed';
  }
  if (sdnsTransportField) {
    sdnsTransportField.value = 'doh';
  }
  if (sdnsMethodField) {
    sdnsMethodField.value = 'post';
  }
  if (sdnsEndpointField) {
    sdnsEndpointField.value = '';
  }
  if (sdnsSNIField) {
    sdnsSNIField.value = '';
  }
  if (sdnsSkipCertField) {
    sdnsSkipCertField.checked = false;
  }
  if (sdnsFamilyField) {
    sdnsFamilyField.value = 'dual';
  }
  if (mailHostField) {
    mailHostField.value = '';
  }
  if (mailPortField) {
    mailPortField.value = '';
  }
  if (mailVerifyField) {
    mailVerifyField.checked = false;
  }
  if (udpHostField) {
    udpHostField.value = '';
  }
  if (udpPortField) {
    udpPortField.value = defaultUDPPortForCheck('dns');
  }
  intervalField.value = '60';
  timeoutField.value = '10';
  expectedStatusField.value = '';
  expectedTextField.value = '';
  if (checkModeField) checkModeField.value = 'http';
  if (httpMethodField) httpMethodField.value = 'GET';
  if (requestHeadersField) requestHeadersField.value = '';
  if (requestBodyField) requestBodyField.value = '';
  if (jsonPathField) jsonPathField.value = '';
  if (jsonPathExpectedField) jsonPathExpectedField.value = '';
  if (promQueryField) promQueryField.value = '';
  if (promExpectedValueField) promExpectedValueField.value = '';
  if (promComparisonField) promComparisonField.value = 'eq';
  if (grpcServiceField) grpcServiceField.value = '';
  useHTTPSField.checked = true;
  verifyCertField.checked = true;
  enabledField.checked = true;
  notifyField.checked = true;
  if (retryCountField) retryCountField.value = '0';
  if (retryIntervalField) retryIntervalField.value = '0';
  resetHeartbeat();
  fillAdvanced({});
  applyKindRules();
  dialog.showModal();
  onDialogOpen('create');
};

export const openEdit = (button) => {
  if (!title || !idField || !nameField || !groupField || !kindField || !tlsModeField || !targetField || !intervalField || !timeoutField || !expectedStatusField || !expectedTextField || !enabledField || !notifyField || !dialog) {
    return;
  }
  title.textContent = tr('monitorEditTitle', monitorEditTitleFallback);
  idField.value = button.dataset.id || '';
  if (updatedAtField) {
    // The server refuses the save when the monitor changed after this dialog was opened.
    updatedAtField.value = button.dataset.updatedAt || '';
  }
  nameField.value = button.dataset.name || '';
  groupField.value = button.dataset.group || '';
  kindField.value = button.dataset.kind || 'https';
  if (monitorExecutorField) {
    monitorExecutorField.value = button.dataset.executor || 'local';
  }
  const monitorKind = button.dataset.kind || 'https';
  // An empty tls_mode means "none" for TCP/gRPC (plain socket) but verified TLS elsewhere.
  const defaultTLSMode = monitorKind === 'tcp' || monitorKind === 'grpc' ? 'none' : 'tls';
  const rawTLSMode = String(button.dataset.tlsMode || defaultTLSMode).toLowerCase();
  const baseTLSMode = rawTLSMode.endsWith('_ipv4') || rawTLSMode.endsWith('_ipv6') || rawTLSMode.endsWith('_dual')
    ? rawTLSMode.replace(/_(ipv4|ipv6|dual)$/, '')
    : rawTLSMode;
  // HTTPS, Prometheus, TCP and gRPC keep their raw base (e.g. tls_insecure) in the hidden
  // select, which only offers the visible mail choices.
  if (['https', 'prometheus', 'prom', 'tcp', 'grpc'].includes(monitorKind)) {
    setTLSModeValue(tlsModeField, baseTLSMode);
  }
  if (icmpFamilyField) {
    if (baseTLSMode === 'starttls') {
      icmpFamilyField.value = 'ipv6';
    } else if (baseTLSMode === 'none') {
      icmpFamilyField.value = 'dual';
    } else {
      icmpFamilyField.value = 'ipv4';
    }
  }
  const rawTarget = button.dataset.target || '';
  targetField.value = rawTarget;
  if (monitorKind === 'https') {
    const httpsModeRaw = String(button.dataset.tlsMode || 'tls').toLowerCase();
    if (httpSchemeField) {
      if (parseTLSMode(httpsModeRaw).base === 'none') {
        httpSchemeField.value = 'http';
      } else {
        httpSchemeField.value = 'https';
      }
    }
    if (httpSkipVerifyField) {
      // tls_insecure and starttls_insecure check without verification just like starttls.
      httpSkipVerifyField.checked = isInsecureTLSBase(parseTLSMode(httpsModeRaw).base);
    }
    if (httpsFamilyField) {
      if (httpsModeRaw.endsWith('_ipv6')) {
        httpsFamilyField.value = 'ipv6';
      } else if (httpsModeRaw.endsWith('_ipv4')) {
        httpsFamilyField.value = 'ipv4';
      } else {
        httpsFamilyField.value = 'dual';
      }
    }
    const parsedHTTP = parseHTTPURLTarget(rawTarget);
    // Kept for composeHTTPSMonitorTarget: the form cannot show or edit credentials.
    setHTTPUserinfo(parsedHTTP.userinfo);
    if (httpSchemeField) {
      httpSchemeField.value = parsedHTTP.scheme;
    }
    if (httpHostField) {
      httpHostField.value = parsedHTTP.host;
    }
    if (httpPortField) {
      httpPortField.value = parsedHTTP.port;
    }
    if (httpPathField) {
      httpPathField.value = parsedHTTP.path;
    }
  } else {
    setHTTPUserinfo('');
    if (httpSchemeField) {
      httpSchemeField.value = 'https';
    }
    if (httpSkipVerifyField) {
      httpSkipVerifyField.checked = false;
    }
    if (httpHostField) {
      httpHostField.value = '';
    }
    if (httpPortField) {
      httpPortField.value = '';
    }
    if (httpPathField) {
      httpPathField.value = '';
    }
    if (httpsFamilyField) {
      httpsFamilyField.value = 'dual';
    }
  }
  if (monitorKind === 'prometheus' || monitorKind === 'prom') {
    // The family row stays hidden for Prometheus, but the server reads https_family; keeping the
    // stored family makes an unrelated save round-trip unchanged.
    if (httpsFamilyField) {
      const promMode = parseTLSMode(button.dataset.tlsMode || 'tls');
      httpsFamilyField.value = promMode.family;
    }
  }
  if (monitorKind === 'tcp' || monitorKind === 'grpc') {
    const tcpModeRaw = String(button.dataset.tlsMode || 'none').toLowerCase();
    if (tcpFamilyField) {
      if (tcpModeRaw.endsWith('_ipv6')) {
        tcpFamilyField.value = 'ipv6';
      } else if (tcpModeRaw.endsWith('_ipv4')) {
        tcpFamilyField.value = 'ipv4';
      } else {
        tcpFamilyField.value = 'dual';
      }
    }
    const parsedTarget = parseHostPort(rawTarget);
    if (tcpHostField) {
      tcpHostField.value = parsedTarget.host;
    }
    if (tcpPortField) {
      tcpPortField.value = parsedTarget.port;
    }
  } else {
    if (tcpHostField) {
      tcpHostField.value = '';
    }
    if (tcpPortField) {
      tcpPortField.value = '';
    }
    if (tcpFamilyField) {
      tcpFamilyField.value = 'dual';
    }
  }
  if (monitorKind === 'dns') {
    const parsedTarget = parseDNSTarget(rawTarget);
    if (dnsHostField) {
      dnsHostField.value = parsedTarget.host;
    }
    if (dnsRecordTypeField) {
      selectDNSRecordType(dnsRecordTypeField, parsedTarget.recordType);
    }
    if (dnsServerField) {
      dnsServerField.value = parsedTarget.server;
    }
  } else {
    if (dnsHostField) {
      dnsHostField.value = '';
    }
    if (dnsRecordTypeField) {
      dnsRecordTypeField.value = 'mixed';
    }
    if (dnsServerField) {
      dnsServerField.value = '';
    }
  }
  if (monitorKind === 'sdns') {
    const parsedTarget = parseSDNSTarget(rawTarget);
    const parsedMode = parseSDNSMode(button.dataset.tlsMode || 'doh');
    if (sdnsHostField) {
      sdnsHostField.value = parsedTarget.host;
    }
    if (sdnsRecordTypeField) {
      selectDNSRecordType(sdnsRecordTypeField, parsedTarget.recordType);
    }
    if (sdnsTransportField) {
      sdnsTransportField.value = parsedMode.transport;
    }
    if (sdnsMethodField) {
      sdnsMethodField.value = parsedMode.method;
    }
    if (sdnsEndpointField) {
      sdnsEndpointField.value = parsedTarget.endpoint;
    }
    if (sdnsSNIField) {
      sdnsSNIField.value = parsedTarget.sni;
    }
    if (sdnsSkipCertField) {
      sdnsSkipCertField.checked = parsedMode.skipCert;
    }
    if (sdnsFamilyField) {
      sdnsFamilyField.value = parsedMode.family;
    }
  } else {
    if (sdnsHostField) {
      sdnsHostField.value = '';
    }
    if (sdnsRecordTypeField) {
      sdnsRecordTypeField.value = 'mixed';
    }
    if (sdnsTransportField) {
      sdnsTransportField.value = 'doh';
    }
    if (sdnsMethodField) {
      sdnsMethodField.value = 'post';
    }
    if (sdnsEndpointField) {
      sdnsEndpointField.value = '';
    }
    if (sdnsSNIField) {
      sdnsSNIField.value = '';
    }
    if (sdnsSkipCertField) {
      sdnsSkipCertField.checked = false;
    }
    if (sdnsFamilyField) {
      sdnsFamilyField.value = 'dual';
    }
  }
  if (monitorKind === 'smtp' || monitorKind === 'imap') {
    // Empty means verified TLS for mail; an unknown legacy value stays untouched so the
    // server rejects it instead of silently switching the protocol.
    const mailModeRaw = String(button.dataset.tlsMode || 'tls').toLowerCase();
    const mailModeBase = mailModeRaw.endsWith('_ipv4') || mailModeRaw.endsWith('_ipv6') || mailModeRaw.endsWith('_dual')
      ? mailModeRaw.replace(/_(ipv4|ipv6|dual)$/, '')
      : mailModeRaw;
    if (tlsModeField) {
      if (mailModeBase === 'tls_insecure') {
        tlsModeField.value = 'tls';
      } else if (mailModeBase === 'starttls_insecure') {
        tlsModeField.value = 'starttls';
      } else if (mailModeBase === 'none' || mailModeBase === 'tls' || mailModeBase === 'starttls') {
        tlsModeField.value = mailModeBase;
      } else {
        setTLSModeValue(tlsModeField, mailModeBase);
      }
    }
    if (mailVerifyField) {
      mailVerifyField.checked = (mailModeBase === 'tls_insecure' || mailModeBase === 'starttls_insecure');
    }
    if (mailFamilyField) {
      if (mailModeRaw.endsWith('_ipv6')) {
        mailFamilyField.value = 'ipv6';
      } else if (mailModeRaw.endsWith('_ipv4')) {
        mailFamilyField.value = 'ipv4';
      } else {
        mailFamilyField.value = 'dual';
      }
    }
    const parsedTarget = parseHostPort(rawTarget);
    if (mailHostField) {
      mailHostField.value = parsedTarget.host;
    }
    if (mailPortField) {
      mailPortField.value = parsedTarget.port;
    }
  } else {
    if (mailHostField) {
      mailHostField.value = '';
    }
    if (mailPortField) {
      mailPortField.value = '';
    }
    if (mailFamilyField) {
      mailFamilyField.value = 'dual';
    }
    if (mailVerifyField) {
      mailVerifyField.checked = false;
    }
  }
  if (monitorKind === 'udp') {
    const udpModeRaw = String(button.dataset.tlsMode || 'none').toLowerCase();
    const baseUDPMode = udpModeRaw.replace(/_(ipv4|ipv6|dual)$/, '');
    if (udpCheckField) {
      selectUDPCheck(udpCheckField, baseUDPMode === 'none' ? 'wireguard' : baseUDPMode);
    }
    if (udpFamilyField) {
      if (udpModeRaw.endsWith('_ipv6')) {
        udpFamilyField.value = 'ipv6';
      } else if (udpModeRaw.endsWith('_ipv4')) {
        udpFamilyField.value = 'ipv4';
      } else {
        udpFamilyField.value = 'dual';
      }
    }
    const parsedTarget = parseHostPort(rawTarget);
    if (udpHostField) {
      udpHostField.value = parsedTarget.host;
    }
    if (udpPortField) {
      udpPortField.value = parsedTarget.port || defaultUDPPortForCheck(udpCheckField?.value);
    }
  } else {
    if (udpCheckField) {
      udpCheckField.value = 'dns';
    }
    if (udpHostField) {
      udpHostField.value = '';
    }
    if (udpPortField) {
      udpPortField.value = defaultUDPPortForCheck('dns');
    }
    if (udpFamilyField) {
      udpFamilyField.value = 'dual';
    }
  }
  intervalField.value = button.dataset.interval || '60';
  timeoutField.value = button.dataset.timeout || '10';
  expectedStatusField.value = button.dataset.expectedStatus || '';
  expectedTextField.value = button.dataset.expectedText || '';
  if (checkModeField) checkModeField.value = button.dataset.checkMode === 'tls' ? 'tls' : 'http';
  if (httpMethodField) httpMethodField.value = (button.dataset.httpMethod || 'GET').toUpperCase();
  if (requestHeadersField) requestHeadersField.value = button.dataset.requestHeaders || '';
  if (requestBodyField) requestBodyField.value = button.dataset.requestBody || '';
  if (jsonPathField) jsonPathField.value = button.dataset.jsonPath || '';
  if (jsonPathExpectedField) jsonPathExpectedField.value = button.dataset.jsonPathExpected || '';
  if (promQueryField) promQueryField.value = button.dataset.promQuery || '';
  if (promExpectedValueField) promExpectedValueField.value = button.dataset.promExpectedValue || '';
  if (promComparisonField) promComparisonField.value = button.dataset.promComparison || 'eq';
  if (grpcServiceField) grpcServiceField.value = button.dataset.grpcService || '';
  const tlsModeInfo = parseTLSMode(button.dataset.tlsMode || defaultTLSMode);
  if (tlsModeInfo.base === 'none') {
    useHTTPSField.checked = false;
    verifyCertField.checked = false;
  } else if (isInsecureTLSBase(tlsModeInfo.base)) {
    useHTTPSField.checked = true;
    verifyCertField.checked = false;
  } else {
    useHTTPSField.checked = true;
    verifyCertField.checked = true;
  }
  enabledField.checked = button.dataset.enabled === '1';
  notifyField.checked = button.dataset.notifyOnRecovery === '1';
  if (retryCountField) retryCountField.value = button.dataset.retryCount || '0';
  if (retryIntervalField) retryIntervalField.value = button.dataset.retryInterval || '0';
  fillHeartbeat(button);
  fillAdvanced(button.dataset);
  applyKindRules();
  dialog.showModal();
  onDialogOpen('edit');
};
