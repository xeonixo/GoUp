// WebSocket live connection and throttled snapshot reloads.

import { appBase, currentTrend } from './config.js';
import { hasOpenDialog } from './dom-utils.js';
import { liveConnectionIndicator } from './dom.js';
import { tr } from './i18n.js';
import { applyLiveSnapshot } from './snapshot.js';
import { S } from './state.js';

let liveReloadTimer = null;

// Parts that make up a complete dashboard view; used to resync after a reconnect.
const allLiveParts = ['stats', 'board', 'state_events', 'notification_events', 'group_options'];
const clockFormatter = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });

// When the page last received live data. The staleness banner uses it while disconnected.
let liveDataAt = Date.now();
// A reconnect gets no change messages for the gap, so the next open reloads everything.
let resyncOnOpen = false;
// Once the session ended the page is stale for good; the banner then offers the login.
let sessionExpired = false;

const showStalenessBanner = (visible) => {
  const banner = document.getElementById('live-staleness');
  if (!(banner instanceof HTMLElement)) {
    return;
  }
  if (!visible && !sessionExpired) {
    banner.hidden = true;
    banner.textContent = '';
    return;
  }
  const time = clockFormatter.format(new Date(liveDataAt));
  if (sessionExpired) {
    banner.replaceChildren(document.createTextNode(`${tr('liveSessionExpired', 'Session expired · data from {time}', { time })} `));
    const link = document.createElement('a');
    link.href = `${appBase}login`;
    link.target = '_blank';
    link.rel = 'noopener';
    link.textContent = tr('liveLogin', 'Log in again');
    banner.appendChild(link);
    banner.hidden = false;
    return;
  }
  banner.textContent = tr('liveStale', 'No connection · data from {time}', { time });
  banner.hidden = false;
};

const setLiveConnectionState = (state) => {
  showStalenessBanner(state === 'disconnected');
  if (!(liveConnectionIndicator instanceof HTMLElement)) {
    return;
  }
  liveConnectionIndicator.classList.remove('is-connected', 'is-connecting', 'is-disconnected');

  let label = tr('liveDisconnected', 'Live connection disconnected');
  if (state === 'connected') {
    liveConnectionIndicator.classList.add('is-connected');
    label = tr('liveConnected', 'Live connection active');
  } else if (state === 'connecting') {
    liveConnectionIndicator.classList.add('is-connecting');
    label = tr('liveConnecting', 'Live connection is being established');
  } else {
    liveConnectionIndicator.classList.add('is-disconnected');
  }

  const text = liveConnectionIndicator.querySelector('.live-connection-text');
  const word = liveConnectionIndicator.dataset[`${state === 'connected' || state === 'connecting' ? state : 'disconnected'}Text`];
  if (text && word) {
    text.textContent = word;
  }
  liveConnectionIndicator.setAttribute('aria-label', label);
  liveConnectionIndicator.setAttribute('title', label);
};

export const scheduleLiveReload = () => {
  if (!S.liveUpdatesEnabled) {
    return;
  }
  if (liveReloadTimer !== null) {
    return;
  }
  liveReloadTimer = window.setTimeout(() => {
    liveReloadTimer = null;
    if (!S.liveUpdatesEnabled) {
      return;
    }
    if (hasOpenDialog()) {
      scheduleLiveReload();
      return;
    }

    const now = Date.now();
    if (now - S.liveLastReloadAt < 2000) {
      scheduleLiveReload();
      return;
    }

    if (!S.liveSnapshotInFlight) {
      S.liveSnapshotInFlight = true;
      const requestedParts = Array.from(S.livePendingParts);
      const requestWholeBoard = S.livePendingBoardAll;
      const requestedBoardGroups = requestWholeBoard ? [] : Array.from(S.livePendingBoardGroups);
      S.livePendingParts = new Set();
      S.livePendingBoardGroups = new Set();
      S.livePendingBoardAll = false;
      applyLiveSnapshot(requestedParts, requestedBoardGroups).then(() => {
        liveDataAt = Date.now();
        S.liveSnapshotInFlight = false;
        S.liveLastReloadAt = Date.now();
        if (S.livePendingParts.size > 0 || S.livePendingBoardGroups.size > 0 || S.livePendingBoardAll) {
          scheduleLiveReload();
        }
      }).catch(() => {
        S.liveSnapshotInFlight = false;
        requestedParts.forEach((part) => S.livePendingParts.add(part));
        if (requestWholeBoard) {
          S.livePendingBoardAll = true;
          S.livePendingBoardGroups.clear();
        } else if (!S.livePendingBoardAll) {
          requestedBoardGroups.forEach((groupName) => S.livePendingBoardGroups.add(groupName));
        }
        scheduleLiveReload();
      });
      return;
    }

    scheduleLiveReload();
  }, 500);
};

const queueLiveReconnect = () => {
  if (!S.liveUpdatesEnabled || S.liveReconnectTimer !== null) {
    return;
  }
  const delay = S.liveReconnectDelayMS;
  S.liveReconnectTimer = window.setTimeout(() => {
    S.liveReconnectTimer = null;
    connectLiveUpdates();
  }, delay);
  S.liveReconnectDelayMS = Math.min(S.liveReconnectDelayMS * 2, 15000);
};

export const connectLiveUpdates = () => {
  if (!S.liveUpdatesEnabled || typeof window.WebSocket !== 'function') {
    setLiveConnectionState('disconnected');
    return;
  }
  setLiveConnectionState('connecting');
  const wsURL = new URL(`${appBase}live?trend=${encodeURIComponent(currentTrend)}`, window.location.href);
  wsURL.protocol = wsURL.protocol === 'https:' ? 'wss:' : 'ws:';
  let wasConnected = false;

  try {
    S.liveSocket = new window.WebSocket(wsURL.toString());
  } catch (_) {
    setLiveConnectionState('disconnected');
    queueLiveReconnect();
    return;
  }

  S.liveSocket.addEventListener('open', () => {
    wasConnected = true;
    setLiveConnectionState('connected');
    liveDataAt = Date.now();
    S.liveReconnectDelayMS = 1000;
    if (resyncOnOpen) {
      // The server starts a new baseline on connect, so changes from the gap are never sent.
      resyncOnOpen = false;
      allLiveParts.forEach((part) => S.livePendingParts.add(part));
      S.livePendingBoardAll = true;
      S.livePendingBoardGroups.clear();
      scheduleLiveReload();
    }
  });

  S.liveSocket.addEventListener('message', (event) => {
    try {
      const payload = JSON.parse(event.data);
      if (payload?.type === 'session_expired') {
        S.liveUpdatesEnabled = false;
        sessionExpired = true;
        document.dispatchEvent(new CustomEvent('goup:session-expired'));
        // An open dialog keeps its input; the banner and the dialog offer the login instead.
        if (!hasOpenDialog()) {
          window.location.href = `${appBase}login`;
        }
        showStalenessBanner(true);
        return;
      }
      if (payload?.type === 'refresh') {
        const parts = Array.isArray(payload.parts) ? payload.parts
          .filter((part) => typeof part === 'string' && part.trim() !== '')
          .map((part) => part.trim()) : [];
        const requestAllParts = parts.length === 0;
        const pendingParts = requestAllParts ? allLiveParts : parts;
        pendingParts.forEach((part) => S.livePendingParts.add(part));
        const boardGroups = Array.isArray(payload.board_groups) ? payload.board_groups
          .filter((groupName) => typeof groupName === 'string' && groupName.trim() !== '')
          .map((groupName) => groupName.trim()) : [];
        if (requestAllParts || parts.includes('board')) {
          if (boardGroups.length === 0) {
            S.livePendingBoardAll = true;
            S.livePendingBoardGroups.clear();
          } else if (!S.livePendingBoardAll) {
            boardGroups.forEach((groupName) => S.livePendingBoardGroups.add(groupName));
          }
        }
        scheduleLiveReload();
      }
    } catch (_) {
    }
  });

  S.liveSocket.addEventListener('error', () => {
    setLiveConnectionState('disconnected');
    try {
      S.liveSocket?.close();
    } catch (_) {
    }
  });

  S.liveSocket.addEventListener('close', () => {
    setLiveConnectionState('disconnected');
    S.liveSocket = null;
    S.liveSnapshotInFlight = false;
    if (wasConnected) {
      resyncOnOpen = true;
    }
    if (!wasConnected) {
      window.fetch(window.location.href, { redirect: 'follow', credentials: 'include' })
        .then((resp) => {
          if (resp.url && resp.url.includes('/login')) {
            S.liveUpdatesEnabled = false;
            window.location.href = resp.url;
          } else {
            queueLiveReconnect();
          }
        })
        .catch(() => queueLiveReconnect());
      return;
    }
    queueLiveReconnect();
  });
};

export function initLive() {
  window.addEventListener('beforeunload', () => {
    S.liveUpdatesEnabled = false;
    setLiveConnectionState('disconnected');
    if (S.liveReconnectTimer !== null) {
      window.clearTimeout(S.liveReconnectTimer);
      S.liveReconnectTimer = null;
    }
    if (liveReloadTimer !== null) {
      window.clearTimeout(liveReloadTimer);
      liveReloadTimer = null;
    }
    if (S.liveSocket) {
      try {
        S.liveSocket.close();
      } catch (_) {
      }
      S.liveSocket = null;
    }
  });

  connectLiveUpdates();
}
