import { patchBoardGroups, patchBoardSection } from './board-patch.js';
import { appBase, currentTrend } from './config.js';
import { bindDynamicDashboardListeners } from './dashboard-listeners.js';
import { applySafeGroupOptionsHTML, keepFocus, replaceSectionByID } from './dom-patch.js';
import { hasOpenDialog } from './dom-utils.js';
import { reformatLiveContent } from './formatting.js';
import {
  currentOpenActionMenus, currentOpenGroups, currentOpenMonitorDetails,
  restoreOpenActionMenus, restoreOpenGroups, restoreOpenMonitorDetails
} from './ui-state.js';

const liveSnapshotHashes = {
  stats: '',
  board: '',
  boardGroups: {},
  stateEvents: '',
  notificationEvents: '',
  groupOptions: ''
};

// Snapshot responses can arrive out of order (live tick vs. the refresh after a user
// action). Each request gets a generation; a response older than the last applied one
// would roll the board back and is dropped.
let snapshotRequestGeneration = 0;
let snapshotAppliedGeneration = 0;

// App icon badge (installed PWA): number of monitors that are currently down. The push
// handler in sw.js sets the same number while the app is closed.
const updateAppBadge = () => {
  if (typeof navigator.setAppBadge !== 'function') {
    return;
  }
  try {
    const downIDs = new Set();
    document.querySelectorAll('.monitor-card[data-status="status-DOWN"]').forEach((card) => {
      downIDs.add(card.getAttribute('data-monitor-id') || String(downIDs.size));
    });
    const result = downIDs.size > 0
      ? navigator.setAppBadge(downIDs.size)
      : (typeof navigator.clearAppBadge === 'function' ? navigator.clearAppBadge() : null);
    if (result && typeof result.catch === 'function') {
      result.catch(() => {});
    }
  } catch (_) {
  }
};

export async function applyLiveSnapshot(requestedParts = [], requestedBoardGroups = []) {
  if (hasOpenDialog()) {
    return false;
  }
  const generation = ++snapshotRequestGeneration;

  const parts = Array.isArray(requestedParts)
    ? requestedParts
      .map((value) => String(value || '').trim())
      .filter((value) => value.length > 0)
    : [];
  const boardGroups = Array.isArray(requestedBoardGroups)
    ? requestedBoardGroups
      .map((value) => String(value || '').trim())
      .filter((value) => value.length > 0)
    : [];
  const uniqueParts = Array.from(new Set(parts));
  const uniqueBoardGroups = Array.from(new Set(boardGroups));
  const snapshotURL = new URL(`${appBase}live/snapshot`, window.location.href);
  snapshotURL.searchParams.set('trend', currentTrend);
  if (uniqueParts.length > 0) {
    snapshotURL.searchParams.set('parts', uniqueParts.join(','));
  }
  if (uniqueParts.includes('board') && uniqueBoardGroups.length > 0) {
    uniqueBoardGroups.forEach((group) => snapshotURL.searchParams.append('board_groups', group));
  }

  const response = await fetch(snapshotURL.toString(), {
    method: 'GET',
    headers: { Accept: 'application/json' }
  });
  if (!response.ok) {
    // Throw so callers keep the pending parts and retry instead of dropping the update.
    throw new Error(`live snapshot request failed: ${response.status}`);
  }
  const payload = await response.json();
  if (!payload || typeof payload !== 'object') {
    return false;
  }
  if (generation < snapshotAppliedGeneration) {
    // A newer snapshot was applied while this one was on the wire.
    return false;
  }

  // Read what is open only now, right before the patch: the request above can take a while (a large
  // board, a slow link, the full resync after a reconnect). A menu or details the user opened while
  // it was in flight must survive the re-render, and one closed meanwhile must stay closed.
  const openGroupsBeforeUpdate = currentOpenGroups();
  const openActionMenusBeforeUpdate = currentOpenActionMenus();
  const openMonitorDetailsBeforeUpdate = currentOpenMonitorDetails();

  const restoreFocus = keepFocus();
  const updates = [];
  let boardReplaced = false;
  if (typeof payload.stats_hash === 'string' && payload.stats_hash !== liveSnapshotHashes.stats) {
    updates.push(replaceSectionByID('dashboard-live-stats', payload.stats_html));
    liveSnapshotHashes.stats = payload.stats_hash;
  }
  if (typeof payload.board_hash === 'string' && payload.board_html) {
    // Only the whole board says in which order the groups are and which ones are gone.
    if (payload.board_hash !== liveSnapshotHashes.board) {
      boardReplaced = patchBoardSection(payload.board_html);
      updates.push(boardReplaced);
      if (boardReplaced) {
        liveSnapshotHashes.board = payload.board_hash;
        liveSnapshotHashes.boardGroups = { ...payload.board_groups_hash };
      }
    }
  } else if (payload.board_groups_html && typeof payload.board_groups_html === 'object' && payload.board_groups_hash && typeof payload.board_groups_hash === 'object') {
    Object.entries(payload.board_groups_html).forEach(([group, html]) => {
      const hash = payload.board_groups_hash[group];
      if (typeof hash !== 'string' || hash === liveSnapshotHashes.boardGroups[group]) {
        return;
      }
      const groupReplaced = patchBoardGroups({ [group]: html });
      updates.push(groupReplaced);
      boardReplaced = boardReplaced || groupReplaced;
      if (groupReplaced) {
        liveSnapshotHashes.boardGroups[group] = hash;
        // The page no longer matches the last whole board: the next one must be applied even if
        // it is identical to that one (the group changed back while the connection was down).
        liveSnapshotHashes.board = '';
      }
    });
  }
  if (typeof payload.state_events_hash === 'string' && payload.state_events_hash !== liveSnapshotHashes.stateEvents) {
    updates.push(replaceSectionByID('dashboard-live-state-events', payload.state_events_html));
    liveSnapshotHashes.stateEvents = payload.state_events_hash;
    // The reader's page stays where it is; applyStateEventFilters clamps it to the
    // new row count. New events land on page 1, which is where a reader on page 1
    // already is — paging back into history must not be yanked to the front by
    // every incoming event.
  }
  if (typeof payload.notification_events_hash === 'string' && payload.notification_events_hash !== liveSnapshotHashes.notificationEvents) {
    updates.push(replaceSectionByID('dashboard-live-notification-events', payload.notification_events_html));
    liveSnapshotHashes.notificationEvents = payload.notification_events_hash;
  }

  const groupOptions = document.getElementById('monitor-group-options');
  if (groupOptions && typeof payload.group_options_html === 'string' && typeof payload.group_options_hash === 'string' && payload.group_options_hash !== liveSnapshotHashes.groupOptions) {
    if (applySafeGroupOptionsHTML(groupOptions, payload.group_options_html)) {
      liveSnapshotHashes.groupOptions = payload.group_options_hash;
    }
  }

  const changed = updates.some(Boolean);
  updateAppBadge();

  if (!changed) {
    return false;
  }

  bindDynamicDashboardListeners();
  reformatLiveContent();

  if (boardReplaced) {
    restoreOpenGroups(openGroupsBeforeUpdate);
    restoreOpenActionMenus(openActionMenusBeforeUpdate);
    restoreOpenMonitorDetails(openMonitorDetailsBeforeUpdate);
  }

  document.dispatchEvent(new CustomEvent('goup:board-updated'));
  restoreFocus();
  snapshotAppliedGeneration = generation;
  return true;
}

export function initSnapshot() {
  window.setTimeout(updateAppBadge, 0);

  // dashboard-board.js asks for a refresh after actions it performed via fetch.
  document.addEventListener('goup:refresh-board', () => {
    applyLiveSnapshot([]);
  });
}
