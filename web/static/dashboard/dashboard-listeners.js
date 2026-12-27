import { appBase, currentTrend, isAdmin } from './config.js';
import { closeActionMenus } from './dom-utils.js';
import { bindDragDrop } from './drag-drop.js';
import {
  applyNotificationEventPagination, applyStateEventFilters, bindNotificationEventListeners,
  bindStateEventListeners
} from './events-table.js';
import { cycleLabels, updateMonitorCycleIndicators } from './formatting.js';
import { openGroupDialog } from './group-icon.js';
import { scheduleLiveReload } from './live.js';
import { openEdit } from './monitor-dialog.js';
import { postForm } from './requests.js';
import { S, manualCheckInFlight } from './state.js';
import { openTrendDetail } from './trend-detail.js';
import { saveDashboardState } from './ui-state.js';

let globalDashboardListenersBound = false;
export const bindGlobalDashboardListeners = () => {
  if (globalDashboardListenersBound) {
    return;
  }
  globalDashboardListenersBound = true;
  document.addEventListener('click', (event) => {
    const target = event.target;
    if (!(target instanceof Element)) {
      closeActionMenus();
      return;
    }
    if (!target.closest('.action-menu')) {
      closeActionMenus();
    }
  });
};

export const bindDynamicDashboardListeners = () => {
  document.querySelectorAll('.monitor-card-details').forEach((details) => {
    if (details.dataset.boundMonitorDetails === '1') {
      return;
    }
    details.dataset.boundMonitorDetails = '1';
    details.addEventListener('toggle', saveDashboardState);
  });

  document.querySelectorAll('.edit-monitor').forEach((button) => {
    if (button.dataset.boundEditMonitor === '1') {
      return;
    }
    button.dataset.boundEditMonitor = '1';
    button.addEventListener('click', () => openEdit(button));
  });

  document.querySelectorAll('.group-settings').forEach((button) => {
    if (button.dataset.boundGroupSettings === '1') {
      return;
    }
    button.dataset.boundGroupSettings = '1';
    button.addEventListener('click', () => openGroupDialog(button));
  });

  // The keyboard and touch way to do what dragging a group does.
  document.querySelectorAll('.group-move').forEach((button) => {
    if (button.dataset.boundGroupMove === '1') {
      return;
    }
    button.dataset.boundGroupMove = '1';
    button.addEventListener('click', async () => {
      const cluster = button.closest('.service-cluster');
      // The server puts the dragged group in front of the target, so "down" moves the next one up.
      const [dragged, target] = button.dataset.direction === 'up'
        ? [cluster, cluster.previousElementSibling]
        : [cluster.nextElementSibling, cluster];
      if (!dragged || !target) {
        return;
      }
      await postForm(`${appBase}groups/reorder`, {
        dragged_group: dragged.dataset.group,
        target_group: target.dataset.group,
        trend: currentTrend
      });
      document.dispatchEvent(new CustomEvent('goup:refresh-board'));
    });
  });

  document.querySelectorAll('.action-menu').forEach((menu) => {
    if (menu.dataset.boundActionMenu !== '1') {
      menu.dataset.boundActionMenu = '1';
      menu.addEventListener('toggle', () => {
        const list = menu.querySelector('.action-menu-list');
        if (!menu.open) {
          delete menu.dataset.restored;
          menu.classList.remove('is-up');
          return;
        }
        closeActionMenus(menu);
        // Open upwards when the list would leave the viewport and there is more room above.
        menu.classList.remove('is-up');
        const rect = list?.getBoundingClientRect();
        if (rect && rect.bottom > window.innerHeight - 8 && menu.getBoundingClientRect().top - rect.height > 64) {
          menu.classList.add('is-up');
        }
      });
      menu.addEventListener('click', (event) => {
        event.stopPropagation();
      });
    }
  });

  document.querySelectorAll('.action-menu-trigger, .action-menu-list').forEach((element) => {
    if (element.dataset.boundActionMenuClick === '1') {
      return;
    }
    element.dataset.boundActionMenuClick = '1';
    element.addEventListener('click', (event) => {
      event.stopPropagation();
    });
  });

  document.querySelectorAll(`form[action^="${appBase}"]`).forEach((form) => {
    if (form.dataset.boundDashboardSubmit === '1') {
      return;
    }
    form.dataset.boundDashboardSubmit = '1';
    form.addEventListener('submit', saveDashboardState);
  });

  document.querySelectorAll('.trend-range-toggle a').forEach((link) => {
    if (link.dataset.boundTrendLink === '1') {
      return;
    }
    link.dataset.boundTrendLink = '1';
    link.addEventListener('click', saveDashboardState);
  });

  document.querySelectorAll('.service-toggle').forEach((toggle) => {
    if (toggle.dataset.boundClusterToggle === '1') {
      return;
    }
    toggle.dataset.boundClusterToggle = '1';
    toggle.addEventListener('toggle', saveDashboardState);
  });

  document.querySelectorAll('.group-icon').forEach((image) => {
    if (image.dataset.boundGroupIconError === '1') {
      return;
    }
    image.dataset.boundGroupIconError = '1';
    image.addEventListener('error', () => {
      image.hidden = true;
    });
  });

  document.querySelectorAll('.trend-trigger').forEach((button) => {
    if (button.dataset.boundTrendTrigger === '1') {
      return;
    }
    button.dataset.boundTrendTrigger = '1';
    button.addEventListener('click', () => openTrendDetail(button));
  });

  document.querySelectorAll('.monitor-cycle-trigger').forEach((button) => {
    if (button.dataset.boundCycleTrigger === '1') {
      return;
    }
    button.dataset.boundCycleTrigger = '1';
    button.addEventListener('click', async (event) => {
      event.preventDefault();
      event.stopPropagation();
      if (!(button instanceof HTMLButtonElement)) {
        return;
      }
      const monitorID = Number.parseInt(button.dataset.checkMonitorId || '', 10);
      if (!Number.isFinite(monitorID) || monitorID <= 0) {
        return;
      }
      if (manualCheckInFlight.has(monitorID)) {
        return;
      }

      manualCheckInFlight.add(monitorID);
      button.classList.add('is-active');
      const focused = document.activeElement === button;
      button.disabled = true;
      button.title = cycleLabels.checking;

      try {
        const response = await postForm(`${appBase}monitors/check-now`, { id: monitorID });
        if (!response.ok) {
          throw new Error(`manual check failed with HTTP ${response.status}`);
        }
        const payload = await response.json().catch(() => ({}));
        if (!payload || payload.ok !== true) {
          throw new Error('manual check response invalid');
        }

        S.livePendingParts.add('stats');
        S.livePendingParts.add('board');
        S.livePendingParts.add('state_events');
        scheduleLiveReload();
      } catch (error) {
        console.error('manual monitor check failed', error);
      } finally {
        manualCheckInFlight.delete(monitorID);
        button.disabled = false;
        updateMonitorCycleIndicators(document);
        // Disabling the button dropped the focus.
        if (focused && document.activeElement === document.body) {
          button.focus();
        }
      }
    });
  });

  if (isAdmin) {
    bindDragDrop();
  }

  bindStateEventListeners();
  applyStateEventFilters();
  bindNotificationEventListeners();
  applyNotificationEventPagination();
};
