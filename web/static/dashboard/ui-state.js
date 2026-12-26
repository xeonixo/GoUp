import { appBase, dashboardStateOwner } from './config.js';

const dashboardStateScope = `${appBase || '/'}:${dashboardStateOwner}:${window.location.pathname}`;
const dashboardStateScrollKey = `goup.dashboard.scrollY:${dashboardStateScope}`;
const dashboardStateGroupsKey = `goup.dashboard.openGroups:${dashboardStateScope}`;
const dashboardStateDetailsKey = `goup.dashboard.openMonitorDetails:${dashboardStateScope}`;

export const currentOpenGroups = () => Array.from(document.querySelectorAll('.service-toggle[open]'))
  .map((element) => element.dataset.group || '')
  .filter(Boolean);

export const restoreOpenGroups = (groups) => {
  if (!Array.isArray(groups) || groups.length === 0) {
    return;
  }
  document.querySelectorAll('.service-toggle').forEach((toggle) => {
    const group = toggle.dataset.group || '';
    if (groups.includes(group)) {
      toggle.open = true;
    }
  });
};

export const currentOpenActionMenus = () => {
  const keys = [];
  document.querySelectorAll('.action-menu[open]').forEach((menu) => {
    const monitorCard = menu.closest('.monitor-card');
    if (monitorCard instanceof HTMLElement) {
      const monitorID = (monitorCard.dataset.monitorId || '').trim();
      if (monitorID) {
        keys.push(`monitor:${monitorID}`);
        return;
      }
    }

    const serviceCluster = menu.closest('.service-cluster');
    if (serviceCluster instanceof HTMLElement) {
      const groupName = (serviceCluster.dataset.group || '').trim();
      if (groupName) {
        keys.push(`group:${groupName}`);
      }
    }
  });
  return keys;
};

export const restoreOpenActionMenus = (keys) => {
  if (!Array.isArray(keys) || keys.length === 0) {
    return;
  }

  keys.forEach((key) => {
    if (typeof key !== 'string' || key.trim() === '') {
      return;
    }

    if (key.startsWith('monitor:')) {
      const monitorID = key.slice('monitor:'.length);
      if (!monitorID) {
        return;
      }
      const monitorCard = Array.from(document.querySelectorAll('.monitor-card'))
        .find((node) => (node.dataset.monitorId || '') === monitorID);
      const menu = monitorCard ? monitorCard.querySelector('.action-menu') : null;
      if (menu instanceof HTMLDetailsElement) {
        menu.open = true;
      }
      return;
    }

    if (key.startsWith('group:')) {
      const groupName = key.slice('group:'.length);
      if (!groupName) {
        return;
      }
      const serviceCluster = Array.from(document.querySelectorAll('.service-cluster'))
        .find((node) => (node.dataset.group || '') === groupName);
      const menu = serviceCluster ? serviceCluster.querySelector(':scope > .action-menu') : null;
      if (menu instanceof HTMLDetailsElement) {
        menu.open = true;
      }
    }
  });
};

export const currentOpenMonitorDetails = () => Array.from(document.querySelectorAll('.monitor-card-details[open]'))
  .map((details) => details.dataset.monitorDetails || '')
  .filter(Boolean);

export const restoreOpenMonitorDetails = (monitorIDs) => {
  const mobile = window.matchMedia('(max-width: 768px)').matches;
  const openIDs = Array.isArray(monitorIDs) ? monitorIDs : [];
  document.querySelectorAll('.monitor-card-details').forEach((details) => {
    details.open = mobile ? openIDs.includes(details.dataset.monitorDetails || '') : true;
  });
};

export const saveDashboardState = () => {
  try {
    sessionStorage.setItem(dashboardStateScrollKey, String(window.scrollY || window.pageYOffset || 0));
    localStorage.setItem(dashboardStateGroupsKey, JSON.stringify(currentOpenGroups()));
    localStorage.setItem(dashboardStateDetailsKey, JSON.stringify(currentOpenMonitorDetails()));
  } catch (_) {
  }
};

export const restoreDashboardState = () => {
  try {
    const openGroupsRaw = localStorage.getItem(dashboardStateGroupsKey);
    if (openGroupsRaw) {
      const openGroups = JSON.parse(openGroupsRaw);
      if (Array.isArray(openGroups)) {
        document.querySelectorAll('.service-toggle').forEach((toggle) => {
          const group = toggle.dataset.group || '';
          toggle.open = openGroups.includes(group);
        });
      }
    }
    const openDetailsRaw = localStorage.getItem(dashboardStateDetailsKey);
    if (openDetailsRaw) {
      restoreOpenMonitorDetails(JSON.parse(openDetailsRaw));
    } else {
      restoreOpenMonitorDetails([]);
    }
    const scrollRaw = sessionStorage.getItem(dashboardStateScrollKey);
    if (scrollRaw) {
      const scrollY = Number(scrollRaw);
      if (Number.isFinite(scrollY) && scrollY >= 0) {
        requestAnimationFrame(() => requestAnimationFrame(() => window.scrollTo(0, scrollY)));
      }
      sessionStorage.removeItem(dashboardStateScrollKey);
    }
  } catch (_) {
  }
};
