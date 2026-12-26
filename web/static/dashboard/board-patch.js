import { parseFragmentRoot, patchMonitorGrid, replaceSectionByID } from './dom-patch.js';

const patchServiceCluster = (currentCluster, nextCluster) => {
  if (!(currentCluster instanceof Element) || !(nextCluster instanceof Element)) {
    return false;
  }

  let changed = false;
  const patchAttr = (currentElement, nextElement, attributeName) => {
    const currentValue = currentElement.getAttribute(attributeName) || '';
    const nextValue = nextElement.getAttribute(attributeName) || '';
    if (currentValue === nextValue) {
      return false;
    }
    if (nextValue === '') {
      currentElement.removeAttribute(attributeName);
    } else {
      currentElement.setAttribute(attributeName, nextValue);
    }
    return true;
  };

  // The header holds no controls, so it is replaced as a whole. Compare with the last server version:
  // the live one differs as soon as a broken icon was hidden.
  const currentSummary = currentCluster.querySelector('.service-cluster-header');
  const nextSummary = nextCluster.querySelector('.service-cluster-header');
  if (currentSummary && nextSummary && currentSummary.serverHTML !== nextSummary.innerHTML) {
    currentSummary.serverHTML = nextSummary.innerHTML;
    currentSummary.innerHTML = nextSummary.innerHTML;
    changed = true;
  }

  const currentSettings = currentCluster.querySelector('.group-settings');
  const nextSettings = nextCluster.querySelector('.group-settings');
  if (currentSettings && nextSettings && patchAttr(currentSettings, nextSettings, 'data-icon-slug')) {
    changed = true;
  }

  const currentGrid = currentCluster.querySelector(':scope > .monitor-grid');
  // Either the trend button or the "no monitors" note sits between the header and the grid.
  const currentTrend = currentCluster.querySelector(':scope > .service-summary-trend, :scope > p');
  const nextTrend = nextCluster.querySelector(':scope > .service-summary-trend, :scope > p');
  if (currentTrend?.matches('button') && nextTrend?.matches('button')) {
    ['data-monitor-name', 'data-monitor-kind', 'data-target', 'data-status', 'data-uptime', 'data-trend-label', 'data-last-check', 'data-last-message', 'data-executor', 'aria-label'].forEach((attributeName) => {
      if (patchAttr(currentTrend, nextTrend, attributeName)) {
        changed = true;
      }
    });

    const currentTrendBars = currentTrend.querySelector('.trend-bars');
    const nextTrendBars = nextTrend.querySelector('.trend-bars');
    if (currentTrendBars && nextTrendBars && currentTrendBars.innerHTML !== nextTrendBars.innerHTML) {
      currentTrendBars.innerHTML = nextTrendBars.innerHTML;
      changed = true;
    }
  } else if (currentTrend && nextTrend && currentTrend.outerHTML !== nextTrend.outerHTML) {
    currentTrend.replaceWith(nextTrend.cloneNode(true));
    changed = true;
  }

  const nextGrid = nextCluster.querySelector(':scope > .monitor-grid');
  if (currentGrid && nextGrid) {
    if (patchMonitorGrid(currentGrid, nextGrid)) {
      changed = true;
    }
  } else if (currentCluster.outerHTML !== nextCluster.outerHTML) {
    currentCluster.replaceWith(nextCluster.cloneNode(true));
    return true;
  }

  return changed;
};

export const patchBoardSection = (html) => {
  const currentBoard = document.getElementById('dashboard-live-board');
  const nextBoard = parseFragmentRoot(html);
  if (!(currentBoard instanceof Element) || !(nextBoard instanceof Element)) {
    return false;
  }

  const currentList = currentBoard.querySelector('.service-group-list');
  const nextList = nextBoard.querySelector('.service-group-list');
  if (!(currentList instanceof Element) || !(nextList instanceof Element)) {
    return replaceSectionByID('dashboard-live-board', html);
  }

  let changed = false;
  const currentClusters = Array.from(currentList.querySelectorAll(':scope > .service-cluster'));
  const nextClusters = Array.from(nextList.querySelectorAll(':scope > .service-cluster'));
  const currentByGroup = new Map(currentClusters.map((cluster) => [cluster.dataset.group || '', cluster]));
  const nextGroups = new Set(nextClusters.map((cluster) => cluster.dataset.group || ''));

  currentClusters.forEach((cluster) => {
    const key = cluster.dataset.group || '';
    if (!nextGroups.has(key)) {
      cluster.remove();
      changed = true;
    }
  });

  nextClusters.forEach((nextCluster, index) => {
    const key = nextCluster.dataset.group || '';
    if (!key) {
      return;
    }
    const currentCluster = currentByGroup.get(key);
    if (!currentCluster) {
      const ordered = Array.from(currentList.querySelectorAll(':scope > .service-cluster'));
      const reference = ordered[index] || null;
      currentList.insertBefore(nextCluster.cloneNode(true), reference);
      changed = true;
      return;
    }

    if (patchServiceCluster(currentCluster, nextCluster)) {
      changed = true;
    }

    const orderedAfter = Array.from(currentList.querySelectorAll(':scope > .service-cluster'));
    const currentNode = orderedAfter.find((node) => (node.dataset.group || '') === key);
    if (!currentNode) {
      return;
    }
    if (orderedAfter[index] !== currentNode) {
      currentList.insertBefore(currentNode, orderedAfter[index] || null);
      changed = true;
    }
  });

  const currentBoardClasses = currentBoard.className || '';
  const nextBoardClasses = nextBoard.className || '';
  if (currentBoardClasses !== nextBoardClasses) {
    currentBoard.className = nextBoardClasses;
    changed = true;
  }

  return changed;
};

export const patchBoardGroups = (groupsHTML) => {
  if (!groupsHTML || typeof groupsHTML !== 'object' || Array.isArray(groupsHTML)) {
    return false;
  }

  const currentBoard = document.getElementById('dashboard-live-board');
  if (!(currentBoard instanceof Element)) {
    return false;
  }
  const currentList = currentBoard.querySelector('.service-group-list');
  if (!(currentList instanceof Element)) {
    return false;
  }

  let changed = false;
  Object.entries(groupsHTML).forEach(([groupName, html]) => {
    if (typeof groupName !== 'string' || groupName.trim() === '') {
      return;
    }
    const nextCluster = parseFragmentRoot(html);
    if (!(nextCluster instanceof Element)) {
      return;
    }

    const currentCluster = Array.from(currentList.querySelectorAll(':scope > .service-cluster'))
      .find((cluster) => (cluster.dataset.group || '') === groupName);

    if (!currentCluster) {
      currentList.appendChild(nextCluster.cloneNode(true));
      changed = true;
      return;
    }

    if (patchServiceCluster(currentCluster, nextCluster)) {
      changed = true;
    }
  });

  return changed;
};
