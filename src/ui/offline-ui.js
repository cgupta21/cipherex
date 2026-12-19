const SW_SCOPE = './';

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`;
}

function requestId() {
  return `offline-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

/**
 * Choose which service worker instance should receive an offline control message.
 * APPLY_UPDATE must reach the waiting worker itself so its skipWaiting() promotes
 * the new version rather than being ignored by the already-active worker.
 */
export function selectWorkerForMessage(registration, controller, type) {
  if (type === 'APPLY_UPDATE') {
    return (
      registration?.waiting ??
      registration?.active ??
      registration?.installing ??
      controller ??
      null
    );
  }
  return (
    registration?.active ?? registration?.waiting ?? registration?.installing ?? controller ?? null
  );
}

export function initOfflineUI({ announce } = {}) {
  const toggle = document.getElementById('offline-toggle');
  const panel = document.getElementById('offline-panel');
  if (!toggle || !panel) return { refresh: async () => {}, setOperationActive: () => {} };

  const statusEl = document.getElementById('offline-status');
  const detailEl = document.getElementById('offline-detail');
  const progressEl = document.getElementById('offline-progress');
  const progressBar = document.getElementById('offline-progress-bar');
  const progressText = document.getElementById('offline-progress-text');
  const enableBtn = document.getElementById('offline-enable');
  const retryBtn = document.getElementById('offline-retry');
  const applyBtn = document.getElementById('offline-apply');
  const clearBtn = document.getElementById('offline-clear');
  const installBtn = document.getElementById('offline-install');
  const storageEl = document.getElementById('offline-storage');
  const closeBtn = document.getElementById('offline-close');
  const badge = document.getElementById('offline-badge');
  const toggleLabel = document.getElementById('offline-toggle-label');

  const state = {
    supported: false,
    registration: null,
    status: null,
    preparing: false,
    preparingStartedAt: null,
    updateAvailable: false,
    installPrompt: null,
    activeOperation: false,
    pendingReload: false,
    lastCheck: 0,
  };

  const pending = new Map();

  function setBusy(busy) {
    for (const button of [enableBtn, retryBtn, applyBtn, clearBtn]) {
      if (button) button.disabled = busy || state.activeOperation;
    }
  }

  function postActiveState() {
    const message = { type: 'SET_ACTIVE', active: state.activeOperation };
    const target = state.registration?.active ?? navigator.serviceWorker?.controller;
    if (target) {
      try {
        target.postMessage(message);
      } catch {
        // Ignore workers that are transitioning or unavailable.
      }
    }
  }

  function handleOperationEvent(event) {
    state.activeOperation = Boolean(event.detail?.active);
    setBusy(false);
    render();
    postActiveState();
  }

  function render() {
    const status = state.status;
    const manifest = status?.manifest ?? null;
    const swState = status?.state ?? null;

    if (!state.supported) {
      statusEl.textContent = 'Offline support is unavailable in this browser.';
      statusEl.dataset.state = 'unsupported';
      detailEl.textContent =
        'Enable service workers and a secure (HTTPS or localhost) context to use offline mode.';
      progressEl.hidden = true;
      enableBtn.hidden = true;
      retryBtn.hidden = true;
      applyBtn.hidden = true;
      clearBtn.hidden = true;
      installBtn.hidden = true;
      badge.hidden = true;
      toggleLabel.textContent = 'Offline';
      return;
    }

    if (state.preparing) {
      statusEl.textContent = 'Preparing offline assets…';
      statusEl.dataset.state = 'preparing';
      progressEl.hidden = false;
      enableBtn.hidden = true;
      retryBtn.hidden = true;
      applyBtn.hidden = true;
      clearBtn.hidden = true;
      installBtn.hidden = true;
      badge.hidden = false;
      badge.textContent = '…';
      toggleLabel.textContent = 'Preparing';
    } else if (status?.offline) {
      statusEl.textContent = swState?.fullReady
        ? 'Offline · full offline ready'
        : 'Offline · incomplete cache';
      statusEl.dataset.state = swState?.fullReady ? 'ready' : 'incomplete';
      progressEl.hidden = true;
      enableBtn.hidden = false;
      enableBtn.textContent = swState?.fullReady
        ? 'Re-prepare offline assets'
        : 'Enable Full Offline Mode';
      retryBtn.hidden = !swState?.fullReady && !swState?.lastError;
      applyBtn.hidden = !state.updateAvailable;
      clearBtn.hidden = false;
      installBtn.hidden = true;
      badge.hidden = false;
      badge.textContent = 'OFFLINE';
      toggleLabel.textContent = 'Offline';
    } else if (swState?.fullReady) {
      statusEl.textContent = 'Full offline mode ready';
      statusEl.dataset.state = 'ready';
      progressEl.hidden = true;
      enableBtn.hidden = false;
      enableBtn.textContent = 'Re-prepare offline assets';
      retryBtn.hidden = true;
      applyBtn.hidden = !state.updateAvailable;
      clearBtn.hidden = false;
      installBtn.hidden = false;
      badge.hidden = false;
      badge.textContent = 'READY';
      toggleLabel.textContent = 'Offline ready';
    } else if (state.updateAvailable) {
      statusEl.textContent = 'Update available';
      statusEl.dataset.state = 'update';
      progressEl.hidden = true;
      enableBtn.hidden = false;
      enableBtn.textContent = 'Enable Full Offline Mode';
      retryBtn.hidden = true;
      applyBtn.hidden = false;
      clearBtn.hidden = false;
      installBtn.hidden = false;
      badge.hidden = false;
      badge.textContent = 'UPDATE';
      toggleLabel.textContent = 'Update available';
    } else if (swState?.lastError) {
      statusEl.textContent = 'Offline cache incomplete';
      statusEl.dataset.state = 'incomplete';
      progressEl.hidden = true;
      enableBtn.hidden = false;
      enableBtn.textContent = 'Enable Full Offline Mode';
      retryBtn.hidden = false;
      applyBtn.hidden = !state.updateAvailable;
      clearBtn.hidden = false;
      installBtn.hidden = false;
      badge.hidden = false;
      badge.textContent = 'CHECK';
      toggleLabel.textContent = 'Offline incomplete';
    } else {
      statusEl.textContent = 'Offline not prepared';
      statusEl.dataset.state = 'idle';
      progressEl.hidden = true;
      enableBtn.hidden = false;
      enableBtn.textContent = 'Enable Full Offline Mode';
      retryBtn.hidden = true;
      applyBtn.hidden = !state.updateAvailable;
      clearBtn.hidden = false;
      installBtn.hidden = false;
      badge.hidden = true;
      toggleLabel.textContent = 'Offline';
    }

    const parts = [];
    if (manifest) {
      parts.push(
        `${manifest.assetCount} assets · ${formatBytes(manifest.totalBytes)} required for full offline`
      );
    }
    if (swState?.fullReady) {
      parts.push(
        `Full offline prepared${swState.totalFiles ? ` · ${swState.totalFiles} files` : ''}`
      );
    } else if (swState?.shellReady) {
      parts.push('Application shell cached; heavy processing assets not downloaded');
    } else {
      parts.push('No application assets cached yet');
    }
    if (state.updateAvailable) parts.push('A new application version is waiting');
    if (status?.incomplete)
      parts.push(
        `Missing ${status.incomplete.missing} or corrupt ${status.incomplete.corrupt} cached files`
      );
    detailEl.textContent = parts.join(' · ');

    if (state.preparing && progressText) {
      progressText.textContent = `${progressEl.dataset.percent ?? 0}% · ${progressEl.dataset.files ?? 0} files`;
    }
    if (storageEl) {
      const usage = status?.storage?.usage;
      const quota = status?.storage?.quota;
      storageEl.textContent =
        usage !== null
          ? `Browser storage estimate: ${formatBytes(usage)}${quota !== null ? ` of ${formatBytes(quota)}` : ''}. Browser-managed storage may be evicted under pressure.`
          : 'Browser storage estimate is unavailable.';
    }
    setBusy(state.preparing || state.activeOperation);
    if (toggleLabel) {
      toggle.setAttribute('aria-label', `Offline support: ${statusEl.textContent}`);
    }
  }

  function setProgress(progress) {
    if (!progressEl) return;
    progressEl.hidden = false;
    const percent = Math.max(0, Math.min(100, Math.round(progress.percent ?? 0)));
    progressBar.style.width = `${percent}%`;
    progressEl.dataset.percent = String(percent);
    progressEl.dataset.files = `${progress.completedFiles ?? 0}/${progress.totalFiles ?? 0} files`;
    if (progressText) {
      progressText.textContent = `${percent}% · ${progress.completedFiles ?? 0}/${progress.totalFiles ?? 0} files · ${formatBytes(
        (progress.completedBytes ?? 0) + (progress.skippedBytes ?? 0)
      )} of ${formatBytes(progress.totalBytes ?? 0)}`;
    }
  }

  function send(type, extra = {}) {
    return new Promise((resolvePromise, rejectPromise) => {
      const id = requestId();
      pending.set(id, {
        resolve: (message) => {
          if (message?.type === 'OFFLINE_ERROR')
            rejectPromise(new Error(message.message ?? 'Offline operation failed.'));
          else resolvePromise(message);
        },
      });
      const worker = selectWorkerForMessage(
        state.registration,
        navigator.serviceWorker?.controller,
        type
      );
      if (!worker) {
        pending.delete(id);
        rejectPromise(new Error('Service worker is not ready.'));
        return;
      }
      worker.postMessage({ type, requestId: id, ...extra });
      setTimeout(() => {
        if (pending.has(id)) {
          pending.delete(id);
          rejectPromise(new Error('Timed waiting for the service worker.'));
        }
      }, 30000);
    });
  }

  function handleStatus(message) {
    state.status = message;
    state.supported = Boolean(message.supported);
    state.updateAvailable = Boolean(message.updateAvailable);
    if (message.state?.lastError && !state.preparing) {
      state.lastError = message.state.lastError;
    }
    render();
  }

  function handleMessage(event) {
    const data = event.data ?? {};
    const request = pending.get(data.requestId);
    if (request && data.type !== 'OFFLINE_PROGRESS') {
      pending.delete(data.requestId);
      request.resolve(data);
    }
    if (data.type === 'OFFLINE_PROGRESS') {
      state.preparing = true;
      setProgress(data);
      render();
      return;
    }
    if (data.type === 'OFFLINE_READY') {
      state.preparing = false;
      state.preparingStartedAt = null;
      if (progressEl) progressEl.hidden = true;
      state.status = {
        ...(state.status ?? {}),
        state: { ...(state.status?.state ?? {}), fullReady: true },
      };
      void checkStatus();
      announce?.('Full offline mode is ready.');
      return;
    }
    if (data.type === 'OFFLINE_ERROR') {
      state.preparing = false;
      state.preparingStartedAt = null;
      if (progressEl) progressEl.hidden = true;
      announce?.(data.message ?? 'Offline preparation failed.');
      void checkStatus();
      return;
    }
    if (data.type === 'OFFLINE_STATUS') {
      handleStatus({ ...data, updateAvailable: state.updateAvailable });
      return;
    }
    if (data.type === 'UPDATE_BLOCKED' || data.type === 'CACHE_CLEAR_BLOCKED') {
      announce?.('Cannot change the offline cache while an operation is active.');
      return;
    }
    if (data.type === 'CACHE_CLEARED') {
      announce?.('Offline cache cleared.');
      state.pendingReload = true;
      void checkStatus();
      return;
    }
    if (data.type === 'SW_ACTIVATED' || data.type === 'UPDATE_APPLIED') {
      if (state.pendingReload && !state.activeOperation) {
        state.pendingReload = false;
        window.location.reload();
        return;
      }
      void checkStatus();
    }
  }

  async function checkStatus() {
    if (!state.supported && !state.registration) {
      if (!('serviceWorker' in navigator)) {
        state.supported = false;
        render();
        return;
      }
    }
    const worker =
      state.registration?.active ??
      state.registration?.waiting ??
      state.registration?.installing ??
      navigator.serviceWorker?.controller;
    if (!worker) {
      render();
      return;
    }
    try {
      const message = await send('GET_STATUS', { offline: navigator.onLine === false });
      if (message?.type === 'OFFLINE_STATUS') {
        state.status = message;
        state.supported = Boolean(message.supported);
        state.updateAvailable = Boolean(message.updateAvailable ?? state.updateAvailable);
        render();
      }
    } catch {
      render();
    }
    state.lastCheck = Date.now();
  }

  async function checkRegistration(registration) {
    state.registration = registration;
    if (registration.waiting) state.updateAvailable = true;
    postActiveState();
    registration.addEventListener('updatefound', () => {
      const installing = registration.installing;
      if (!installing) return;
      installing.addEventListener('statechange', () => {
        if (installing.state === 'installed' && navigator.serviceWorker.controller) {
          state.updateAvailable = true;
          postActiveState();
          render();
        }
      });
    });
    await checkStatus();
    navigator.serviceWorker.ready.then(() => void checkStatus()).catch(() => {});
  }

  function startPreparation() {
    if (state.preparing || state.activeOperation) {
      announce?.('Wait for the current operation to finish before preparing offline assets.');
      return;
    }
    state.preparing = true;
    state.preparingStartedAt = Date.now();
    if (progressEl) {
      progressEl.hidden = false;
      progressBar.style.width = '0%';
      progressEl.dataset.percent = '0';
      progressEl.dataset.files = '0/0 files';
    }
    if (progressText) progressText.textContent = 'Starting…';
    render();
    send('PREPARE_FULL_OFFLINE').catch(() => {
      state.preparing = false;
      render();
    });
  }

  function applyUpdate() {
    if (state.activeOperation) {
      announce?.('Cannot apply the update while an operation is active.');
      return;
    }
    state.pendingReload = true;
    send('APPLY_UPDATE')
      .then((message) => {
        if (message?.type === 'UPDATE_BLOCKED') {
          state.pendingReload = false;
          render();
        }
      })
      .catch(() => {
        state.pendingReload = false;
        render();
      });
  }

  async function clearCache() {
    if (state.activeOperation) {
      announce?.('Cannot clear the offline cache while an operation is active.');
      return;
    }
    const confirmed = window.confirm(
      'Clear all CIPHEREX offline cached assets? This removes the application shell and full offline assets from this browser. Your files and preferences are not cleared. The browser may also remove offline storage at any time.'
    );
    if (!confirmed) return;
    try {
      const reply = await send('CLEAR_CACHE');
      if (reply?.type === 'CACHE_CLEAR_BLOCKED') return;
      state.pendingReload = true;
      await checkStatus();
    } catch {
      announce?.('The offline cache could not be cleared.');
    }
  }

  async function installApp() {
    if (!state.installPrompt) return;
    try {
      await state.installPrompt.prompt();
      await state.installPrompt.userChoice;
    } catch {
      // Ignore unsupported or dismissed installation prompts.
    }
    state.installPrompt = null;
    installBtn.hidden = true;
  }

  toggle.addEventListener('click', () => {
    const isHidden = panel.hidden;
    panel.hidden = !isHidden;
    toggle.setAttribute('aria-expanded', String(isHidden));
    if (isHidden) void checkStatus();
  });
  closeBtn?.addEventListener('click', () => {
    panel.hidden = true;
    toggle.setAttribute('aria-expanded', 'false');
  });
  enableBtn?.addEventListener('click', startPreparation);
  retryBtn?.addEventListener('click', startPreparation);
  applyBtn?.addEventListener('click', applyUpdate);
  clearBtn?.addEventListener('click', clearCache);
  installBtn?.addEventListener('click', installApp);

  window.addEventListener('online', () => void checkStatus());
  window.addEventListener('offline', () => void checkStatus());
  window.addEventListener('cipherex:operation', handleOperationEvent);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && Date.now() - state.lastCheck > 10 * 60 * 1000) {
      void checkStatus();
      state.registration?.update?.().catch(() => {});
    }
  });

  function captureInstallPrompt(event) {
    event.preventDefault();
    state.installPrompt = event;
    if (installBtn) installBtn.hidden = false;
  }
  window.addEventListener('beforeinstallprompt', captureInstallPrompt);
  window.addEventListener('appinstalled', () => {
    state.installPrompt = null;
    if (installBtn) installBtn.hidden = true;
  });

  if (!('serviceWorker' in navigator) || !import.meta.env.PROD) {
    state.supported = false;
    render();
    return {
      refresh: checkStatus,
      setOperationActive: (active) => {
        state.activeOperation = Boolean(active);
        setBusy(false);
        render();
      },
    };
  }

  state.supported = true;
  navigator.serviceWorker
    .register(`${SW_SCOPE}sw.js`, { scope: SW_SCOPE, type: 'module' })
    .then((registration) => {
      state.registration = registration;
      return checkRegistration(registration);
    })
    .catch(() => {
      state.supported = false;
      render();
    });

  navigator.serviceWorker.addEventListener('message', handleMessage);
  navigator.serviceWorker.addEventListener('controllerchange', () => {
    if (state.pendingReload && !state.activeOperation) {
      state.pendingReload = false;
      window.location.reload();
      return;
    }
    void checkStatus();
  });

  return {
    refresh: checkStatus,
    setOperationActive: (active) => {
      state.activeOperation = Boolean(active);
      postActiveState();
      setBusy(false);
      render();
    },
  };
}
