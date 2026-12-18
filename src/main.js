import { cancelActiveOperation } from './security/worker-boundary.js';
import { registerGlobalErrorHandlers } from './core/errors.js';
import { initRouter } from './core/router.js';
import { createWorkspaceState } from './core/state.js';
import { initTheme } from './core/theme.js';
import { createAnnouncer, focusMainLandmark, initMoreToolsMenu } from './ui/a11y.js';
import { initBrandingAnimation } from './ui/branding.js';
import { initLandingView } from './ui/landing.js';
import { initWorkspaceView } from './ui/workspace.js';
import { initOfflineUI } from './ui/offline-ui.js';

/**
 * Bootstrap the CIPHEREX Phase 01 application.
 */
export function initApp() {
  const mainEl = document.getElementById('main');
  const landingEl = document.getElementById('landing');
  const workspaceEl = document.getElementById('workspace');
  const homeNavEl = document.getElementById('home-nav');
  const toolsNavEl = document.getElementById('tools-nav');
  const themeBtn = document.getElementById('theme');
  const moreMenuEl = document.getElementById('more-tools');
  const blueprintEl = document.getElementById('blueprint');
  const replayBtn = document.getElementById('replay');
  const announcerEl = document.getElementById('sr-announcer');

  const announce = createAnnouncer(announcerEl);
  const state = createWorkspaceState();
  const setOperationActive = (active) =>
    window.dispatchEvent(new CustomEvent('cipherex:operation', { detail: { active } }));
  const offlineUI = initOfflineUI({ announce });

  registerGlobalErrorHandlers((safeMessage) => {
    announce(safeMessage);
  });

  initTheme(themeBtn);
  initMoreToolsMenu(moreMenuEl);
  initBrandingAnimation(blueprintEl, replayBtn, announce);

  initLandingView({
    state,
    announce,
    elements: {
      filtersEl: document.getElementById('filters'),
      searchInput: document.getElementById('search'),
      gridEl: document.getElementById('tool-grid'),
      emptyEl: document.getElementById('empty'),
    },
  });

  const workspaceView = initWorkspaceView({
    state,
    announce,
    elements: {
      categoryEl: document.getElementById('work-category'),
      titleEl: document.getElementById('work-title'),
      descEl: document.getElementById('work-desc'),
      statusBadgeEl: document.getElementById('work-status'),
      noticeEl: document.getElementById('work-notice'),
      navEl: document.getElementById('tool-nav'),
      formEl: document.getElementById('work-form'),
      stageEl: document.getElementById('work-stage'),
      resultEl: document.getElementById('work-result'),
      processBtn: document.getElementById('process'),
      cancelBtn: document.getElementById('cancel-op'),
      resetBtn: document.getElementById('reset'),
      footnoteEl: document.getElementById('work-footnote'),
    },
  });

  const cleanupRouter = initRouter({
    onRouteChange: ({ view, tool }) => {
      cancelActiveOperation();
      setOperationActive(false);
      const isWorkspace = view === 'workspace' && Boolean(tool);
      landingEl.hidden = isWorkspace;
      workspaceEl.hidden = !isWorkspace;

      homeNavEl?.removeAttribute('aria-current');
      toolsNavEl?.removeAttribute('aria-current');

      if (isWorkspace) {
        workspaceView.renderWorkspace(tool);
        toolsNavEl?.setAttribute('aria-current', 'page');
        window.scrollTo(0, 0);
        focusMainLandmark(mainEl);
      } else {
        state.setActiveTool(null);
        const workForm = document.getElementById('work-form');
        if (workForm) {
          workForm.replaceChildren();
        }
        if (view === 'tools') {
          toolsNavEl?.setAttribute('aria-current', 'page');
          window.requestAnimationFrame(() => {
            document.getElementById('tool-section')?.scrollIntoView();
          });
        } else {
          homeNavEl?.setAttribute('aria-current', 'page');
          window.scrollTo(0, 0);
        }
      }
    },
  });

  return { state, cleanupRouter, offlineUI };
}

if (typeof document !== 'undefined' && document.getElementById('main')) {
  initApp();
}
