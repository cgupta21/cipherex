import { getToolById } from './registry.js';

/**
 * Hash-based workspace router (#home, #tools, #tool/<id>).
 */
export function parseRoute(hash) {
  const normalized = String(hash ?? '').trim();
  if (!normalized || normalized === '#' || normalized === '#home') {
    return { view: 'home', tool: null };
  }
  if (normalized === '#tools') {
    return { view: 'tools', tool: null };
  }
  if (normalized.startsWith('#tool/')) {
    const toolId = normalized.slice(6);
    const tool = getToolById(toolId);
    if (tool) {
      return { view: 'workspace', tool };
    }
  }
  return { view: 'home', tool: null };
}

/**
 * Initialize hash router and bind hashchange listener.
 * @param {object} options
 * @param {(route: { view: string, tool: object|null }) => void} options.onRouteChange
 * @returns {() => void} cleanup function
 */
export function initRouter({ onRouteChange }) {
  const handleHashChange = () => {
    const route = parseRoute(window.location.hash);
    onRouteChange(route);
  };

  window.addEventListener('hashchange', handleHashChange);
  handleHashChange();

  return () => {
    window.removeEventListener('hashchange', handleHashChange);
  };
}
