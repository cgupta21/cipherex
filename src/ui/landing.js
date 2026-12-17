import { CATEGORIES, filterTools } from '../core/registry.js';
import { createSafeElement } from '../security/guards.js';
import { createToolIcon } from './icons.js';

/**
 * Render and manage the landing page toolkit grid, category filters, and search.
 * @param {object} options
 */
export function initLandingView({ state, elements, announce }) {
  const { filtersEl, searchInput, gridEl, emptyEl } = elements;

  function renderCards() {
    const { category, searchQuery } = state.getState();
    const filtered = filterTools(category, searchQuery);

    gridEl.replaceChildren();
    for (const tool of filtered) {
      const card = createSafeElement('a', {
        className: 'tool-card',
        attrs: { href: `#tool/${tool.id}` },
      });

      const top = createSafeElement('div', { className: 'card-top' });
      const isReady = tool.engineStatus === 'ready';
      const badge = createSafeElement('span', {
        className: `status${isReady ? ' status-active' : ''}`,
        text: isReady ? 'ACTIVE' : 'UNAVAILABLE',
      });
      top.append(createToolIcon(tool.icon), badge);

      const title = createSafeElement('strong', { text: tool.title });
      const desc = createSafeElement('p', { text: tool.description });

      card.append(top, title, desc);
      gridEl.appendChild(card);
    }

    emptyEl.hidden = filtered.length > 0;

    for (const button of filtersEl.children) {
      button.setAttribute('aria-pressed', String(button.dataset.category === category));
    }
  }

  filtersEl.replaceChildren();
  for (const cat of CATEGORIES) {
    const btn = createSafeElement('button', {
      text: cat,
      attrs: {
        type: 'button',
        'data-category': cat,
        'aria-pressed': String(cat === state.getState().category),
      },
    });
    btn.addEventListener('click', () => {
      state.setCategory(cat);
      renderCards();
      const count = filterTools(cat, state.getState().searchQuery).length;
      announce(`Showing ${count} ${count === 1 ? 'tool' : 'tools'} in ${cat}.`);
    });
    filtersEl.appendChild(btn);
  }

  searchInput.addEventListener('input', () => {
    state.setSearchQuery(searchInput.value);
    renderCards();
  });

  renderCards();

  return { renderCards };
}
