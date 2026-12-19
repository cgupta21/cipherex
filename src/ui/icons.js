/**
 * Safe SVG icon factory using createElementNS (no innerHTML).
 */

const SVG_NS = 'http://www.w3.org/2000/svg';

const ICON_SHAPES = Object.freeze({
  lock: [
    ['rect', { x: '5', y: '10', width: '14', height: '11', rx: '2' }],
    ['path', { d: 'M8 10V6a4 4 0 0 1 8 0v4M12 14v3' }],
  ],
  unlock: [
    ['rect', { x: '5', y: '10', width: '14', height: '11', rx: '2' }],
    ['path', { d: 'M8 10V6a4 4 0 0 1 8 0M12 14v3' }],
  ],
  doc: [['path', { d: 'M5 3h10l4 4v14H5zM14 3v6h5M9 14h6M9 17h6' }]],
  upload: [['path', { d: 'M12 16V3m-5 5 5-5 5 5M4 16v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4' }]],
  scan: [['path', { d: 'M8 3H3v5M16 3h5v5M21 16v5h-5M3 16v5h5M3 12h18' }]],
  hash: [['path', { d: 'M3 8h18M3 16h18M10 3 7 21M17 3l-3 18' }]],
  shield: [['path', { d: 'M12 2 21 6v6c0 5-9 10-9 10S3 17 3 12V6zM8 12l3 3 5-6' }]],
  key: [
    ['circle', { cx: '8', cy: '8', r: '5' }],
    ['path', { d: 'm12 12 9 9m-5-5 3-3m-1 5 3-3' }],
  ],
  archive: [
    ['rect', { x: '3', y: '3', width: '18', height: '5', rx: '1' }],
    ['path', { d: 'M5 8v13h14V8M9 12h6' }],
  ],
  sign: [['path', { d: 'M4 20h16M5 15l1-5L16 2l5 5-10 9zM14 4l5 5' }]],
  erase: [['path', { d: 'm3 14 10-11 8 8-9 10H9zM8 9l9 9M12 21h9' }]],
  layers: [['path', { d: 'm12 3 10 5-10 5L2 8zM2 12l10 5 10-5M2 16l10 5 10-5' }]],
});

/**
 * Create an accessible decorative SVG icon element.
 * @param {string} name
 * @returns {SVGSVGElement}
 */
export function createToolIcon(name) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  const attrs = {
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': '1.6',
    'stroke-linecap': 'round',
    'stroke-linejoin': 'round',
    'aria-hidden': 'true',
  };

  for (const [key, value] of Object.entries(attrs)) {
    svg.setAttribute(key, value);
  }

  const shapes = ICON_SHAPES[name] ?? ICON_SHAPES.lock;
  for (const [tag, shapeAttrs] of shapes) {
    const child = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(shapeAttrs)) {
      child.setAttribute(key, value);
    }
    svg.appendChild(child);
  }

  return svg;
}
