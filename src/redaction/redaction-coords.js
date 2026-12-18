import { createAppError } from '../core/errors.js';

export const MAX_REDACTION_INPUT_BYTES = 25 * 1024 * 1024; // 25 MiB
export const MAX_REDACTION_PDF_PAGES = 20;
export const MAX_REDACTION_AXIS_PX = 8192;
export const MAX_REDACTION_PAGE_PIXELS = 12_000_000; // 12 MP per page/image
export const MAX_REDACTION_AGGREGATE_PIXELS = 60_000_000; // 60 MP aggregate PDF budget
export const MAX_REDACTION_EXPORT_BYTES = 50 * 1024 * 1024; // 50 MiB
export const MAX_REDACTION_RECTS = 200;
export const DEFAULT_REDACTION_DPI = 150;

/**
 * Clamp and validate a normalized [0..1] redaction rectangle.
 * @param {{ x: number, y: number, w: number, h: number, pageIndex?: number, id?: string }} rect
 * @returns {{ id: string, pageIndex: number, x: number, y: number, w: number, h: number }}
 */
export function normalizeRedactionRect(rect) {
  if (!rect || typeof rect !== 'object') {
    throw createAppError('INVALID_RECT', 'Redaction rectangle is missing.');
  }
  const { x, y, w, h } = rect;
  if (![x, y, w, h].every((v) => typeof v === 'number' && Number.isFinite(v))) {
    throw createAppError('INVALID_RECT', 'Redaction rectangle contains non-finite coordinates.');
  }
  const x0 = Math.max(0, Math.min(1, x));
  const y0 = Math.max(0, Math.min(1, y));
  const x1 = Math.max(0, Math.min(1, x + w));
  const y1 = Math.max(0, Math.min(1, y + h));
  const clampedW = x1 - x0;
  const clampedH = y1 - y0;

  if (clampedW <= 0 || clampedH <= 0) {
    throw createAppError('INVALID_RECT', 'Redaction rectangle must have positive area.');
  }

  return {
    id:
      typeof rect.id === 'string' && rect.id
        ? rect.id
        : `r-${Math.random().toString(36).slice(2, 9)}`,
    pageIndex: Number.isInteger(rect.pageIndex) && rect.pageIndex >= 0 ? rect.pageIndex : 0,
    x: x0,
    y: y0,
    w: clampedW,
    h: clampedH,
  };
}

/**
 * Convert a normalized [0..1] rectangle to integer pixel bounds, rounding outward
 * so edge pixels are completely covered.
 * @param {{ x: number, y: number, w: number, h: number }} normRect
 * @param {number} width
 * @param {number} height
 * @returns {{ left: number, top: number, right: number, bottom: number }}
 */
export function normalizedRectToPixelBox(normRect, width, height) {
  const valid = normalizeRedactionRect(normRect);
  const left = Math.max(0, Math.floor(valid.x * width));
  const top = Math.max(0, Math.floor(valid.y * height));
  const right = Math.min(width, Math.ceil((valid.x + valid.w) * width));
  const bottom = Math.min(height, Math.ceil((valid.y + valid.h) * height));
  return { left, top, right, bottom };
}

/**
 * Destructively replace all RGBA pixels inside the selected normalized rectangles
 * with fully opaque black ([0, 0, 0, 255]), destroying hidden RGB values under alpha.
 * @param {Uint8ClampedArray|Uint8Array} rgba
 * @param {number} width
 * @param {number} height
 * @param {Array<object>} normRects
 */
export function applyOpaqueBlackRedactions(rgba, width, height, normRects) {
  if (!Array.isArray(normRects) || normRects.length === 0) {
    return;
  }
  for (const rect of normRects) {
    const { left, top, right, bottom } = normalizedRectToPixelBox(rect, width, height);
    for (let py = top; py < bottom; py += 1) {
      let rowOffset = (py * width + left) * 4;
      for (let px = left; px < right; px += 1) {
        rgba[rowOffset] = 0;
        rgba[rowOffset + 1] = 0;
        rgba[rowOffset + 2] = 0;
        rgba[rowOffset + 3] = 255;
        rowOffset += 4;
      }
    }
  }
}

/**
 * Enforce per-page and aggregate raster pixel limits before allocating canvases.
 * @param {number} width
 * @param {number} height
 * @param {number} [aggregatePixels]
 * @returns {number} updated aggregate pixel count
 */
export function assertRasterBounds(width, height, aggregatePixels = 0) {
  if (!Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0) {
    throw createAppError('INVALID_DIMENSIONS', 'Raster dimensions must be positive.');
  }
  if (width > MAX_REDACTION_AXIS_PX || height > MAX_REDACTION_AXIS_PX) {
    throw createAppError(
      'DIMENSIONS_TOO_LARGE',
      `Raster dimension (${Math.round(width)}×${Math.round(height)}) exceeds the ${MAX_REDACTION_AXIS_PX}px axis limit.`
    );
  }
  const pixels = width * height;
  if (pixels > MAX_REDACTION_PAGE_PIXELS) {
    throw createAppError(
      'RASTER_TOO_LARGE',
      `Page/image raster (${(pixels / 1_000_000).toFixed(2)} MP) exceeds the 12 MP limit.`
    );
  }
  const nextAggregate = aggregatePixels + pixels;
  if (nextAggregate > MAX_REDACTION_AGGREGATE_PIXELS) {
    throw createAppError(
      'AGGREGATE_RASTER_TOO_LARGE',
      'Aggregate PDF raster allocation exceeds the 60 MP safety budget.'
    );
  }
  return nextAggregate;
}

/**
 * Compute PDF render scale for the configured DPI and reject if it exceeds pixel bounds.
 * Never silently lowers quality.
 * @param {number} widthPts
 * @param {number} heightPts
 * @param {number} [dpi]
 */
export function computePdfRenderScale(widthPts, heightPts, dpi = DEFAULT_REDACTION_DPI) {
  const scale = dpi / 72;
  const pxW = Math.ceil(widthPts * scale);
  const pxH = Math.ceil(heightPts * scale);
  assertRasterBounds(pxW, pxH, 0);
  return { scale, pxW, pxH };
}
