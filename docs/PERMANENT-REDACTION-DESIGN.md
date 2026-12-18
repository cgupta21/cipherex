# CIPHEREX Permanent Redaction Design (Phase 08)

Version: `0.8.0` (Owner-Verified), hardened in `0.11.0` (Phase 11)

## Destructive Pixel-Based Architecture

- **PDF Pipeline**: Source PDF -> pre-validation via QPDF (`12.4.3`) -> sequential page rasterization via `pdfjs-dist@6.5.438` (`150 DPI`, `isEvalSupported: false`, `annotationMode: 0`, `enableXfa: false`, self-hosted worker) -> opaque black pixel replacement (`[0, 0, 0, 255]`) -> fresh PNG encoding -> brand-new image-only PDF assembly via `pdf-lib@1.17.1` (`useObjectStreams: false`) -> independent QPDF structural verification.
- **Image Pipeline**: Source image (`JPEG/JPG`, `PNG`, static `WebP`) -> signature & metadata inspection -> EXIF-normalized decode via `createImageBitmap(..., { imageOrientation: 'from-image' })` -> opaque black pixel replacement (destroying hidden RGB under alpha) -> newly encoded lossless PNG -> independent metadata verification (`0` metadata entries).
- **No Reversible Overlays**: Original PDF objects, text layers, fonts, forms, annotations, attachments, JavaScript, incremental revisions, and source image EXIF/XMP payloads are never copied into the exported file.
- **No Reconstructed PDF Metadata (Phase 11)**: Immediately after `PDFDocument.create()`, `clearPdfDocumentMetadata()` deletes pdf-lib's default `/Info` fields (`Producer`, `CreationDate`, `ModDate`, `Creator`, `Title`, `Author`, `Subject`, `Keywords`) and clears `trailerInfo.Info`. Regression tests verify the saved PDF contains no `/Info`, `/Producer`, `/CreationDate`, or `/ModDate` entries.

## Coordinate Correctness & Limits

- Redaction rectangles are stored in normalized `[0, 1]` page/image coordinates (`normalizeRedactionRect`) and converted to integer pixel bounds via outward rounding (`Math.floor` / `Math.ceil`) in `normalizedRectToPixelBox` so edge pixels are always covered.
- **Limits**: `25 MiB` max input, `20` max PDF pages, `8192 px` max per axis, `12 MP` max per page/image, `60 MP` aggregate PDF raster budget, `50 MiB` max export, `200` max rectangles.

## Dependencies

- **`pdfjs-dist@6.5.438`** (Apache-2.0, exact pinned, lazy-loaded): Self-hosted `pdf.worker.min.mjs`, self-hosted runtime assets (`standard_fonts`, `cmaps`, `wasm`, `iccs`, emitted by the Vite `pdfjs-local-assets` plugin), and `isEvalSupported: false` (compatible with strict CSP without `unsafe-eval`). Document teardown uses `loadingTask.destroy()` via `destroyPdfJsDocument()`.
- **`pdf-lib@1.17.1`** (MIT, exact pinned, lazy-loaded): Fresh image-only PDF assembly.
