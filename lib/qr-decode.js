/**
 * Offline Multi-Strategy QR Code Decoder (BarcodeDetector + bundled jsQR).
 * Runs 100% locally on an offscreen Canvas inside Popup / Side Panel.
 * Supports full-page screenshots (high-DPI downscale + native + overlapping crop tiles)
 * and uploaded / pasted QR images.
 */

import jsQR from './vendor/jsqr.js';

function loadImage(src) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error('图片加载失败'));
    img.src = src;
  });
}

function tryJsQrOnRegion(img, sx, sy, sw, sh, targetW, targetH) {
  const w = Math.max(1, Math.round(targetW));
  const h = Math.max(1, Math.round(targetH));
  const canvas = document.createElement('canvas');
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  if (!ctx) return null;
  ctx.imageSmoothingEnabled = false;
  ctx.drawImage(img, sx, sy, sw, sh, 0, 0, w, h);
  const imageData = ctx.getImageData(0, 0, w, h);
  const res = jsQR(imageData.data, w, h, { inversionAttempts: 'attemptBoth' });
  return res?.data ? res.data : null;
}

/**
 * Decode QR code text(s) from a data URL or object URL.
 * Returns an array of unique decoded raw strings.
 */
export async function decodeQrFromImageSrc(src) {
  const img = await loadImage(src);
  const width = img.naturalWidth || img.width;
  const height = img.naturalHeight || img.height;
  if (!width || !height) return [];

  const found = new Set();

  // 1. Try browser-native BarcodeDetector first when available
  if (typeof globalThis.BarcodeDetector === 'function') {
    try {
      const formats = await globalThis.BarcodeDetector.getSupportedFormats();
      if (formats.includes('qr_code')) {
        const detector = new globalThis.BarcodeDetector({ formats: ['qr_code'] });
        const codes = await detector.detect(img);
        for (const c of codes) {
          if (c?.rawValue) found.add(c.rawValue);
        }
        if (found.size > 0) return Array.from(found);
      }
    } catch {
      // Fallback to jsQR
    }
  }

  // 2. Full image scan (scaled to max 1400px for speed)
  const maxDim = Math.max(width, height);
  if (maxDim > 1400) {
    const scale = 1400 / maxDim;
    const hit = tryJsQrOnRegion(img, 0, 0, width, height, width * scale, height * scale);
    if (hit) {
      found.add(hit);
      return Array.from(found);
    }
  }

  // 3. Full resolution scan (handles dense migration QR codes)
  if (maxDim <= 2800) {
    const hit = tryJsQrOnRegion(img, 0, 0, width, height, width, height);
    if (hit) {
      found.add(hit);
      return Array.from(found);
    }
  }

  // 4. Center crop (most 2FA setup modals place QR code near viewport center)
  const centerCrop = tryJsQrOnRegion(
    img,
    width * 0.2,
    height * 0.1,
    width * 0.6,
    height * 0.8,
    Math.min(1000, width * 0.6),
    Math.min(1000, height * 0.8)
  );
  if (centerCrop) {
    found.add(centerCrop);
    return Array.from(found);
  }

  // 5. Overlapping 2x2 tiles for off-center small QR codes on wide displays
  const tiles = [
    [0, 0, 0.58, 0.58],
    [0.42, 0, 0.58, 0.58],
    [0, 0.42, 0.58, 0.58],
    [0.42, 0.42, 0.58, 0.58]
  ];
  for (const [rx, ry, rw, rh] of tiles) {
    const sw = width * rw;
    const sh = height * rh;
    const scale = Math.min(1, 900 / Math.max(sw, sh));
    const hit = tryJsQrOnRegion(img, width * rx, height * ry, sw, sh, sw * scale, sh * scale);
    if (hit) {
      found.add(hit);
      break;
    }
  }

  return Array.from(found);
}

export async function decodeQrFromFile(file) {
  const url = URL.createObjectURL(file);
  try {
    return await decodeQrFromImageSrc(url);
  } finally {
    URL.revokeObjectURL(url);
  }
}
