/* Окремий локальний потік на один кадр. jsQR 1.4.0, Apache-2.0, див. LICENSE. */
"use strict";
importScripts("./jsQR.js");
self.onmessage = ({data: bitmap}) => {
  try {
    const factor = Math.min(1, 1600 / Math.max(bitmap.width, bitmap.height));
    const w = Math.max(1, Math.round(bitmap.width * factor));
    const h = Math.max(1, Math.round(bitmap.height * factor));
    const canvas = new OffscreenCanvas(w, h);
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "white";
    ctx.fillRect(0, 0, w, h);
    ctx.drawImage(bitmap, 0, 0, w, h);
    const code = self.jsQR(ctx.getImageData(0, 0, w, h).data, w, h);
    self.postMessage(code ? [{format:"qr_code", rawValue:code.data}] : []);
  } catch {
    self.postMessage(null);
  } finally {
    bitmap.close();
    self.close();
  }
};
