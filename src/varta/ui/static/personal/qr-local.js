/* Для браузерів без BarcodeDetector. Файли декодера завантажуються лише на вимогу. */
(() => {
  "use strict";
  const tools = window.VartaTools;
  const script = new URL("../qr/read.js", document.currentScript.src);
  if (window.Worker && window.OffscreenCanvas && /^https?:$/.test(script.protocol)) {
    tools.localQr = () => {
      let cancel;
      return {
        single: true,
        abort() { cancel?.(); },
        detect(bitmap) {
          return new Promise((resolve, reject) => {
            const worker = new Worker(script);
            function finish(data) {
              clearTimeout(timer);
              worker.terminate();
              cancel = null;
              if (Array.isArray(data)) resolve(data);
              else reject(new Error("QR"));
            }
            cancel = () => finish(null);
            const timer = setTimeout(cancel, 6000);
            worker.onmessage = event => finish(event.data);
            worker.onerror = event => { event.preventDefault(); finish(null); };
            worker.onmessageerror = cancel;
            try { worker.postMessage(bitmap, [bitmap]); }
            catch { finish(null); }
          });
        },
      };
    };
  }

  // Матриця демонстраційної адреси https://parcel.example/qr?order=42
  const rows = [
    0x1fdd0d7f,0x105c1a41,0x1756bd5d,0x175a745d,0x1740d05d,0x1053e741,0x1fd5557f,
    0x94d00,0x19c2e92f,0x3bd007f,0x14e3f051,0xa26986b,0x2c59e82,0xdb8e87f,0x15d4353d,
    0x15216de3,0x1e76d922,0x113d2c7b,0xc7e505,0x38aaca3,0x1f51bbf9,0x18e311,
    0x1fcc335d,0x10595b12,0x1752dbf8,0x17453781,0x174fed8f,0x105aab6b,0x1fdd8992,
  ];
  tools.qrSample = () => {
    const canvas = document.createElement("canvas");
    canvas.width = canvas.height = (rows.length + 8) * 8;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "white";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = "black";
    rows.forEach((row, y) => {
      for (let x = 0; x < rows.length; x++) {
        if ((row >>> (rows.length - 1 - x)) & 1) ctx.fillRect((x+4)*8, (y+4)*8, 8, 8);
      }
    });
    return new Promise(resolve => canvas.toBlob(resolve, "image/png"));
  };
})();
