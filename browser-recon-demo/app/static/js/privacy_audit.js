/* Strictly client-side, opt-in Browser Privacy & Security Auditor.
 * Zero server transmission, zero storage, zero silent fallback.
 */

let lastAuditReport = null;

async function sha256Hex(text) {
  if (!window.crypto || !window.crypto.subtle) return "Unavailable (requires secure context)";
  const buf = await window.crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 24) + "...";
}

async function queryPermissionState(name) {
  if (!navigator.permissions || !navigator.permissions.query) return "unsupported";
  try {
    const res = await navigator.permissions.query({ name });
    return res.state;
  } catch (_err) {
    return "unsupported";
  }
}

async function computeCanvasHash() {
  try {
    const c = document.createElement("canvas");
    c.width = 240;
    c.height = 40;
    const ctx = c.getContext("2d");
    ctx.textBaseline = "top";
    ctx.font = "14px Arial";
    ctx.fillStyle = "#1d4ed8";
    ctx.fillRect(0, 0, 240, 40);
    ctx.fillStyle = "#ffffff";
    ctx.fillText("privacy-audit-sample-01", 8, 12);
    return await sha256Hex(c.toDataURL());
  } catch (_err) {
    return "blocked";
  }
}

async function runPrivacyAudit() {
  const statusEl = document.getElementById("audit-status");
  const outEl = document.getElementById("audit-output");
  const dlBtn = document.getElementById("btn-download-audit");
  statusEl.className = "status";
  statusEl.textContent = "Running local browser privacy audit (nothing leaves this tab)...";

  const [geoPerm, camPerm, micPerm, notifPerm, canvasHash] = await Promise.all([
    queryPermissionState("geolocation"),
    queryPermissionState("camera"),
    queryPermissionState("microphone"),
    queryPermissionState("notifications"),
    computeCanvasHash(),
  ]);

  let hasLocalStorage = false;
  let hasSessionStorage = false;
  try { hasLocalStorage = !!window.localStorage; } catch (_e) {}
  try { hasSessionStorage = !!window.sessionStorage; } catch (_e) {}
  const hasIndexedDB = !!window.indexedDB;

  const tz = (() => {
    try { return Intl.DateTimeFormat().resolvedOptions().timeZone; } catch (_e) { return "unknown"; }
  })();
  const gpc = !!navigator.globalPrivacyControl;
  const dnt = navigator.doNotTrack === "1" || window.doNotTrack === "1";

  // Simple transparent hardening score (0-100)
  let score = 50;
  const recs = [];
  if (window.isSecureContext) { score += 15; } else { recs.push("Open sites over HTTPS so browser transport and permissions are protected."); }
  if (gpc) { score += 15; } else { recs.push("Enable Global Privacy Control (GPC) in your browser or privacy extension."); }
  if (dnt) { score += 5; }
  if (geoPerm === "granted") { score -= 10; recs.push("Location permission is already 'granted' for this origin — revoke it if not needed."); }
  if (camPerm === "granted") { score -= 10; recs.push("Camera permission is already 'granted' for this origin — revoke it if not needed."); }
  if (micPerm === "granted") { score -= 10; recs.push("Microphone permission is already 'granted' for this origin — revoke it if not needed."); }
  if (navigator.deviceMemory && navigator.deviceMemory >= 8) { recs.push("Browser exposes deviceMemory; anti-fingerprinting modes coarsen or hide this."); }
  if (canvasHash && canvasHash !== "blocked" && !canvasHash.startsWith("Unavailable")) {
    score += 5;
    recs.push("Canvas rendering is unique-hashable; consider canvas randomization/protection for stronger anti-fingerprinting.");
  } else {
    score += 15;
  }
  score = Math.max(0, Math.min(100, score));

  lastAuditReport = {
    audited_at: new Date().toISOString(),
    scope: "client-side-only (never sent to server)",
    privacy_score: score,
    secure_context: window.isSecureContext,
    protocol: window.location.protocol,
    permissions: { geolocation: geoPerm, camera: camPerm, microphone: micPerm, notifications: notifPerm },
    signals: { global_privacy_control: gpc, do_not_track: dnt, cookies_enabled: navigator.cookieEnabled },
    storage_apis: { localStorage: hasLocalStorage, sessionStorage: hasSessionStorage, indexedDB: hasIndexedDB },
    locale: { timezone: tz, languages: Array.from(navigator.languages || [navigator.language]) },
    display: {
      screen: `${window.screen.width}x${window.screen.height}`,
      viewport: `${window.innerWidth}x${window.innerHeight}`,
      pixel_ratio: window.devicePixelRatio,
      color_depth: window.screen.colorDepth,
      touch_points: navigator.maxTouchPoints || 0,
    },
    canvas_hash_preview: canvasHash,
    recommendations: recs,
  };

  statusEl.className = "status ok";
  statusEl.textContent = `Audit complete locally. Estimated hardening score: ${score}/100 (0 bytes sent to server).`;
  dlBtn.hidden = false;

  renderKeyValueTable(outEl, [
    ["Hardening Score", `${score} / 100`],
    ["Secure Context / Protocol", `${window.isSecureContext ? "Yes" : "No"} (${window.location.protocol})`],
    ["Permission: Geolocation", geoPerm],
    ["Permission: Camera", camPerm],
    ["Permission: Microphone", micPerm],
    ["Permission: Notifications", notifPerm],
    ["Global Privacy Control (GPC)", gpc ? "Enabled" : "Not set"],
    ["Do Not Track (DNT)", dnt ? "Enabled" : "Not set"],
    ["Cookies / Storage APIs", `cookies=${navigator.cookieEnabled}, local=${hasLocalStorage}, session=${hasSessionStorage}, idb=${hasIndexedDB}`],
    ["Timezone / Languages", `${tz} | ${(navigator.languages || [navigator.language]).join(", ")}`],
    ["Display / DPR / Depth", `${window.screen.width}x${window.screen.height} | DPR ${window.devicePixelRatio} | ${window.screen.colorDepth}-bit`],
    ["Canvas Hash (local only)", canvasHash],
    ["Recommendations", recs.length ? recs.join(" • ") : "Strong baseline posture detected."],
  ]);
}

function downloadAuditJson() {
  if (!lastAuditReport) return;
  const blob = new Blob([JSON.stringify(lastAuditReport, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "my-browser-privacy-audit.json";
  a.click();
  URL.revokeObjectURL(url);
}
