function renderKeyValueTable(container, entries) {
  container.textContent = "";
  const table = document.createElement("table");
  table.className = "result-table";
  const tbody = document.createElement("tbody");
  for (const [label, value] of entries) {
    const tr = document.createElement("tr");
    const th = document.createElement("th");
    th.textContent = label;
    const td = document.createElement("td");
    td.textContent = value === null || value === undefined || value === "" ? "Not exposed" : String(value);
    tr.appendChild(th);
    tr.appendChild(td);
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  container.appendChild(table);
}

function readWebGLInfo() {
  let vendor = null;
  let render = null;
  let canvas = null;
  let gl = null;
  try {
    canvas = document.createElement("canvas");
    gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
    if (gl) {
      const ext = gl.getExtension("WEBGL_debug_renderer_info");
      if (ext) {
        vendor = gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) || null;
        render = gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || null;
      } else {
        vendor = gl.getParameter(gl.VENDOR) || null;
        render = gl.getParameter(gl.RENDERER) || null;
      }
      const loseCtx = gl.getExtension("WEBGL_lose_context");
      if (loseCtx) loseCtx.loseContext();
    }
  } catch (_err) {
    vendor = null;
    render = null;
  }
  return { vendor, render };
}

async function collectDeviceInfo() {
  const statusEl = document.getElementById("device-status");
  const outEl = document.getElementById("device-output");
  statusEl.className = "status";
  statusEl.textContent = "Reading browser properties...";

  const webgl = readWebGLInfo();
  const payload = {
    os: navigator.platform || null,
    platform: (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || null,
    cores: typeof navigator.hardwareConcurrency === "number" ? navigator.hardwareConcurrency : null,
    ram: typeof navigator.deviceMemory === "number" ? navigator.deviceMemory : null,
    vendor: webgl.vendor,
    render: webgl.render,
    wd: window.screen ? window.screen.width : null,
    ht: window.screen ? window.screen.height : null,
    browser: navigator.userAgent || null,
  };

  try {
    const resp = await fetch("api/device", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) {
      throw new Error(`Server returned HTTP ${resp.status}`);
    }
    const result = await resp.json();
    const d = result.data || payload;
    statusEl.className = "status ok";
    statusEl.textContent = "Echoed by server (not stored).";
    renderKeyValueTable(outEl, [
      ["OS (navigator.platform)", d.os],
      ["Platform (userAgentData)", d.platform],
      ["CPU Cores", d.cores],
      ["Approx RAM (GB)", d.ram],
      ["WebGL Vendor", d.vendor],
      ["WebGL Renderer", d.render],
      ["Screen Width", d.wd],
      ["Screen Height", d.ht],
      ["User Agent", d.browser],
    ]);
  } catch (err) {
    statusEl.className = "status err";
    statusEl.textContent = `Could not echo device info: ${err.message}`;
  }
}
