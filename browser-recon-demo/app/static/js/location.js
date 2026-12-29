function collectLocation() {
  const statusEl = document.getElementById("location-status");
  const outEl = document.getElementById("location-output");
  outEl.textContent = "";
  statusEl.className = "status";

  if (!navigator.geolocation) {
    statusEl.className = "status err";
    statusEl.textContent = "Location unavailable";
    return;
  }

  statusEl.textContent = "Waiting for your browser permission decision...";

  navigator.geolocation.getCurrentPosition(
    async (pos) => {
      const c = pos.coords;
      const payload = {
        latitude: c.latitude,
        longitude: c.longitude,
        accuracy: c.accuracy,
        altitude: c.altitude,
        direction: c.heading,
        speed: c.speed,
      };
      try {
        const resp = await fetch("api/location", {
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
        statusEl.textContent = "Location echoed back to you (not stored, no external lookups).";
        renderKeyValueTable(outEl, [
          ["Latitude", d.latitude],
          ["Longitude", d.longitude],
          ["Accuracy (m)", d.accuracy],
          ["Altitude (m)", d.altitude],
          ["Direction / Heading", d.direction],
          ["Speed (m/s)", d.speed],
        ]);
      } catch (err) {
        statusEl.className = "status err";
        statusEl.textContent = `Location echo failed: ${err.message}`;
      }
    },
    (err) => {
      // Strictly no fallback — stop cleanly when permission is denied or unavailable.
      statusEl.className = "status err";
      if (err && err.code === 1) {
        statusEl.textContent = "Location permission denied";
      } else {
        statusEl.textContent = "Location unavailable";
      }
    },
    { enableHighAccuracy: true, timeout: 10000, maximumAge: 0 }
  );
}
