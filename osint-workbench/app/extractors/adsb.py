"""Acoustic aircraft Doppler sweep detector (30-500 Hz) + opt-in ADS-B lookup."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np
import requests
from scipy.signal import stft

from app.media import read_wav_mono


def _detect_doppler_sweeps(samples: np.ndarray, sr: int) -> list[dict[str, Any]]:
    if samples.size < sr * 1.0 or sr < 1000:
        return []
    nperseg = min(len(samples), max(512, int(sr * 0.25)))
    freqs, times, zxx = stft(samples, fs=sr, nperseg=nperseg, noverlap=nperseg // 2)
    band = (freqs >= 30.0) & (freqs <= 500.0)
    if not np.any(band) or len(times) < 4:
        return []

    bf = freqs[band]
    mag = np.abs(zxx[band, :])
    peak_idx = np.argmax(mag, axis=0)
    peak_freqs = bf[peak_idx]
    peak_mags = mag[peak_idx, np.arange(len(times))]
    noise = float(np.median(mag)) + 1e-12
    strong = peak_mags > (noise * 4.0)

    # Identify contiguous downward Doppler sweeps (classic overhead aircraft passby)
    sweeps: list[dict[str, Any]] = []
    start: int | None = None
    for i in range(len(times)):
        if strong[i] and start is None:
            start = i
        elif (not strong[i] or i == len(times) - 1) and start is not None:
            end = i if not strong[i] else i + 1
            if end - start >= 4:
                seg_f = peak_freqs[start:end]
                seg_t = times[start:end]
                drop = float(seg_f[0] - seg_f[-1])
                # Negative slope & meaningful frequency shift (e.g. >= 10 Hz)
                if drop >= 10.0 and float(np.polyfit(seg_t, seg_f, 1)[0]) < -1.0:
                    snr = float(np.mean(peak_mags[start:end]) / noise)
                    sweeps.append(
                        {
                            "start_s": round(float(seg_t[0]), 2),
                            "end_s": round(float(seg_t[-1]), 2),
                            "f_start_hz": round(float(seg_f[0]), 1),
                            "f_end_hz": round(float(seg_f[-1]), 1),
                            "doppler_shift_hz": round(drop, 1),
                            "confidence": round(min(1.0, (snr / 15.0) * min(1.0, drop / 30.0)), 3),
                        }
                    )
            start = None
    return sweeps


def _lookup_nearby_aircraft(lat: float, lon: float, radius_nm: int, providers: list[str]) -> list[dict[str, Any]]:
    aircraft: list[dict[str, Any]] = []
    for provider in providers:
        try:
            if provider == "airplanes_live":
                resp = requests.get(f"https://api.airplanes.live/v2/point/{lat}/{lon}/{radius_nm}", timeout=10)
                if resp.ok:
                    for ac in (resp.json().get("ac") or [])[:15]:
                        aircraft.append(
                            {
                                "provider": "airplanes_live",
                                "hex": ac.get("hex"),
                                "flight": (ac.get("flight") or "").strip(),
                                "lat": ac.get("lat"),
                                "lon": ac.get("lon"),
                                "alt_baro": ac.get("alt_baro"),
                            }
                        )
            elif provider == "opensky":
                deg = max(0.2, radius_nm / 60.0)
                resp = requests.get(
                    "https://opensky-network.org/api/states/all",
                    params={"lamin": lat - deg, "lomin": lon - deg, "lamax": lat + deg, "lomax": lon + deg},
                    timeout=10,
                )
                if resp.ok:
                    for st in (resp.json().get("states") or [])[:15]:
                        aircraft.append(
                            {
                                "provider": "opensky",
                                "hex": st[0],
                                "flight": (st[1] or "").strip(),
                                "lon": st[5],
                                "lat": st[6],
                                "alt_baro": st[7],
                            }
                        )
        except Exception:
            continue
    return aircraft


def extract(
    wav_path: Path | None,
    cfg: dict[str, Any],
    candidate_coords: list[tuple[float, float]] | None = None,
) -> dict[str, Any]:
    if not wav_path or not wav_path.exists():
        return {"available": False, "sweeps_detected": 0, "sweeps": [], "nearby_aircraft": [], "reason": "No WAV audio available."}
    try:
        samples, sr = read_wav_mono(wav_path)
    except Exception as exc:
        return {"available": False, "sweeps_detected": 0, "sweeps": [], "nearby_aircraft": [], "reason": str(exc)}

    sweeps = _detect_doppler_sweeps(samples, sr)
    adsb_cfg = cfg.get("adsb") or {}
    net_ok = bool((cfg.get("network") or {}).get("enabled", False)) and bool(adsb_cfg.get("lookup_enabled", False))
    nearby: list[dict[str, Any]] = []
    if sweeps and net_ok and candidate_coords:
        lat, lon = candidate_coords[0]
        nearby = _lookup_nearby_aircraft(
            lat,
            lon,
            radius_nm=int(adsb_cfg.get("search_radius_nm", 25)),
            providers=list(adsb_cfg.get("providers", ["airplanes_live", "opensky"])),
        )

    return {
        "available": True,
        "sweeps_detected": len(sweeps),
        "sweeps": sweeps,
        "lookup_enabled": net_ok,
        "nearby_aircraft": nearby,
    }
