"""Electric Network Frequency (ENF) 50/60 Hz mains-hum classifier & log correlator."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

import numpy as np

from app.media import read_wav_mono


def _band_power(freqs: np.ndarray, psd: np.ndarray, center: float, width: float = 0.6) -> tuple[float, float]:
    mask = (freqs >= center - width) & (freqs <= center + width)
    if not np.any(mask):
        return 0.0, center
    band_freqs = freqs[mask]
    band_psd = psd[mask]
    idx = int(np.argmax(band_psd))
    return float(np.mean(band_psd)), float(band_freqs[idx])


def _correlate_local_logs(trace_hz: list[float], enf_logs_dir: Path | None) -> dict[str, Any] | None:
    """Optionally correlate extracted ENF trace against user-supplied local CSV logs (timestamp,freq_hz)."""
    if not enf_logs_dir or not enf_logs_dir.exists() or len(trace_hz) < 5:
        return None
    target = np.asarray(trace_hz, dtype=np.float64)
    target_norm = target - np.mean(target)
    if np.std(target_norm) < 1e-6:
        return None

    best: dict[str, Any] | None = None
    for csv_file in sorted(enf_logs_dir.glob("*.csv")):
        try:
            timestamps: list[str] = []
            freqs: list[float] = []
            with open(csv_file, "r", encoding="utf-8") as fh:
                reader = csv.reader(fh)
                for row in reader:
                    if len(row) < 2:
                        continue
                    try:
                        f_val = float(row[1])
                    except ValueError:
                        continue
                    timestamps.append(row[0].strip())
                    freqs.append(f_val)
            if len(freqs) < len(trace_hz):
                continue
            ref = np.asarray(freqs, dtype=np.float64)
            win = len(trace_hz)
            for start in range(0, len(ref) - win + 1):
                seg = ref[start : start + win]
                seg_norm = seg - np.mean(seg)
                denom = float(np.linalg.norm(target_norm) * np.linalg.norm(seg_norm))
                if denom < 1e-9:
                    continue
                corr = float(np.dot(target_norm, seg_norm) / denom)
                if best is None or corr > best["correlation"]:
                    best = {
                        "log_file": csv_file.name,
                        "timestamp": timestamps[start],
                        "correlation": round(corr, 4),
                    }
        except Exception:
            continue
    return best if (best and best["correlation"] >= 0.5) else None


def extract(wav_path: Path | None, enf_logs_dir: Path | None = None) -> dict[str, Any]:
    """Classify audio mains hum as 50 Hz (Europe/Asia/Africa/Australia) or 60 Hz (Americas/parts of Asia)."""
    if not wav_path or not wav_path.exists():
        return {"available": False, "grid": "unknown", "confidence": 0.0, "ts_match": None, "reason": "No WAV audio available."}

    try:
        samples, sr = read_wav_mono(wav_path)
    except Exception as exc:
        return {"available": False, "grid": "unknown", "confidence": 0.0, "ts_match": None, "reason": f"Audio read failed: {exc}"}

    if samples.size < sr * 0.5 or sr < 300:
        return {"available": False, "grid": "unknown", "confidence": 0.0, "ts_match": None, "reason": "Audio too short or low sample rate for ENF."}

    # Compute high-resolution PSD via Hann-windowed FFT
    n = len(samples)
    window = np.hanning(n)
    spec = np.abs(np.fft.rfft(samples * window)) ** 2
    freqs = np.fft.rfftfreq(n, d=1.0 / sr)

    p50_f, peak50 = _band_power(freqs, spec, 50.0)
    p50_h2, _ = _band_power(freqs, spec, 100.0)
    p50_h3, _ = _band_power(freqs, spec, 150.0)
    score50 = p50_f + 0.5 * p50_h2 + 0.25 * p50_h3

    p60_f, peak60 = _band_power(freqs, spec, 60.0)
    p60_h2, _ = _band_power(freqs, spec, 120.0)
    p60_h3, _ = _band_power(freqs, spec, 180.0)
    score60 = p60_f + 0.5 * p60_h2 + 0.25 * p60_h3

    # Local noise floor in 42..47 Hz and 64..70 Hz
    noise_mask = ((freqs >= 42.0) & (freqs <= 47.0)) | ((freqs >= 64.0) & (freqs <= 70.0))
    noise_floor = float(np.median(spec[noise_mask])) if np.any(noise_mask) else 1e-12
    noise_floor = max(noise_floor, 1e-12)

    if score50 >= score60:
        winner, peak_hz, win_p, lose_p = "50Hz", peak50, score50, score60
        region_hint = "Consistent with 50 Hz mains grids (Europe, UK, Italy, South Asia/Sri Lanka, Australia, most of Africa)."
    else:
        winner, peak_hz, win_p, lose_p = "60Hz", peak60, score60, score50
        region_hint = "Consistent with 60 Hz mains grids (North America, parts of Japan, Brazil, Saudi Arabia, South Korea)."

    snr_db = round(float(10.0 * np.log10(max(win_p, 1e-12) / noise_floor)), 2)
    ratio = win_p / max(lose_p, 1e-12)

    if snr_db < 6.0 or ratio < 1.8:
        grid = "unknown"
        confidence = round(min(0.4, max(0.0, (snr_db / 20.0))), 3)
        region_hint = "No strong 50 Hz or 60 Hz mains hum detected above background noise."
    else:
        grid = winner
        conf_snr = min(1.0, max(0.0, (snr_db - 6.0) / 24.0))
        conf_ratio = min(1.0, max(0.0, np.log10(ratio) / 2.0))
        confidence = round(0.55 * conf_snr + 0.45 * conf_ratio, 3)

    # Extract coarse 1-second ENF trace around detected nominal frequency
    trace_hz: list[float] = []
    if grid in ("50Hz", "60Hz"):
        nominal = 50.0 if grid == "50Hz" else 60.0
        seg_len = max(sr, int(sr))
        for start in range(0, len(samples) - seg_len + 1, seg_len):
            seg = samples[start : start + seg_len]
            w = np.hanning(len(seg))
            sp = np.abs(np.fft.rfft(seg * w, n=seg_len * 4)) ** 2
            fr = np.fft.rfftfreq(seg_len * 4, d=1.0 / sr)
            _, p_hz = _band_power(fr, sp, nominal, width=0.5)
            trace_hz.append(round(p_hz, 4))

    ts_match = _correlate_local_logs(trace_hz, enf_logs_dir)
    return {
        "available": True,
        "grid": grid,
        "peak_hz": round(peak_hz, 3),
        "confidence": confidence,
        "snr_db": snr_db,
        "power_50hz": round(score50, 4),
        "power_60hz": round(score60, 4),
        "trace_hz": trace_hz[:120],
        "ts_match": ts_match,
        "region_hint": region_hint,
    }
