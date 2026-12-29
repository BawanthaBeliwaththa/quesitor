"""Media inspection, ffmpeg frame/audio extraction, thumbnails & matplotlib spectrograms."""

from __future__ import annotations

import base64
import io
import shutil
import subprocess
import wave
from pathlib import Path

import numpy as np

IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".webp", ".bmp", ".tiff", ".tif", ".gif"}
VIDEO_EXTS = {".mp4", ".mov", ".mkv", ".avi", ".webm", ".m4v", ".ts", ".flv"}
AUDIO_EXTS = {".wav", ".mp3", ".ogg", ".flac", ".m4a", ".aac", ".opus", ".wma"}


def detect_media_kind(path: Path) -> str:
    ext = path.suffix.lower()
    if ext in IMAGE_EXTS:
        return "image"
    if ext in VIDEO_EXTS:
        return "video"
    if ext in AUDIO_EXTS:
        return "audio"
    return "unknown"


def ffmpeg_available() -> bool:
    return shutil.which("ffmpeg") is not None


def extract_video_frames(media_path: Path, frames_dir: Path, max_frames: int = 8) -> list[Path]:
    """Extract representative frames from a video via ffmpeg (gracefully returns [] if missing)."""
    frames_dir.mkdir(parents=True, exist_ok=True)
    if not ffmpeg_available():
        return []
    out_pattern = frames_dir / "frame_%03d.jpg"
    try:
        subprocess.run(
            [
                "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
                "-i", str(media_path),
                "-vf", "fps=0.5,scale=960:-1",
                "-frames:v", str(max_frames),
                str(out_pattern),
            ],
            check=True,
            timeout=60,
        )
    except Exception:
        return []
    return sorted(frames_dir.glob("frame_*.jpg"))


def extract_audio_wav(media_path: Path, out_wav: Path, sample_rate: int = 16000) -> Path | None:
    """Return a PCM WAV path — uses original WAV directly or converts via ffmpeg if available."""
    if media_path.suffix.lower() == ".wav":
        return media_path
    if not ffmpeg_available():
        return None
    out_wav.parent.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(
            [
                "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
                "-i", str(media_path),
                "-vn", "-ac", "1", "-ar", str(sample_rate),
                "-acodec", "pcm_s16le",
                str(out_wav),
            ],
            check=True,
            timeout=60,
        )
        return out_wav if out_wav.exists() and out_wav.stat().st_size > 44 else None
    except Exception:
        return None


def read_wav_mono(wav_path: Path) -> tuple[np.ndarray, int]:
    """Read PCM WAV samples as float32 mono array in [-1, 1] with sample rate."""
    with wave.open(str(wav_path), "rb") as wf:
        sr = wf.getframerate()
        channels = wf.getnchannels()
        sampwidth = wf.getsampwidth()
        raw = wf.readframes(wf.getnframes())
    if not raw:
        return np.array([], dtype=np.float32), sr
    if sampwidth == 1:
        data = (np.frombuffer(raw, dtype=np.uint8).astype(np.float32) - 128.0) / 128.0
    elif sampwidth == 2:
        data = np.frombuffer(raw, dtype=np.int16).astype(np.float32) / 32768.0
    elif sampwidth == 4:
        data = np.frombuffer(raw, dtype=np.int32).astype(np.float32) / 2147483648.0
    else:
        data = np.frombuffer(raw, dtype=np.int16).astype(np.float32) / 32768.0
    if channels > 1:
        data = data.reshape(-1, channels).mean(axis=1)
    return data, sr


def image_to_thumbnail_b64(img_path: Path, max_size: tuple[int, int] = (480, 320)) -> str | None:
    try:
        from PIL import Image
        with Image.open(img_path) as im:
            im = im.convert("RGB")
            im.thumbnail(max_size)
            buf = io.BytesIO()
            im.save(buf, format="JPEG", quality=80)
            return base64.b64encode(buf.getvalue()).decode("ascii")
    except Exception:
        return None


def render_spectrogram_b64(wav_path: Path, max_freq_hz: float = 600.0) -> str | None:
    """Render an audio spectrogram (focused on 0..max_freq_hz for ENF/Doppler inspection) as base64 PNG."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        samples, sr = read_wav_mono(wav_path)
        if samples.size < 64 or sr <= 0:
            return None

        fig, ax = plt.subplots(figsize=(8.0, 3.2), dpi=110)
        fig.patch.set_facecolor("#0f172a")
        ax.set_facecolor("#0f172a")
        nfft = min(2048, max(256, 2 ** int(np.floor(np.log2(max(256, samples.size // 4))))))
        nfft = min(nfft, len(samples)) if len(samples) >= 32 else 32
        noverlap = max(0, nfft // 2)
        ax.specgram(samples, NFFT=nfft, Fs=sr, noverlap=noverlap, cmap="inferno")
        ax.set_ylim(0, min(max_freq_hz, sr / 2))
        ax.set_title("Audio Spectrogram (Low-Frequency ENF / Doppler Band)", color="#f1f5f9", fontsize=11)
        ax.set_xlabel("Time (s)", color="#94a3b8", fontsize=9)
        ax.set_ylabel("Frequency (Hz)", color="#94a3b8", fontsize=9)
        ax.tick_params(colors="#94a3b8", labelsize=8)
        for spine in ax.spines.values():
            spine.set_color("#334155")
        plt.tight_layout()
        buf = io.BytesIO()
        fig.savefig(buf, format="png", facecolor=fig.get_facecolor())
        plt.close(fig)
        return base64.b64encode(buf.getvalue()).decode("ascii")
    except Exception:
        return None
