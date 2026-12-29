"""Local GeoCLIP / CLIP visual geolocation prior extractor (zero network when offline)."""

from __future__ import annotations

from pathlib import Path
from typing import Any


def extract(image_path: Path | None, cfg: dict[str, Any]) -> dict[str, Any]:
    gp_cfg = cfg.get("geo_prior") or {}
    model_name = str(gp_cfg.get("model", "geoclip"))
    top_k = max(1, min(20, int(gp_cfg.get("top_k", 8))))
    net_enabled = bool((cfg.get("network") or {}).get("enabled", False))

    if not image_path or not image_path.exists():
        return {"available": False, "model": model_name, "clusters": [], "reason": "No image provided."}

    # 1. Try GeoCLIP if installed
    if model_name.lower() == "geoclip":
        try:
            from geoclip import GeoCLIP  # type: ignore

            model = GeoCLIP()
            top_pred_gps, top_pred_prob = model.predict(str(image_path), top_k=top_k)
            clusters = [
                {
                    "lat": round(float(coord[0]), 5),
                    "lon": round(float(coord[1]), 5),
                    "probability": round(float(prob), 4),
                    "label": f"GeoCLIP cluster #{i + 1}",
                }
                for i, (coord, prob) in enumerate(zip(top_pred_gps, top_pred_prob))
            ]
            return {"available": True, "model": "geoclip", "clusters": clusters}
        except ImportError:
            pass
        except Exception as exc:
            return {"available": False, "model": "geoclip", "clusters": [], "reason": f"GeoCLIP inference failed: {exc}"}

    # 2. Optional local HuggingFace CLIP fallback (strictly local_files_only unless network enabled)
    try:
        import torch  # type: ignore
        from PIL import Image
        from transformers import CLIPModel, CLIPProcessor  # type: ignore

        clip_id = model_name if "clip" in model_name.lower() and model_name.lower() != "geoclip" else "openai/clip-vit-base-patch32"
        regions = [
            ("Western Europe", 48.8566, 2.3522),
            ("Southern Europe / Mediterranean", 41.9028, 12.4964),
            ("North America (East)", 40.7128, -74.0060),
            ("North America (West)", 37.7749, -122.4194),
            ("South Asia", 6.9271, 79.8612),
            ("East Asia", 35.6762, 139.6503),
            ("Southeast Asia", 1.3521, 103.8198),
            ("Oceania", -33.8688, 151.2093),
        ]
        labels = [f"a photo taken in {r[0]}" for r in regions]
        processor = CLIPProcessor.from_pretrained(clip_id, local_files_only=not net_enabled)
        model = CLIPModel.from_pretrained(clip_id, local_files_only=not net_enabled)
        with Image.open(image_path) as im:
            inputs = processor(text=labels, images=im.convert("RGB"), return_tensors="pt", padding=True)
        with torch.no_grad():
            probs = model(**inputs).logits_per_image.softmax(dim=1)[0].tolist()
        ranked = sorted(zip(regions, probs), key=lambda x: x[1], reverse=True)[:top_k]
        return {
            "available": True,
            "model": clip_id,
            "clusters": [
                {"lat": r[1], "lon": r[2], "probability": round(float(p), 4), "label": r[0]}
                for r, p in ranked
            ],
        }
    except ImportError:
        return {
            "available": False,
            "model": model_name,
            "clusters": [],
            "reason": "Neither geoclip nor transformers is installed (install optional extra .[ml]).",
        }
    except Exception as exc:
        return {
            "available": False,
            "model": model_name,
            "clusters": [],
            "reason": f"Local CLIP/GeoCLIP weights unavailable offline: {exc}",
        }
