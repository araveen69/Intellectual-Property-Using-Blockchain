import hashlib
import re
from pathlib import Path

import imagehash
from PIL import Image, UnidentifiedImageError
from io import BytesIO


TEXT_SUFFIXES = {".txt", ".md", ".rst", ".csv"}
IMAGE_SUFFIXES = {".bmp", ".gif", ".jpeg", ".jpg", ".png", ".tif", ".tiff", ".webp"}


def _text_simhash(data):
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None
    normalized = " ".join(re.findall(r"\w+", text.casefold()))
    if not normalized:
        return None
    features = (
        [normalized[index:index + 3] for index in range(len(normalized) - 2)]
        if len(normalized) >= 3
        else [normalized]
    )
    vector = [0] * 64
    for feature in features:
        value = int.from_bytes(
            hashlib.sha256(feature.encode("utf-8")).digest()[:8],
            "big",
        )
        for bit in range(64):
            vector[bit] += 1 if value & (1 << bit) else -1
    fingerprint = sum(
        1 << bit for bit, weight in enumerate(vector) if weight >= 0
    )
    return f"{fingerprint:016x}"


def fingerprint(data, filename):
    suffix = Path(filename or "").suffix.lower()
    if suffix in TEXT_SUFFIXES:
        return {"text_simhash": _text_simhash(data), "image_phash": None}
    if suffix in IMAGE_SUFFIXES:
        try:
            with Image.open(BytesIO(data)) as image:
                value = imagehash.phash(image)
        except (UnidentifiedImageError, OSError):
            return {"text_simhash": None, "image_phash": None}
        return {"text_simhash": None, "image_phash": str(value)}
    return {"text_simhash": None, "image_phash": None}


def compare_fingerprints(left, right, threshold=0.86):
    matches = []
    for key, modality in (
        ("text_simhash", "text"),
        ("image_phash", "image"),
    ):
        first, second = left.get(key), right.get(key)
        if not first or not second or len(first) != len(second):
            continue
        distance = (int(first, 16) ^ int(second, 16)).bit_count()
        similarity = 1 - distance / (len(first) * 4)
        if similarity >= threshold:
            matches.append(
                {
                    "modality": modality,
                    "similarity": round(similarity, 4),
                }
            )
    return matches
