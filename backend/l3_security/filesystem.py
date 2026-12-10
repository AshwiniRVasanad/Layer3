from pathlib import PurePosixPath


def validate_pdf_path(path, pdf_dir="docs/"):
    if not isinstance(path, str) or not path.strip():
        return False

    path = path.strip().replace("\\", "/")
    root = pdf_dir.strip().replace("\\", "/").strip("/")

    if not root or "\x00" in path:
        return False

    if path.startswith("/") or ":" in path:
        return False

    parts = path.split("/")

    if any(part in ("", ".", "..") for part in parts):
        return False

    if len(parts) < 2:
        return False

    if parts[0].lower() != root.split("/")[0].lower():
        return False

    if not path.lower().endswith(".pdf"):
        return False

    return True
