from pathlib import Path
from pypdf import PdfReader


class LocalPDFReader:
    """Read PDF text only from the configured, trusted PDF directory."""

    def __init__(self, pdf_dir="docs/", max_pages=200):
        self.root = Path(pdf_dir).resolve()
        self.max_pages = max_pages

    def read(self, path):
        requested = Path(path)

        if requested.is_absolute():
            raise ValueError("Absolute PDF paths are not allowed.")

        target = (Path.cwd() / requested).resolve(strict=True)

        try:
            target.relative_to(self.root)
        except ValueError:
            raise ValueError("PDF is outside the permitted directory.")

        if not target.is_file() or target.suffix.lower() != ".pdf":
            raise ValueError("A valid PDF file is required.")

        if target.stat().st_size > 20 * 1024 * 1024:
            raise ValueError("PDF exceeds the 20 MB size limit.")

        reader = PdfReader(str(target))

        if reader.is_encrypted:
            raise ValueError("Encrypted PDFs are not supported.")

        if len(reader.pages) > self.max_pages:
            raise ValueError("PDF exceeds the page limit.")

        text = "\n".join(page.extract_text() or "" for page in reader.pages)

        if not text.strip():
            raise ValueError("No extractable text found in this PDF.")

        return text[:1_000_000]
