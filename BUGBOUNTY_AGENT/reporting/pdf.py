"""PDF report generation from Markdown content."""
from __future__ import annotations

import html as _html
import logging
import re
from pathlib import Path

logger = logging.getLogger(__name__)

# Patterns considered dangerous in HTML output destined for PDF rendering.
_DANGEROUS_TAG_RE = re.compile(
    r"<\s*/?\s*(script|iframe|object|embed|applet|form|input|textarea|button|link"
    r"|meta|base|svg\b[^>]*\bon\w+)[^>]*>",
    re.IGNORECASE,
)


def _sanitize_html(html_content: str) -> str:
    """Strip dangerous HTML tags from rendered markdown output."""
    return _DANGEROUS_TAG_RE.sub("", html_content)


def render_pdf(markdown_content: str, out_path: Path) -> Path:
    """Convert Markdown report to PDF.

    Requires ``weasyprint`` and ``markdown`` packages.

    Args:
        markdown_content: Raw Markdown string to render.
        out_path: Destination file path for the PDF.

    Returns:
        The resolved output Path.

    Raises:
        RuntimeError: If weasyprint or markdown is not installed.
    """
    try:
        import markdown as md  # type: ignore[import]
        from weasyprint import HTML  # type: ignore[import]
    except ImportError as exc:
        raise RuntimeError(
            "PDF export requires weasyprint and markdown packages. "
            "Install with: pip install weasyprint markdown"
        ) from exc

    raw_html = md.markdown(
        markdown_content, extensions=["tables", "fenced_code"]
    )
    html_content = _sanitize_html(raw_html)
    styled_html = f"""
    <html><head><style>
        body {{ font-family: sans-serif; margin: 40px; line-height: 1.6; }}
        h1 {{ color: #1a1a2e; border-bottom: 2px solid #e94560; padding-bottom: 8px; }}
        h2 {{ color: #16213e; margin-top: 24px; }}
        table {{ border-collapse: collapse; width: 100%; margin: 16px 0; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #16213e; color: white; }}
        tr:nth-child(even) {{ background-color: #f2f2f2; }}
        code {{ background: #f0f0f0; padding: 2px 6px; border-radius: 3px; }}
        pre {{ background: #1a1a2e; color: #e0e0e0; padding: 16px; border-radius: 4px; overflow-x: auto; }}
    </style></head><body>{html_content}</body></html>
    """

    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    HTML(string=styled_html).write_pdf(str(out_path))
    logger.info("pdf_exported path=%s", out_path)
    return out_path


def pdf_available() -> bool:
    """Check if PDF export dependencies are installed.

    Returns:
        True if weasyprint and markdown are importable.
    """
    try:
        import markdown  # noqa: F401
        import weasyprint  # noqa: F401
        return True
    except ImportError:
        return False
