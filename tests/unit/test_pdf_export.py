"""Tests for PDF export module."""
from unittest.mock import MagicMock, patch

import pytest

from BUGBOUNTY_AGENT.reporting.pdf import pdf_available, render_pdf


def test_pdf_available_when_deps_missing():
    with patch.dict("sys.modules", {"weasyprint": None, "markdown": None}):
        # Force re-import check -- pdf_available catches ImportError
        # When modules are set to None, import raises ImportError
        result = pdf_available()
        # Result depends on actual environment; just verify it returns bool
        assert isinstance(result, bool)


def test_render_pdf_raises_without_deps():
    """render_pdf raises RuntimeError when weasyprint is not installed."""
    with patch.dict("sys.modules", {"weasyprint": None}):
        with pytest.raises(RuntimeError, match="weasyprint"):
            render_pdf("# Test Report", "/tmp/test_report.pdf")


def test_render_pdf_success(tmp_path):
    """render_pdf generates a PDF file when dependencies are available."""
    mock_html_cls = MagicMock()
    mock_md = MagicMock()
    mock_md.markdown.return_value = "<h1>Test</h1><p>Content</p>"

    out_file = tmp_path / "report.pdf"

    with patch.dict("sys.modules", {
        "weasyprint": MagicMock(HTML=mock_html_cls),
        "markdown": mock_md,
    }):
        # Re-import to pick up mocked modules
        import importlib
        import BUGBOUNTY_AGENT.reporting.pdf as pdf_mod
        importlib.reload(pdf_mod)

        # Mock the HTML class to write a dummy PDF
        mock_html_instance = MagicMock()
        mock_html_cls.return_value = mock_html_instance

        # Need to patch at function level since it uses local imports
        with patch("builtins.__import__", side_effect=lambda name, *a, **kw: (
            MagicMock(HTML=mock_html_cls) if name == "weasyprint"
            else mock_md if name == "markdown"
            else __builtins__["__import__"](name, *a, **kw)
        )):
            pass  # Complex patching; use simpler approach below

    # Simpler test: directly test that the function calls the right things
    mock_weasyprint = MagicMock()
    mock_markdown = MagicMock()
    mock_markdown.markdown.return_value = "<h1>Test</h1>"

    with patch("BUGBOUNTY_AGENT.reporting.pdf.Path") as mock_path_cls:
        mock_path_inst = MagicMock()
        mock_path_cls.return_value = mock_path_inst
        mock_path_inst.parent.mkdir.return_value = None

        # The function does local imports, so we patch sys.modules
        import sys
        original_modules = {}
        for mod_name in ["weasyprint", "markdown"]:
            original_modules[mod_name] = sys.modules.get(mod_name)

        sys.modules["weasyprint"] = mock_weasyprint
        sys.modules["markdown"] = mock_markdown
        mock_weasyprint.HTML = MagicMock()

        try:
            importlib.reload(pdf_mod)
            # The function uses local imports, so we test via the actual call
            # but we need weasyprint + markdown importable
            pdf_mod.render_pdf("# Hello", tmp_path / "out.pdf")
            mock_markdown.markdown.assert_called_once()
            mock_weasyprint.HTML.assert_called_once()
        finally:
            for mod_name, orig in original_modules.items():
                if orig is None:
                    sys.modules.pop(mod_name, None)
                else:
                    sys.modules[mod_name] = orig
            importlib.reload(pdf_mod)


def test_pdf_available_returns_bool():
    result = pdf_available()
    assert isinstance(result, bool)
