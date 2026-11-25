"""Report renderers. Each takes the scan JSON dict and an audience, and returns str or bytes."""
from .docx import render_docx
from .html import render_html
from .md import render_markdown
from .model import AUDIENCES
from .pdf import render_pdf
from .sarif import render_sarif

RENDERERS = {"md": render_markdown, "html": render_html, "pdf": render_pdf, "docx": render_docx,
             "sarif": render_sarif}
BINARY = {"pdf", "docx"}
EXTENSIONS = {"md": ".md", "html": ".html", "pdf": ".pdf", "docx": ".docx", "json": ".json",
              "sarif": ".sarif"}
