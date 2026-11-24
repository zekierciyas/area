"""Report renderers. Each takes the scan JSON dict and returns text."""
from .md import render_markdown

RENDERERS = {"md": render_markdown}
