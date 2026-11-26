"""Code analysis on decompiled Java: a small parser, an index with a call graph, and rule packs.

Standard library only. The parser reads the Java that JADX writes (and ordinary Java), not every
corner of the language. It builds classes, methods, fields and call sites with file and line, which is
what the rules and, later, the flow analysis need.
"""
