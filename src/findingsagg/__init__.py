"""findings-aggregator - merge JSON output from many security scanners into one report.

Reads the ``--json`` output of tools like github-actions-auditor, jwt-inspector,
or any tool emitting the simple normalized schema, then renders a unified
Markdown / HTML report. Standard library only.
"""
__version__ = "0.1.0"
