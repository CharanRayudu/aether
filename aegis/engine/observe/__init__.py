"""Observation Layer — Native active exploration that builds the WorldModel.

This is the fundamental shift from "tool wrapper" to "security researcher":

    OLD:  Run subfinder → parse output → run httpx → parse output → feed LLM
    NEW:  Crawl natively → observe every exchange → build WorldModel in real-time
          → AuthMatrix probes all role boundaries → StateExplorer maps workflows

Modules:
    native_crawler.py   — Active HTTP exploration without subprocesses
    auth_matrix.py      — Permission matrix: every endpoint × every auth role
    state_explorer.py   — Workflow state machine mapping and fuzzing
"""

from aegis.observe.native_crawler import NativeCrawler, CrawlResult
from aegis.observe.auth_matrix import AuthMatrixBuilder, PermissionMatrix
from aegis.observe.state_explorer import StateExplorer, WorkflowMap

__all__ = [
    "NativeCrawler", "CrawlResult",
    "AuthMatrixBuilder", "PermissionMatrix",
    "StateExplorer", "WorkflowMap",
]
