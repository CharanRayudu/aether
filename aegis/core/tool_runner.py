"""Tool Runner — subprocess execution with scope validation, rate limiting, circuit breaker."""

from __future__ import annotations

import asyncio
import logging
import re
import shutil
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

logger = logging.getLogger("aegis.tool_runner")


@dataclass
class ToolResult:
    tool: str
    command: str
    stdout: str
    stderr: str
    return_code: int
    duration: float
    truncated: bool = False


class CircuitBreaker:
    """Stops probing hosts that are failing repeatedly."""

    def __init__(self, failure_threshold: int = 5, cooldown: float = 60.0):
        self.failure_threshold = failure_threshold
        self.cooldown = cooldown
        self._failures: dict[str, int] = {}
        self._opened_at: dict[str, float] = {}

    def record_failure(self, host: str) -> None:
        self._failures[host] = self._failures.get(host, 0) + 1
        if self._failures[host] >= self.failure_threshold:
            self._opened_at[host] = time.time()

    def record_success(self, host: str) -> None:
        self._failures.pop(host, None)
        self._opened_at.pop(host, None)

    def is_open(self, host: str) -> bool:
        if host not in self._opened_at:
            return False
        elapsed = time.time() - self._opened_at[host]
        if elapsed > self.cooldown:
            self._opened_at.pop(host, None)
            self._failures.pop(host, None)
            return False
        return True


class RateLimiter:
    """Per-host rate limiting."""

    def __init__(self, default_interval: float = 1.0):
        self.default_interval = default_interval
        self._last_request: dict[str, float] = {}
        self._intervals: dict[str, float] = {}

    def set_interval(self, host: str, interval: float) -> None:
        self._intervals[host] = interval

    async def wait(self, host: str) -> None:
        interval = self._intervals.get(host, self.default_interval)
        last = self._last_request.get(host, 0)
        wait_time = interval - (time.time() - last)
        if wait_time > 0:
            await asyncio.sleep(wait_time)
        self._last_request[host] = time.time()


class SafeMethodPolicy:
    """Require human approval before executing HTTP mutation methods in autonomous mode.

    Inspired by shuvonsec/claude-bug-bounty audit_log.py.
    Mutations (POST/PUT/DELETE/PATCH) can alter server state — in unattended runs
    they need explicit sign-off so the operator stays in control.

    Usage:
        policy = SafeMethodPolicy(autonomous=True)
        policy.set_approval_callback(lambda cmd: input(f"Approve? {cmd} [y/N]: ") == "y")
        allowed = await policy.check(command)
    """

    # curl flags that indicate mutation methods
    MUTATION_RE = re.compile(
        r"(?:curl\b.*?(?:-X\s*(POST|PUT|DELETE|PATCH)|--request\s+(POST|PUT|DELETE|PATCH)))",
        re.IGNORECASE,
    )
    # nuclei/ffuf/httpx with POST methods
    NUCLEI_POST_RE = re.compile(
        r"(?:nuclei|ffuf|httpx)\b.*?(?:-m\s*post|-method\s*post)", re.IGNORECASE
    )

    def __init__(self, autonomous: bool = True):
        self.autonomous = autonomous
        self._approval_callback: Optional[Callable[[str], bool]] = None
        self._auto_approved_prefixes: list[str] = []
        self.pending_approvals: list[dict] = []
        self.approved_commands: list[str] = []
        self.blocked_commands: list[str] = []

    def set_approval_callback(self, cb: Callable[[str], bool]) -> None:
        """Register callback invoked when approval is needed. cb(command) → bool."""
        self._approval_callback = cb

    def auto_approve_prefix(self, prefix: str) -> None:
        """Pre-approve all commands starting with prefix (e.g. 'curl -s GET')."""
        self._auto_approved_prefixes.append(prefix.lower())

    def _is_mutation(self, command: str) -> bool:
        return bool(
            self.MUTATION_RE.search(command) or self.NUCLEI_POST_RE.search(command)
        )

    async def check(self, command: str) -> bool:
        """Return True if the command is allowed to execute.

        Read-only commands → always allowed.
        Mutation commands in autonomous mode → requires approval callback.
        Mutation commands with no callback → blocked with audit entry.
        """
        if not self._is_mutation(command):
            return True

        # Pre-approved prefix?
        cmd_lower = command.lower()
        for prefix in self._auto_approved_prefixes:
            if cmd_lower.startswith(prefix):
                return True

        if not self.autonomous:
            # Interactive mode — mutations are fine
            return True

        # Autonomous + mutation → need approval
        entry = {"command": command, "timestamp": time.time()}
        self.pending_approvals.append(entry)
        logger.warning(f"[SafeMethodPolicy] Mutation command requires approval: {command[:120]}")

        if self._approval_callback is not None:
            approved = self._approval_callback(command)
        else:
            # No callback registered — block by default
            approved = False
            logger.warning(
                "[SafeMethodPolicy] No approval callback registered. "
                "Blocking mutation command. Call policy.set_approval_callback() to enable."
            )

        entry["approved"] = approved
        if approved:
            self.approved_commands.append(command)
        else:
            self.blocked_commands.append(command)

        return approved

    def get_audit_summary(self) -> dict:
        return {
            "total_pending": len(self.pending_approvals),
            "approved": len(self.approved_commands),
            "blocked": len(self.blocked_commands),
        }


class ToolRunner:
    """Execute security tools with safety controls."""

    def __init__(self, scope_enforcer, rate_limit: float = 1.0, timeout: float = 300.0,
                 autonomous: bool = True):
        self.scope = scope_enforcer
        self.timeout = timeout
        self.rate_limiter = RateLimiter(default_interval=rate_limit)
        self.circuit_breaker = CircuitBreaker()
        self.safe_method_policy = SafeMethodPolicy(autonomous=autonomous)
        self.audit_log: list[dict] = []

    def is_tool_available(self, tool_name: str) -> bool:
        return shutil.which(tool_name) is not None

    async def run(self, command: str, host: str = "", timeout: float | None = None) -> ToolResult:
        """Execute a command with full safety controls."""
        effective_timeout = timeout or self.timeout

        # SafeMethodPolicy — block unapproved mutations in autonomous mode
        if not await self.safe_method_policy.check(command):
            return ToolResult(
                tool=command.split()[0] if command else "unknown",
                command=command,
                stdout="",
                stderr="BLOCKED by SafeMethodPolicy: mutation method requires human approval in autonomous mode.",
                return_code=-5,
                duration=0.0,
            )

        # Scope check
        if not self.scope.validate_command(command):
            return ToolResult(
                tool=command.split()[0] if command else "unknown",
                command=command,
                stdout="",
                stderr=f"BLOCKED: Command targets out-of-scope resource",
                return_code=-1,
                duration=0.0,
            )

        # Circuit breaker
        if host and self.circuit_breaker.is_open(host):
            return ToolResult(
                tool=command.split()[0],
                command=command,
                stdout="",
                stderr=f"CIRCUIT OPEN: Host {host} has too many failures. Cooling down.",
                return_code=-2,
                duration=0.0,
            )

        # Rate limit
        if host:
            await self.rate_limiter.wait(host)

        start = time.time()
        try:
            proc = await asyncio.create_subprocess_shell(
                command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(), timeout=effective_timeout
            )
            duration = time.time() - start

            stdout = stdout_bytes.decode("utf-8", errors="replace")
            stderr = stderr_bytes.decode("utf-8", errors="replace")
            truncated = False

            # Truncate massive outputs
            max_size = 50_000
            if len(stdout) > max_size:
                stdout = stdout[:max_size] + "\n... [TRUNCATED]"
                truncated = True

            result = ToolResult(
                tool=command.split()[0],
                command=command,
                stdout=stdout,
                stderr=stderr,
                return_code=proc.returncode or 0,
                duration=duration,
                truncated=truncated,
            )

            if host:
                if proc.returncode == 0:
                    self.circuit_breaker.record_success(host)
                else:
                    self.circuit_breaker.record_failure(host)

        except asyncio.TimeoutError:
            duration = time.time() - start
            result = ToolResult(
                tool=command.split()[0],
                command=command,
                stdout="",
                stderr=f"TIMEOUT: Command exceeded {effective_timeout}s",
                return_code=-3,
                duration=duration,
            )
            if host:
                self.circuit_breaker.record_failure(host)

        # Audit log
        self.audit_log.append({
            "timestamp": time.time(),
            "command": command,
            "host": host,
            "return_code": result.return_code,
            "duration": result.duration,
        })

        return result

    async def run_tool(self, tool_name: str, args: str, host: str = "",
                       timeout: float | None = None) -> ToolResult:
        """Run a named tool with arguments."""
        if not self.is_tool_available(tool_name):
            return ToolResult(
                tool=tool_name,
                command=f"{tool_name} {args}",
                stdout="",
                stderr=f"Tool '{tool_name}' not found. Install it first.",
                return_code=-4,
                duration=0.0,
            )
        return await self.run(f"{tool_name} {args}", host=host, timeout=timeout)
