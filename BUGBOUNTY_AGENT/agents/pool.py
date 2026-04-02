from __future__ import annotations

import concurrent.futures
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any


@dataclass
class AgentTask:
    agent: str
    tool: str
    target: str
    params: dict[str, Any] = field(default_factory=dict)

@dataclass
class AgentResult:
    task: AgentTask
    success: bool
    output: str = ""
    error: str = ""

class AgentPool:
    def __init__(self, max_workers: int = 2) -> None:
        self._max_workers = max_workers
        self._handlers: dict[str, Callable] = {}

    def register(self, agent: str, handler: Callable) -> None:
        self._handlers[agent] = handler

    def dispatch(self, task: AgentTask) -> AgentResult:
        handler = self._handlers.get(task.agent)
        if not handler:
            return AgentResult(task=task, success=False, error=f"No handler for {task.agent}")
        try:
            output = handler(task)
            return AgentResult(task=task, success=True, output=str(output))
        except Exception as e:
            return AgentResult(task=task, success=False, error=str(e))

    def dispatch_parallel(self, tasks: list[AgentTask]) -> list[AgentResult]:
        with concurrent.futures.ThreadPoolExecutor(max_workers=self._max_workers) as ex:
            futures = {ex.submit(self.dispatch, t): t for t in tasks}
            return [f.result() for f in concurrent.futures.as_completed(futures)]
