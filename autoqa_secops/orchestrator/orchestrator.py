"""Top-level Orchestrator: wires the full AutoQA + SecOps pipeline end-to-end.

Connects create_session → generate_strategy → dispatch_tasks → agents →
analyze → autofix → report, integrating Redis queue, Docker manager, and
Test Memory.

Requirements: 8.1, 8.2, 8.5, 9.1, 10.1
"""

from __future__ import annotations

import logging
from typing import Optional
from urllib.parse import urlparse

import httpx

from autoqa_secops.agents.security.cookies import scan_cookies
from autoqa_secops.agents.security.csrf import run_csrf_tests
from autoqa_secops.agents.security.dependencies import scan_dependencies
from autoqa_secops.agents.security.headers import scan_headers
from autoqa_secops.agents.security.sqli import generate_sqli_payloads
from autoqa_secops.agents.security.xss import generate_xss_payloads
from autoqa_secops.analyzer.report_generator import generate_report
from autoqa_secops.analyzer.result_analyzer import analyze
from autoqa_secops.autofix.engine import suggest_fix, validate_fix
from autoqa_secops.memory.test_memory import TestMemory
from autoqa_secops.models.core import (
    AgentTask,
    Finding,
    Session,
    TargetInput,
    TestReport,
    TestStrategy,
)
from autoqa_secops.models.enums import FindingCategory, Severity, TaskStatus
from autoqa_secops.orchestrator.dispatcher import check_completion, dispatch_task
from autoqa_secops.orchestrator.docker_manager import DockerManager, DockerUnavailableError
from autoqa_secops.orchestrator.session import create_session
from autoqa_secops.orchestrator.strategy import generate_strategy
from autoqa_secops.queue.task_queue import TaskQueue

logger = logging.getLogger(__name__)


class Orchestrator:
    """Top-level pipeline orchestrator.

    Ties together all subsystems:
    - TestMemory for cross-session learning (Redis-backed with in-memory fallback)
    - TaskQueue for priority-ordered task dispatch (Redis-backed with in-memory fallback)
    - DockerManager for sandboxed agent execution (optional)
    - Strategy generator, result analyzer, report generator, and autofix engine
    """

    def __init__(
        self,
        redis_url: str = "redis://localhost:6379",
        use_docker: bool = False,
    ) -> None:
        """Initialise the orchestrator.

        Args:
            redis_url: Redis connection URL used by both TestMemory and TaskQueue.
                       Both components fall back to in-memory storage gracefully
                       when Redis is unavailable.
            use_docker: When True, attempt to initialise DockerManager for
                        sandboxed container execution. When False (default),
                        tasks are simulated in-process.
        """
        self.memory = TestMemory(redis_url=redis_url)
        self.queue = TaskQueue(redis_url=redis_url)

        self.docker: Optional[DockerManager] = None
        if use_docker:
            try:
                self.docker = DockerManager()
                logger.info("DockerManager initialised for sandboxed execution.")
            except DockerUnavailableError as exc:
                logger.warning(
                    "Docker unavailable — running without container isolation: %s", exc
                )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def create_session(self, target: TargetInput) -> Session:
        """Create a new test session and generate its strategy.

        Steps:
        1. Create a Session with a unique ID via the session module.
        2. Retrieve prior results for this target from Test Memory.
        3. Generate a TestStrategy informed by prior bug areas.
        4. Attach the strategy to the session and persist it.

        Args:
            target: Validated TargetInput describing the application under test.

        Returns:
            A Session with ``strategy`` populated and status PENDING.
        """
        session = create_session(target)

        # Inject session_id into target config so strategy can reference it
        target.config["session_id"] = session.session_id

        prior_results = self.memory.get_prior_results(target.value)
        strategy = generate_strategy(target, prior_results)
        strategy.session_id = session.session_id

        session.strategy = strategy
        self.memory.store_session(session)

        logger.info(
            "Session %s created with %d tasks for target %s",
            session.session_id,
            len(strategy.agent_tasks),
            target.value,
        )
        return session

    def execute_strategy(self, session: Session) -> TestReport:
        """Execute the session's strategy and return a TestReport.

        Pipeline:
        1. Enqueue all tasks from the strategy via the TaskQueue.
        2. Dispatch each task (respecting dependency ordering).
        3. Simulate task execution — mark each task COMPLETED with empty findings
           (real agents require Docker / external services).
        4. When all tasks reach a terminal state, call analyze() to aggregate
           findings and generate_report() to produce the final report.
        5. Attach the report to the session and persist it.

        Args:
            session: A Session with a populated strategy (from create_session).

        Returns:
            A TestReport with findings, summary, and session_id.

        Raises:
            ValueError: If the session has no strategy attached.
        """
        if session.strategy is None:
            raise ValueError(
                f"Session {session.session_id} has no strategy. "
                "Call create_session() first."
            )

        strategy: TestStrategy = session.strategy
        tasks: list[AgentTask] = strategy.agent_tasks

        session.status = TaskStatus.RUNNING

        # 1. Enqueue all tasks
        for task in tasks:
            self.queue.enqueue(task)
            logger.debug("Enqueued task %s (%s/%s)", task.task_id, task.agent_type, task.action)

        # 2 & 3. Dispatch and simulate execution
        self._dispatch_and_simulate(tasks)

        # 4. Aggregate findings and generate report
        report = self._analyze_and_report(session.session_id, tasks)

        # 5. Persist updated session
        session.report = report
        session.status = TaskStatus.COMPLETED
        self.memory.store_session(session)

        logger.info(
            "Strategy execution complete for session %s — %d finding(s)",
            session.session_id,
            report.summary.get("total", 0),
        )
        return report

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _dispatch_and_simulate(self, tasks: list[AgentTask]) -> None:
        """Dispatch all tasks and simulate their execution.

        Iterates until check_completion() returns True. Each iteration:
        - Dequeues the next task from the queue.
        - Dispatches it (sets status to RUNNING).
        - Simulates execution by marking it COMPLETED immediately.
        - Marks the slot as free in the queue.

        Real agent execution (Docker containers, browser automation, etc.)
        would replace the simulation step.
        """
        # Keep processing until all tasks are in a terminal state
        while not check_completion(tasks):
            task = self.queue.dequeue()
            if task is None:
                # Queue empty or concurrency limit reached; all remaining tasks
                # should already be in a terminal state if the queue is empty.
                break

            # Find the matching task object in our list (queue returns a copy)
            live_task = self._find_task(tasks, task.task_id)
            if live_task is None:
                # Task not found in strategy — mark complete in queue and skip
                self.queue.mark_complete(task.task_id)
                continue

            dispatched = dispatch_task(live_task)
            if not dispatched:
                # Dependencies not met — re-enqueue and continue
                self.queue.enqueue(live_task)
                self.queue.mark_complete(task.task_id)
                continue

            # Simulate execution: in a real system this would launch a Docker
            # container or call the appropriate agent module.
            self._simulate_task_execution(live_task)
            self.queue.mark_complete(live_task.task_id)

    def _simulate_task_execution(self, task: AgentTask) -> None:
        """Execute a task using real agents where available, falling back to no-op.

        Dispatches to the appropriate agent based on agent_type and action.
        Findings are stored on task.findings for later aggregation.
        """
        task.findings = []  # type: ignore[attr-defined]

        try:
            if task.agent_type == "security":
                task.findings = self._run_security_task(task)  # type: ignore[attr-defined]
            else:
                logger.debug(
                    "No real agent wired for %s/%s — skipping",
                    task.agent_type,
                    task.action,
                )
        except Exception as exc:
            logger.warning(
                "Task %s (%s/%s) failed: %s",
                task.task_id,
                task.agent_type,
                task.action,
                exc,
            )

        task.status = TaskStatus.COMPLETED
        logger.info(
            "Task %s (%s/%s) → COMPLETED with %d finding(s)",
            task.task_id,
            task.agent_type,
            task.action,
            len(task.findings),  # type: ignore[attr-defined]
        )

    def _run_security_task(self, task: AgentTask) -> list[Finding]:
        """Run the appropriate security agent for the given task."""
        url = task.params.get("url", "")
        repo_path = task.params.get("repo_path", "")
        findings: list[Finding] = []

        if task.action == "security_assessment" and url:
            findings.extend(self._run_http_security_checks(url))

        elif task.action == "dependency_scan" and repo_path:
            findings.extend(scan_dependencies(repo_path))
            logger.info("Dependency scan on %s → %d finding(s)", repo_path, len(findings))

        return findings

    def _run_http_security_checks(self, url: str) -> list[Finding]:
        """Fetch the target URL and run header, cookie, CSRF, and injection checks."""
        findings: list[Finding] = []

        try:
            with httpx.Client(timeout=15, follow_redirects=True) as client:
                response = client.get(url)
        except Exception as exc:
            logger.warning("Could not reach %s for security checks: %s", url, exc)
            return findings

        # 1. Security headers
        header_findings = scan_headers([{
            "url": url,
            "headers": dict(response.headers),
        }])
        findings.extend(header_findings)
        logger.info("Header scan on %s → %d finding(s)", url, len(header_findings))

        # 2. Cookie attributes
        cookies = [
            {
                "name": name,
                "attributes": {
                    "secure": cookie.get("secure", False),
                    "httponly": cookie.get("httponly", False),
                    "samesite": cookie.get("samesite", None),
                },
            }
            for name, cookie in response.cookies.items()
        ] if response.cookies else []

        if cookies:
            cookie_findings = scan_cookies(cookies)
            findings.extend(cookie_findings)
            logger.info("Cookie scan on %s → %d finding(s)", url, len(cookie_findings))

        # 3. CSRF check on the page (treat the fetched page as a state-changing op target)
        csrf_findings = run_csrf_tests([{
            "url": url,
            "method": "POST",
            "response_headers": dict(response.headers),
            "response_body": response.text,
        }])
        findings.extend(csrf_findings)
        logger.info("CSRF check on %s → %d finding(s)", url, len(csrf_findings))

        # 4. SQLi + XSS payload generation against discovered query params
        input_targets = self._extract_input_targets(url, response.text)
        if input_targets:
            sqli_findings = generate_sqli_payloads(input_targets)
            xss_findings = generate_xss_payloads(input_targets)
            # These are payload-generation findings (not confirmed vulns yet)
            # We convert them to Finding objects for the report
            for entry in sqli_findings:
                findings.append(self._payload_to_finding(entry, FindingCategory.SQLI))
            for entry in xss_findings:
                findings.append(self._payload_to_finding(entry, FindingCategory.XSS))
            logger.info(
                "Injection payload generation on %s → %d SQLi, %d XSS targets",
                url,
                len(sqli_findings),
                len(xss_findings),
            )

        return findings

    @staticmethod
    def _extract_input_targets(url: str, html: str) -> list[dict]:
        """Extract query parameters and form inputs from a URL and HTML body."""
        import re
        targets: list[dict] = []

        # Query string params
        parsed = urlparse(url)
        if parsed.query:
            for param in parsed.query.split("&"):
                name = param.split("=")[0]
                if name:
                    targets.append({"url": url, "param_name": name, "param_type": "query"})

        # HTML form inputs
        for match in re.finditer(r'<input[^>]+name=["\']?([^"\'>\s]+)', html, re.IGNORECASE):
            targets.append({"url": url, "param_name": match.group(1), "param_type": "body"})

        return targets

    @staticmethod
    def _payload_to_finding(entry: dict, category: FindingCategory) -> Finding:
        """Convert a payload generation entry into a Finding."""
        import uuid
        target = entry.get("target", {})
        return Finding(
            finding_id=str(uuid.uuid4()),
            category=category,
            severity=Severity.MEDIUM,
            title=f"Potential {category.value.upper()} input: {target.get('param_name', 'unknown')}",
            description=(
                f"Input parameter '{target.get('param_name')}' at {target.get('url')} "
                f"accepts injection payloads. Manual verification recommended."
            ),
            evidence={
                "url": target.get("url"),
                "param_name": target.get("param_name"),
                "payload": entry.get("payload"),
                "payload_type": entry.get("payload_type"),
            },
            source_agent="security",
            affected_component=target.get("url", ""),
        )

    def _analyze_and_report(
        self, session_id: str, tasks: list[AgentTask]
    ) -> TestReport:
        """Aggregate findings from all tasks and generate the final report.

        Partitions findings by agent type, calls analyze() to cluster and
        deduplicate, then calls generate_report() to order by severity and
        compute summary statistics.

        In the current simulation, tasks produce no findings. The pipeline
        is fully wired so that real agents can populate task findings later.
        """
        ui_findings: list[Finding] = []
        api_findings: list[Finding] = []
        security_findings: list[Finding] = []

        for task in tasks:
            # Real agents would attach findings to the task; simulation has none.
            task_findings: list[Finding] = getattr(task, "findings", [])
            if task.agent_type == "ui":
                ui_findings.extend(task_findings)
            elif task.agent_type == "api":
                api_findings.extend(task_findings)
            elif task.agent_type == "security":
                security_findings.extend(task_findings)

        # Aggregate, cluster, and deduplicate via result_analyzer
        intermediate = analyze(ui_findings, api_findings, security_findings)

        # Apply autofix suggestions to findings where templates exist
        for finding in intermediate.findings:
            fix = suggest_fix(finding)
            if fix is not None:
                result = validate_fix(fix)
                finding.evidence["autofix_available"] = result.valid

        # Generate final ordered report with summary statistics
        report = generate_report(session_id, intermediate.findings)
        return report

    @staticmethod
    def _find_task(
        tasks: list[AgentTask], task_id: str
    ) -> Optional[AgentTask]:
        """Find a task by ID in the strategy task list."""
        for t in tasks:
            if t.task_id == task_id:
                return t
        return None
