from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional


class Alert(BaseModel):
    """The initial alert that triggered the incident."""
    id: str = Field(description="Unique alert identifier")
    name: str = Field(description="Alert name")
    severity: str = Field(description="critical | warning | info")
    fired_at: str = Field(description="ISO timestamp when alert fired")
    service: str = Field(description="Service that triggered the alert")
    threshold_breached: str = Field(description="Threshold condition breached")
    current_value: float = Field(description="Current metric value")


class ServiceSummary(BaseModel):
    """Summary of a service visible to the agent."""
    name: str = Field(description="Service name")
    status: str = Field(description="healthy | degraded | failed | restarting")
    health_score: float = Field(ge=0.0, le=1.0, description="Health score 0-1")
    upstream: List[str] = Field(default_factory=list, description="Upstream dependencies")
    downstream: List[str] = Field(default_factory=list, description="Downstream dependencies")


class Deployment(BaseModel):
    """A recent deployment record."""
    service: str = Field(description="Service that was deployed")
    version: str = Field(description="Version deployed")
    deployed_at: str = Field(description="ISO timestamp of deployment")
    deployed_by: str = Field(description="Who/what triggered the deployment")


class SystemSnapshot(BaseModel):
    """Current system state visible to the agent."""
    services: List[ServiceSummary] = Field(default_factory=list)
    recent_deployments: List[Deployment] = Field(default_factory=list)


class MetricResult(BaseModel):
    """Result of a metrics query."""
    service: str = Field(description="Service queried")
    metric: str = Field(description="Metric name")
    data: List[float] = Field(description="Time-series data (5-min buckets)")
    window_minutes: int = Field(description="Query window in minutes")


class LogEntry(BaseModel):
    """A single log entry."""
    ts: str = Field(description="Timestamp")
    level: str = Field(description="Log level: ERROR, WARN, INFO, DEBUG")
    msg: str = Field(description="Log message")
    service: str = Field(description="Source service")


class RunbookStep(BaseModel):
    """A single step in a runbook."""
    step: int = Field(description="Step number")
    instruction: str = Field(description="Step instruction text")


class Runbook(BaseModel):
    """The incident response runbook."""
    id: str = Field(description="Runbook identifier")
    title: str = Field(description="Runbook title")
    current_step: int = Field(description="Current step number")
    total_steps: int = Field(description="Total number of steps")
    steps: List[RunbookStep] = Field(default_factory=list)
    notes: Dict[int, str] = Field(default_factory=dict, description="Agent-added notes per step")


class TimelineEvent(BaseModel):
    """An event in the incident timeline."""
    t_minus_minutes: float = Field(description="Minutes before the alert fired")
    event: str = Field(description="Event description")


class PostMortem(BaseModel):
    """Structured post-mortem for escalation or resolution."""
    incident_summary: str = Field(default="", description="Incident summary (min 50 chars)")
    root_cause: str = Field(default="", description="Root cause description")
    root_cause_service: str = Field(default="", description="Service name of root cause")
    timeline: List[Dict[str, Any]] = Field(default_factory=list, description="Timeline entries")
    remediation_applied: str = Field(default="", description="Remediation that was applied")
    prevention_steps: List[str] = Field(default_factory=list, description="Prevention steps")
    severity_assessment: str = Field(default="sev3", description="sev1 | sev2 | sev3")


class DiagnosticResult(BaseModel):
    """Result of a diagnostic command."""
    command: str = Field(description="Command that was run")
    output: str = Field(description="Command output")
    service: str = Field(description="Target service")


class Observation(BaseModel):
    """What the agent sees: alert, system state, queried data, runbook, and timeline."""
    alert: Alert
    system_snapshot: SystemSnapshot
    metrics_queried: List[MetricResult] = Field(default_factory=list)
    logs_queried: List[LogEntry] = Field(default_factory=list)
    diagnostics_run: List[DiagnosticResult] = Field(default_factory=list)
    runbook: Runbook
    incident_timeline: List[TimelineEvent] = Field(default_factory=list)
    elapsed_minutes: float = Field(default=0.0, description="Minutes elapsed since alert")
    actions_taken: List[str] = Field(default_factory=list, description="Action types taken so far")
    episode_id: str = Field(default="", description="Episode identifier")


class Action(BaseModel):
    """The agent's action: a type and parameters dict."""
    type: str = Field(description="Action type: query_metrics, query_logs, get_topology, run_diagnostic, execute_remediation, escalate, update_runbook, mark_resolved")
    parameters: Dict[str, Any] = Field(default_factory=dict, description="Action-specific parameters")


class Reward(BaseModel):
    """Graded feedback with partial-progress signals."""
    total_score: float = Field(ge=0.0, le=1.0, description="Normalized episode score 0-1")
    step_reward: float = Field(description="Reward delta for this step")
    cumulative: float = Field(description="Cumulative raw reward")
    reason: str = Field(default="", description="Why this reward was given")
    diagnostic_score: float = Field(ge=0.0, le=1.0, description="Diagnostic progress 0-1")
    resolution_score: float = Field(ge=0.0, le=1.0, description="Resolution progress 0-1")
    penalty_score: float = Field(le=0.0, description="Accumulated penalties (negative)")
    feedback: str = Field(default="", description="Human-readable grading feedback")
