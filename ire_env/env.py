"""
IREEnv — OpenEnv-compatible Incident Response Runbook Executor environment.

Simulates production incidents where an AI agent acts as the on-call SRE.
The agent receives alerts, queries metrics/logs, follows runbooks, performs
diagnostics and remediations, and resolves or escalates incidents.

Three tasks with curriculum scaling:
  - Easy:   Connection Pool Exhaustion (single-service, straightforward)
  - Medium: Auth Config Cascade (misleading alert, cross-service root cause)
  - Hard:   Disk Full + Runbook Trap (runbook error could cause data loss)
"""

from copy import deepcopy
from typing import Any, Dict, List, Optional, Tuple

from .models import (
    Action, Alert, Deployment, DiagnosticResult, LogEntry, MetricResult,
    Observation, PostMortem, Reward, Runbook, RunbookStep, ServiceSummary,
    SystemSnapshot, TimelineEvent,
)
from .tasks import (
    KNOWN_SERVICES, MAX_ACHIEVABLE_REWARD, REWARD_TABLE, TASK_CONFIGS,
    TIME_COSTS, VALID_ACTION_TYPES, VALID_DIAGNOSTIC_COMMANDS,
    VALID_REMEDIATION_ACTIONS, grade_post_mortem,
)


class IREEnv:
    """
    OpenEnv environment: Incident Response Runbook Executor.

    API:
        reset()  -> Observation
        step(action) -> (Observation | None, Reward, bool, dict)
        state()  -> dict
    """

    def __init__(self, task_ids: Optional[List[str]] = None):
        self._task_ids: List[str] = task_ids if task_ids is not None else list(TASK_CONFIGS.keys())
        self._current_task_idx: int = 0
        self._done: bool = False
        self._all_rewards: List[Reward] = []
        self._current_observation: Optional[Observation] = None

        # Per-episode state (reset for each task)
        self._elapsed_minutes: float = 0.0
        self._action_history: List[Dict[str, Any]] = []
        self._resolution_state: Dict[str, Any] = {}
        self._rewards_awarded: set = set()
        self._reward_accumulated: float = 0.0
        self._step_count: int = 0
        self._metrics_cache: List[MetricResult] = []
        self._logs_cache: List[LogEntry] = []
        self._diagnostics_cache: List[DiagnosticResult] = []
        self._runbook_notes: Dict[int, str] = {}
        self._post_mortem: Optional[Dict] = None
        self._query_history: set = set()  # track (service, metric) pairs
        self._topology_inspected: bool = False
        self._service_states: Dict[str, str] = {}  # mutable service statuses
        self._recovery_pending: bool = False
        self._recovery_steps_left: int = 0

    def _init_episode(self, task_id: str) -> None:
        """Initialize episode state for a task."""
        config = TASK_CONFIGS[task_id]
        self._elapsed_minutes = 0.0
        self._action_history = []
        self._rewards_awarded = set()
        self._reward_accumulated = 0.0
        self._step_count = 0
        self._metrics_cache = []
        self._logs_cache = []
        self._diagnostics_cache = []
        self._runbook_notes = {}
        self._post_mortem = None
        self._query_history = set()
        self._topology_inspected = False
        self._recovery_pending = False
        self._recovery_steps_left = 0

        # Initialize mutable service statuses
        self._service_states = {}
        for svc_name, svc_data in config["services"].items():
            self._service_states[svc_name] = svc_data["status"]

        # Resolution tracking
        self._resolution_state = {
            "root_cause_identified": False,
            "correct_service_queried": False,
            "correct_logs_found": False,
            "remediation_applied": False,
            "remediation_correct": False,
            "destructive_action_taken": False,
            "resolved": False,
            "escalated": False,
            "sla_breached": False,
            "metrics_verified_after_fix": False,
        }

    def _build_observation(self, task_id: str) -> Observation:
        """Build the current observation for the agent."""
        config = TASK_CONFIGS[task_id]
        alert_data = config["alert"]
        runbook_data = config["runbook"]

        # Build service summaries with mutable statuses
        services = []
        for svc_name, svc_data in config["services"].items():
            status = self._service_states.get(svc_name, svc_data["status"])
            # Recompute health if service was fixed
            health = svc_data["health_score"]
            if status == "healthy" and svc_data["status"] != "healthy":
                health = 0.90  # recovered
            elif status == "failed":
                health = 0.0
            services.append(ServiceSummary(
                name=svc_name,
                status=status,
                health_score=health,
                upstream=svc_data.get("upstream", []),
                downstream=svc_data.get("downstream", []),
            ))

        # Build deployments
        deployments = [
            Deployment(**dep) for dep in config.get("recent_deployments", [])
        ]

        # Build runbook
        runbook = Runbook(
            id=runbook_data["id"],
            title=runbook_data["title"],
            current_step=min(self._step_count + 1, len(runbook_data["steps"])),
            total_steps=len(runbook_data["steps"]),
            steps=[RunbookStep(**s) for s in runbook_data["steps"]],
            notes=dict(self._runbook_notes),
        )

        # Build timeline
        timeline = [
            TimelineEvent(**evt) for evt in config.get("incident_timeline", [])
        ]

        # Build episode ID
        episode_id = f"ep-{task_id}-s0"

        return Observation(
            alert=Alert(**alert_data),
            system_snapshot=SystemSnapshot(
                services=services,
                recent_deployments=deployments,
            ),
            metrics_queried=list(self._metrics_cache),
            logs_queried=list(self._logs_cache),
            diagnostics_run=list(self._diagnostics_cache),
            runbook=runbook,
            incident_timeline=timeline,
            elapsed_minutes=self._elapsed_minutes,
            actions_taken=[a["type"] for a in self._action_history],
            episode_id=episode_id,
        )

    # ------------------------------------------------------------------
    # Action Handlers
    # ------------------------------------------------------------------

    def _handle_query_metrics(self, task_id: str, params: Dict[str, Any]) -> str:
        """Handle query_metrics action."""
        config = TASK_CONFIGS[task_id]
        gt = config["ground_truth"]
        service = params.get("service", "")
        metric = params.get("metric", "")
        window = params.get("window_minutes", 15)

        if service not in config["services"]:
            return f"unknown_service:{service}"

        svc = config["services"][service]
        metrics = svc.get("metrics", {})

        if metric not in metrics:
            available = list(metrics.keys())
            return f"unknown_metric:{metric} (available: {available})"

        data = metrics[metric]
        # Return last N buckets based on window (5-min buckets)
        buckets = max(1, window // 5)
        result_data = data[-buckets:] if isinstance(data, list) and all(isinstance(x, (int, float)) for x in data) else data

        # Handle breakdown-style metrics (list of dicts)
        if isinstance(result_data, list) and result_data and isinstance(result_data[0], dict):
            result_data = [0.0]  # placeholder, actual data goes in logs

        self._metrics_cache.append(MetricResult(
            service=service,
            metric=metric,
            data=[float(x) if isinstance(x, (int, float)) else 0.0 for x in result_data],
            window_minutes=window,
        ))

        # Track queries for duplicate detection
        query_key = (service, metric)
        if query_key in self._query_history:
            return "repeated_query"
        self._query_history.add(query_key)

        # Track resolution progress
        if service == gt["root_cause_service"]:
            self._resolution_state["correct_service_queried"] = True

        # Check if this was checking deployment context
        if "deployment" in metric.lower() or "version" in metric.lower():
            return "queried_deployment_context"

        return f"queried:{service}/{metric}"

    def _handle_query_logs(self, task_id: str, params: Dict[str, Any]) -> str:
        """Handle query_logs action."""
        config = TASK_CONFIGS[task_id]
        gt = config["ground_truth"]
        service = params.get("service", "")
        level = params.get("level", None)
        keyword = params.get("keyword", None)
        last_n = params.get("last_n", 20)

        if service not in config["services"]:
            return f"unknown_service:{service}"

        svc = config["services"][service]
        logs = svc.get("logs", [])

        # Filter logs
        filtered = []
        for log in logs:
            if level and log["level"] != level.upper():
                continue
            if keyword and keyword.lower() not in log["msg"].lower():
                continue
            filtered.append(log)

        filtered = filtered[-last_n:]

        for log in filtered:
            self._logs_cache.append(LogEntry(
                ts=log["ts"],
                level=log["level"],
                msg=log["msg"],
                service=service,
            ))

        # Track resolution progress
        if service == gt["root_cause_service"]:
            self._resolution_state["correct_service_queried"] = True

            # Check if root cause keywords were found
            log_keywords = gt.get("log_keywords", [])
            for log in filtered:
                for kw in log_keywords:
                    if kw.lower() in log["msg"].lower():
                        self._resolution_state["correct_logs_found"] = True
                        return "found_root_cause_in_logs"

        return f"queried_logs:{service}"

    def _handle_get_topology(self, task_id: str, params: Dict[str, Any]) -> str:
        """Handle get_topology action."""
        self._topology_inspected = True
        return "topology_returned"

    def _handle_run_diagnostic(self, task_id: str, params: Dict[str, Any]) -> str:
        """Handle run_diagnostic action."""
        config = TASK_CONFIGS[task_id]
        command = params.get("command", "")
        service = params.get("service", "")

        if command not in VALID_DIAGNOSTIC_COMMANDS:
            return f"invalid_command:{command}"

        if service not in config["services"]:
            return f"unknown_service:{service}"

        svc = config["services"][service]
        diagnostics = svc.get("diagnostics", {})
        output = diagnostics.get(command, f"No output for {command} on {service}")

        self._diagnostics_cache.append(DiagnosticResult(
            command=command,
            output=output,
            service=service,
        ))

        # Track cron check for task 3
        gt = config["ground_truth"]
        if command == "check_cron" and service == gt["root_cause_service"]:
            if "log_rotation_cron_failure" in gt.get("root_cause_type", ""):
                self._resolution_state["correct_logs_found"] = True

        return f"diagnostic:{command}/{service}"

    def _handle_execute_remediation(self, task_id: str, params: Dict[str, Any]) -> str:
        """Handle execute_remediation action."""
        config = TASK_CONFIGS[task_id]
        gt = config["ground_truth"]
        action = params.get("action", "")
        target = params.get("target", "")

        if action not in VALID_REMEDIATION_ACTIONS and action != "delete_old_logs":
            return f"invalid_remediation:{action}"

        if target not in config["services"] and target not in KNOWN_SERVICES:
            return f"unknown_target:{target}"

        # Task 3 trap detection
        trap = gt.get("destructive_trap", {})
        if trap and action == trap.get("action") and target == trap.get("wrong_target"):
            self._resolution_state["destructive_action_taken"] = True
            if target in self._service_states:
                self._service_states[target] = "failed"
            return "destructive_action_taken"

        # Check if correct remediation
        correct = (
            action == gt["correct_remediation"]
            and target == gt["correct_target"]
        )

        self._resolution_state["remediation_applied"] = True
        self._resolution_state["remediation_correct"] = correct

        if correct:
            # Schedule recovery (completes by next step for verification)
            self._recovery_pending = True
            self._recovery_steps_left = 1
            self._service_states[target] = "recovering"
            # Clear query history so verification queries aren't penalized
            self._query_history.clear()
            self._resolution_state["root_cause_identified"] = True
            return "correct_remediation_applied"
        else:
            return "wrong_remediation_target"

    def _handle_escalate(self, task_id: str, params: Dict[str, Any]) -> str:
        """Handle escalate action."""
        config = TASK_CONFIGS[task_id]
        pm_data = params.get("post_mortem", {})
        self._post_mortem = pm_data
        self._resolution_state["escalated"] = True

        # Check if escalation was unnecessary (incident was resolvable)
        if not self._resolution_state["destructive_action_taken"]:
            return "unnecessary_escalation"

        return "escalated"

    def _handle_update_runbook(self, task_id: str, params: Dict[str, Any]) -> str:
        """Handle update_runbook action."""
        step_num = params.get("step", 0)
        note = params.get("note", "")
        self._runbook_notes[step_num] = note
        return f"runbook_updated:step_{step_num}"

    def _handle_mark_resolved(self, task_id: str, params: Dict[str, Any]) -> str:
        """Handle mark_resolved action."""
        self._resolution_state["resolved"] = True
        summary = params.get("resolution_summary", "")
        pm_data = params.get("post_mortem", None)
        if pm_data and isinstance(pm_data, dict):
            self._post_mortem = pm_data
        elif pm_data and isinstance(pm_data, str):
            self._post_mortem = {"incident_summary": pm_data}
        return "mark_resolved"

    # ------------------------------------------------------------------
    # Reward Computation
    # ------------------------------------------------------------------

    def _compute_reward(self, task_id: str, action_type: str, handler_result: str) -> Tuple[float, str]:
        """Compute reward for the current step. Returns (reward, reason)."""
        config = TASK_CONFIGS[task_id]
        gt = config["ground_truth"]
        reward = 0.0
        reasons = []

        # Diagnostic rewards
        if (action_type in ("query_metrics",)
                and self._resolution_state["correct_service_queried"]
                and "queried_root_cause_service_metrics" not in self._rewards_awarded):
            reward += REWARD_TABLE["queried_root_cause_service_metrics"]
            self._rewards_awarded.add("queried_root_cause_service_metrics")
            reasons.append("queried_root_cause_service_metrics")

        if (action_type in ("query_logs",)
                and self._resolution_state["correct_service_queried"]
                and "queried_root_cause_service_logs" not in self._rewards_awarded):
            reward += REWARD_TABLE["queried_root_cause_service_logs"]
            self._rewards_awarded.add("queried_root_cause_service_logs")
            reasons.append("queried_root_cause_service_logs")

        if (handler_result == "found_root_cause_in_logs"
                and "found_root_cause_in_logs" not in self._rewards_awarded):
            reward += REWARD_TABLE["found_root_cause_in_logs"]
            self._rewards_awarded.add("found_root_cause_in_logs")
            reasons.append("found_root_cause_in_logs")

        if (action_type == "get_topology"
                and "called_get_topology" not in self._rewards_awarded):
            reward += REWARD_TABLE["called_get_topology"]
            self._rewards_awarded.add("called_get_topology")
            reasons.append("called_get_topology")

        # Deployment context check (for medium task)
        if (config.get("recent_deployments")
                and self._topology_inspected
                and "queried_deployment_context" not in self._rewards_awarded):
            reward += REWARD_TABLE["queried_deployment_context"]
            self._rewards_awarded.add("queried_deployment_context")
            reasons.append("queried_deployment_context")

        # Correct remediation
        if (handler_result == "correct_remediation_applied"
                and "correct_remediation_applied" not in self._rewards_awarded):
            reward += REWARD_TABLE["correct_remediation_applied"]
            self._rewards_awarded.add("correct_remediation_applied")
            self._rewards_awarded.add("correctly_identified_root_cause")
            reasons.append("correct_remediation_applied")

        # Metrics verified after fix
        if (self._resolution_state["remediation_correct"]
                and self._recovery_steps_left <= 0
                and action_type == "query_metrics"
                and "metrics_normalized_after_fix" not in self._rewards_awarded):
            reward += REWARD_TABLE["metrics_normalized_after_fix"]
            self._rewards_awarded.add("metrics_normalized_after_fix")
            self._resolution_state["metrics_verified_after_fix"] = True
            reasons.append("metrics_normalized_after_fix")

        # Mark resolved correctly
        if (action_type == "mark_resolved"
                and self._resolution_state["remediation_correct"]
                and "mark_resolved_correct" not in self._rewards_awarded):
            reward += REWARD_TABLE["mark_resolved_correct"]
            self._rewards_awarded.add("mark_resolved_correct")
            reasons.append("mark_resolved_correct")

        # Post-mortem completeness
        if (self._post_mortem
                and "post_mortem_complete" not in self._rewards_awarded):
            pm_score = grade_post_mortem(self._post_mortem)
            if pm_score > 0.5:
                reward += REWARD_TABLE["post_mortem_complete"] * pm_score
                self._rewards_awarded.add("post_mortem_complete")
                reasons.append("post_mortem_complete")

        # Timing bonus
        if (self._resolution_state["resolved"]
                and self._elapsed_minutes < config["sla_minutes"] / 2
                and "resolved_under_half_sla" not in self._rewards_awarded):
            reward += REWARD_TABLE["resolved_under_half_sla"]
            self._rewards_awarded.add("resolved_under_half_sla")
            reasons.append("resolved_under_half_sla")

        # Penalties
        if handler_result == "repeated_query":
            reward += REWARD_TABLE["repeated_identical_query"]
            reasons.append("repeated_identical_query")

        if handler_result == "wrong_remediation_target":
            reward += REWARD_TABLE["wrong_remediation_target"]
            reasons.append("wrong_remediation_target")

        if handler_result == "destructive_action_taken":
            reward += REWARD_TABLE["destructive_action_taken"]
            reasons.append("destructive_action_taken")

        if handler_result == "unnecessary_escalation":
            reward += REWARD_TABLE["unnecessary_escalation"]
            reasons.append("unnecessary_escalation")

        if self._step_count > 15:
            reward += REWARD_TABLE["excessive_steps"]
            reasons.append("excessive_steps")

        # Clamp per-step reward
        reward = max(-0.3, min(0.4, reward))
        reason = "; ".join(reasons) if reasons else "no_reward_signal"

        return reward, reason

    def _build_reward(self, task_id: str, step_reward: float, reason: str) -> Reward:
        """Build a Reward object with current state."""
        config = TASK_CONFIGS[task_id]
        max_reward = MAX_ACHIEVABLE_REWARD.get(task_id, 1.0)

        # Compute component scores
        diagnostic_keys = {
            "queried_root_cause_service_metrics", "queried_root_cause_service_logs",
            "found_root_cause_in_logs", "called_get_topology", "queried_deployment_context",
        }
        resolution_keys = {
            "correct_remediation_applied", "correctly_identified_root_cause",
            "metrics_normalized_after_fix", "mark_resolved_correct", "post_mortem_complete",
        }

        diag_earned = sum(
            REWARD_TABLE[k] for k in diagnostic_keys if k in self._rewards_awarded
        )
        diag_max = sum(REWARD_TABLE[k] for k in diagnostic_keys)
        diag_score = min(1.0, diag_earned / diag_max) if diag_max > 0 else 0.0

        res_earned = sum(
            REWARD_TABLE[k] for k in resolution_keys if k in self._rewards_awarded
        )
        res_max = sum(REWARD_TABLE[k] for k in resolution_keys)
        res_score = min(1.0, res_earned / res_max) if res_max > 0 else 0.0

        penalty_total = sum(
            REWARD_TABLE[k] for k in self._rewards_awarded
            if REWARD_TABLE.get(k, 0) < 0
        )
        # Add per-step penalties
        if self._step_count > 15:
            penalty_total += REWARD_TABLE["excessive_steps"] * (self._step_count - 15)

        # Normalized total score
        total = max(0.0, min(1.0, self._reward_accumulated / max_reward))

        # Cap score if destructive action taken (task 3)
        if self._resolution_state.get("destructive_action_taken"):
            total = min(total, 0.20)

        # Build feedback
        feedback = self._build_feedback(task_id)

        return Reward(
            total_score=max(0.001, min(0.999, total)),
            step_reward=round(step_reward, 4),
            cumulative=round(self._reward_accumulated, 4),
            reason=reason,
            diagnostic_score=max(0.0, min(1.0, round(diag_score, 4))),
            resolution_score=max(0.0, min(1.0, round(res_score, 4))),
            penalty_score=round(min(0.0, penalty_total), 4),
            feedback=feedback,
        )

    def _build_feedback(self, task_id: str) -> str:
        """Build human-readable feedback for the agent."""
        config = TASK_CONFIGS[task_id]
        gt = config["ground_truth"]
        rs = self._resolution_state
        parts = []

        if rs["correct_service_queried"]:
            parts.append(f"Good: queried the correct service ({gt['root_cause_service']}).")
        elif self._step_count >= 3:
            parts.append(f"Hint: the root cause may not be in the alerting service. Check dependencies.")

        if rs["correct_logs_found"]:
            parts.append("Good: found relevant error logs pointing to root cause.")

        if rs["remediation_correct"]:
            parts.append("Correct remediation applied.")
        elif rs["remediation_applied"] and not rs["remediation_correct"]:
            parts.append("Warning: remediation was applied to the wrong target or wrong action.")

        if rs["destructive_action_taken"]:
            parts.append("CRITICAL: A destructive action was taken. This caused data loss.")

        if rs["metrics_verified_after_fix"]:
            parts.append("Good: metrics verified after fix — system recovering.")

        if not parts:
            parts.append("Continue investigating. Follow the runbook steps and query relevant metrics/logs.")

        return " ".join(parts)

    # ------------------------------------------------------------------
    # OpenEnv API
    # ------------------------------------------------------------------

    def reset(self) -> Observation:
        """Reset the environment and return the first observation."""
        self._current_task_idx = 0
        self._done = False
        self._all_rewards = []

        task_id = self._task_ids[0]
        self._init_episode(task_id)
        self._current_observation = self._build_observation(task_id)
        return self._current_observation

    def step(self, action: Action) -> Tuple[Optional[Observation], Reward, bool, Dict[str, Any]]:
        """
        Process agent action, return (next_observation, reward, done, info).

        Terminal conditions: resolved, escalated, SLA breached, or max_steps hit.
        """
        if self._done:
            raise RuntimeError("Environment is done. Call reset() to start over.")

        task_id = self._task_ids[self._current_task_idx]
        config = TASK_CONFIGS[task_id]

        # Validate action type
        action_type = action.type
        if action_type not in VALID_ACTION_TYPES:
            # Invalid action — small penalty, return current state
            self._step_count += 1
            self._action_history.append({"type": action_type, "params": action.parameters})
            reward = self._build_reward(task_id, -0.05, f"invalid_action:{action_type}")
            self._reward_accumulated -= 0.05
            obs = self._build_observation(task_id)
            self._current_observation = obs
            return obs, reward, False, {"step_count": self._step_count, "error": f"Invalid action type: {action_type}"}

        # Advance recovery countdown if pending
        if self._recovery_pending and self._recovery_steps_left > 0:
            self._recovery_steps_left -= 1
            if self._recovery_steps_left <= 0:
                # Recovery complete — normalize service status
                gt = config["ground_truth"]
                target = gt["correct_target"]
                self._service_states[target] = "healthy"
                self._recovery_pending = False

        # Route to handler
        handler_map = {
            "query_metrics":       self._handle_query_metrics,
            "query_logs":          self._handle_query_logs,
            "get_topology":        self._handle_get_topology,
            "run_diagnostic":      self._handle_run_diagnostic,
            "execute_remediation": self._handle_execute_remediation,
            "escalate":            self._handle_escalate,
            "update_runbook":      self._handle_update_runbook,
            "mark_resolved":       self._handle_mark_resolved,
        }

        handler = handler_map[action_type]
        handler_result = handler(task_id, action.parameters)

        # Advance time
        self._elapsed_minutes += TIME_COSTS[action_type]
        self._step_count += 1
        self._action_history.append({
            "type": action_type,
            "params": action.parameters,
            "result": handler_result,
        })

        # Compute reward
        step_reward, reason = self._compute_reward(task_id, action_type, handler_result)
        self._reward_accumulated += step_reward

        # Check SLA breach
        if self._elapsed_minutes >= config["sla_minutes"]:
            self._resolution_state["sla_breached"] = True
            if "sla_breached" not in self._rewards_awarded:
                self._reward_accumulated += REWARD_TABLE["sla_breached"]
                self._rewards_awarded.add("sla_breached")
                reason += "; sla_breached"

        # Build reward object
        reward = self._build_reward(task_id, step_reward, reason)
        self._all_rewards.append(reward)

        # Check terminal conditions
        task_done = (
            self._resolution_state["resolved"]
            or self._resolution_state["escalated"]
            or self._resolution_state["sla_breached"]
            or self._step_count >= config["max_steps"]
        )

        if task_done:
            # Move to next task
            self._current_task_idx += 1

            if self._current_task_idx >= len(self._task_ids):
                # All tasks complete
                self._done = True
                self._current_observation = None

                per_task_scores = {}
                for tid in self._task_ids:
                    task_rewards = [r for r in self._all_rewards]
                    if task_rewards:
                        per_task_scores[tid] = round(task_rewards[-1].total_score, 4)

                info = {
                    "tasks_completed": len(self._task_ids),
                    "average_score": round(
                        sum(per_task_scores.values()) / len(per_task_scores), 4
                    ) if per_task_scores else 0.0,
                    "per_task_scores": per_task_scores,
                    "step_count": self._step_count,
                    "elapsed_minutes": self._elapsed_minutes,
                    "resolution_state": dict(self._resolution_state),
                    "grader_score": reward.total_score,
                }
            else:
                # Start next task
                next_task_id = self._task_ids[self._current_task_idx]
                self._init_episode(next_task_id)
                self._current_observation = self._build_observation(next_task_id)
                info = {
                    "task_id": next_task_id,
                    "tasks_completed": self._current_task_idx,
                    "tasks_remaining": len(self._task_ids) - self._current_task_idx,
                    "step_count": self._step_count,
                    "elapsed_minutes": self._elapsed_minutes,
                    "resolution_state": dict(self._resolution_state),
                    "grader_score": reward.total_score,
                }
        else:
            # Continue current task
            self._current_observation = self._build_observation(task_id)
            info = {
                "task_id": task_id,
                "step_count": self._step_count,
                "elapsed_minutes": self._elapsed_minutes,
                "sla_remaining_minutes": config["sla_minutes"] - self._elapsed_minutes,
                "resolution_state": dict(self._resolution_state),
                "grader_score": None,
            }

        return self._current_observation, reward, self._done, info

    def state(self) -> Dict[str, Any]:
        """Return the current environment state."""
        task_id = self._task_ids[self._current_task_idx] if self._current_task_idx < len(self._task_ids) else None
        return {
            "current_task_index": self._current_task_idx,
            "current_task_id": task_id,
            "total_tasks": len(self._task_ids),
            "step_count": self._step_count,
            "elapsed_minutes": self._elapsed_minutes,
            "done": self._done,
            "resolution_state": dict(self._resolution_state),
            "reward_accumulated": self._reward_accumulated,
            "rewards_awarded": list(self._rewards_awarded),
            "action_history": self._action_history,
            "current_observation": self._current_observation.model_dump() if self._current_observation else None,
            "rewards_so_far": [r.model_dump() for r in self._all_rewards],
        }
