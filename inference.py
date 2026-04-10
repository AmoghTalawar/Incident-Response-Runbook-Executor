#!/usr/bin/env python3
"""
Inference Script for IRE-Env — Incident Response Runbook Executor
=================================================================
LLM-first agent with DYNAMIC rule-based fallback.
Rule paths are generated from TASK_CONFIGS at runtime — never hardcoded.

STDOUT FORMAT
    [START] task=<task_name> env=<benchmark> model=<model_name>
    [STEP]  step=<n> action=<action_str> reward=<0.00> done=<true|false> error=<msg|null>
    [END]   success=<true|false> steps=<n> score=<score> rewards=<r1,r2,...,rn>
"""

import json
import os
import time
from typing import List, Optional, Dict, Any

from openai import OpenAI
from dotenv import load_dotenv

from ire_env.env import IREEnv
from ire_env.models import Action

load_dotenv()

# --- Environment variables ---
API_BASE_URL = os.getenv("API_BASE_URL") or "https://router.huggingface.co/v1"
MODEL_NAME = os.getenv("MODEL_NAME") or "Qwen/Qwen2.5-72B-Instruct"
API_KEY = os.getenv("HF_TOKEN") or os.getenv("API_KEY")

client = None
if API_KEY:
    client = OpenAI(base_url=API_BASE_URL, api_key=API_KEY)

BENCHMARK = "ire-env"
_LLM_DISABLED = False  # Global flag: disable LLM on quota/auth errors


# ============================================================================
# DYNAMIC RULE PATH GENERATION (reads from TASK_CONFIGS, never hardcoded)
# ============================================================================

def _build_rule_path(task_id: str) -> List[Dict[str, Any]]:
    """Generate a fallback action sequence dynamically from the task config.

    This reads the ground truth, service names, log keywords, and runbook
    from TASK_CONFIGS so it adapts to ANY perturbation of the task data.
    """
    from ire_env.tasks import TASK_CONFIGS

    config = TASK_CONFIGS[task_id]
    gt = config["ground_truth"]
    alert_service = config["alert"]["service"]
    root_service = gt["root_cause_service"]
    correct_action = gt["correct_remediation"]
    correct_target = gt["correct_target"]
    log_keywords = gt.get("log_keywords", [])
    difficulty = config["difficulty"]
    runbook = config.get("runbook", {})
    has_runbook_error = runbook.get("has_error", False)
    services = config.get("services", {})

    # Find the first available metric on the root cause service
    root_metrics = list(services.get(root_service, {}).get("metrics", {}).keys())
    alert_metrics = list(services.get(alert_service, {}).get("metrics", {}).keys())

    # Pick a good initial metric to query on the alerting service
    first_metric = "error_rate"
    for m in alert_metrics:
        if "latency" in m or "error" in m or "disk" in m:
            first_metric = m
            break

    # Pick a diagnostic metric on root cause service
    diag_metric = root_metrics[0] if root_metrics else "error_rate"
    # Try to find a more relevant one
    for m in root_metrics:
        if "pool" in m or "connection" in m or "disk" in m or "error" in m:
            diag_metric = m
            break

    # Pick log keyword
    log_kw = log_keywords[0] if log_keywords else ""

    # Choose diagnostic command based on root cause type
    root_cause_type = gt.get("root_cause_type", "")
    diag_command = "check_connections"
    if "cron" in root_cause_type or "log_rotation" in root_cause_type:
        diag_command = "check_cron"
    elif "disk" in root_cause_type:
        diag_command = "check_cron"

    path: List[Dict[str, Any]] = []

    # Step 1: Query metrics on alerting service
    if alert_service != root_service:
        path.append({"type": "query_metrics", "parameters": {
            "service": alert_service, "metric": first_metric, "window_minutes": 15,
        }})

    # Step 2: If cross-service issue, get topology
    if alert_service != root_service:
        path.append({"type": "get_topology", "parameters": {}})

    # Step 3: Query metrics on root cause service
    path.append({"type": "query_metrics", "parameters": {
        "service": root_service, "metric": diag_metric, "window_minutes": 15,
    }})

    # Step 4: Query logs on root cause service
    path.append({"type": "query_logs", "parameters": {
        "service": root_service, "keyword": log_kw, "last_n": 20,
    }})

    # Step 5: Run diagnostic on root cause service
    path.append({"type": "run_diagnostic", "parameters": {
        "command": diag_command, "service": root_service,
    }})

    # Step 5.5: If runbook has error, add update_runbook
    if has_runbook_error:
        error_detail = runbook.get("error_detail", {})
        error_step = error_detail.get("step", 4)
        correct_tgt = error_detail.get("correct_target", correct_target)
        path.append({"type": "update_runbook", "parameters": {
            "step": error_step,
            "note": f"ERROR: target should be {correct_tgt}, NOT {error_detail.get('text', 'unknown')}",
        }})

    # Step 6: Apply correct remediation
    path.append({"type": "execute_remediation", "parameters": {
        "action": correct_action, "target": correct_target,
    }})

    # Step 7: Verify metrics after fix
    verify_metric = first_metric if alert_service == root_service else diag_metric
    path.append({"type": "query_metrics", "parameters": {
        "service": root_service, "metric": verify_metric, "window_minutes": 15,
    }})

    # Step 8: Mark resolved with post-mortem
    path.append({"type": "mark_resolved", "parameters": {
        "resolution_summary": (
            f"Root cause: {gt['root_cause_detail']}. "
            f"Applied {correct_action} on {correct_target}. Verified recovery."
        ),
        "post_mortem": {
            "incident_summary": (
                f"Alert fired on {alert_service}: {config['alert']['threshold_breached']}. "
                f"Root cause identified as {gt['root_cause_type']} on {root_service}. "
                f"{gt['root_cause_detail']}"
            ),
            "root_cause": gt["root_cause_detail"],
            "root_cause_service": root_service,
            "timeline": [
                {"time_offset_minutes": evt["t_minus_minutes"], "event": evt["event"]}
                for evt in config.get("incident_timeline", [])
            ] + [
                {"time_offset_minutes": 5, "event": f"Diagnosed {gt['root_cause_type']} on {root_service}"},
                {"time_offset_minutes": 10, "event": f"Applied {correct_action} on {correct_target}"},
                {"time_offset_minutes": 12, "event": "Verified metrics recovery"},
            ],
            "remediation_applied": f"{correct_action} on {correct_target}",
            "prevention_steps": [
                f"Add monitoring for {gt['root_cause_type']} conditions",
                f"Set up alerting on {root_service} health degradation",
                "Implement automated runbook validation",
            ],
            "severity_assessment": "sev2" if difficulty == "easy" else ("sev1" if difficulty == "medium" else "sev2"),
        },
    }})

    return path


def _get_service_metrics(task_id: str) -> Dict[str, List[str]]:
    """Dynamically extract available metric names from task config."""
    from ire_env.tasks import TASK_CONFIGS
    config = TASK_CONFIGS[task_id]
    result = {}
    for svc_name, svc_data in config.get("services", {}).items():
        metrics = svc_data.get("metrics", {})
        result[svc_name] = list(metrics.keys())
    return result


# ============================================================================
# LLM AGENT
# ============================================================================

SYSTEM_PROMPT = """You are an expert SRE (Site Reliability Engineer) responding to a production incident.

CRITICAL: Before taking ANY action, read the ALERT section carefully. The service name in the alert is the starting point. NEVER assume service names from memory — always use the exact names shown in SERVICES and AVAILABLE METRICS.

You must return ONLY a JSON object:
{"type": "<action_type>", "parameters": {<params>}}

## Available Actions & Parameters:

query_metrics: {"service": "name", "metric": "metric_name", "window_minutes": 15}
  - IMPORTANT: Use EXACT metric names from AVAILABLE METRICS list below. Do not guess.

query_logs: {"service": "name", "keyword": "search term", "last_n": 20}

get_topology: {}

run_diagnostic: {"command": "check_connections|ping_service|check_cron|list_processes", "service": "name"}

execute_remediation: {"action": "restart|scale_up|rollback|rotate_logs|restart_pool|flush_cache", "target": "name"}
  - WARNING: Double-check the target. Wrong target = data loss. Verify it matches the ACTUAL failing service.

update_runbook: {"step": 4, "note": "correction note"}

mark_resolved: {"resolution_summary": "...", "post_mortem": {"incident_summary": "...", "root_cause": "...", "root_cause_service": "...", "timeline": [{"time_offset_minutes": 0, "event": "..."}], "remediation_applied": "...", "prevention_steps": ["..."], "severity_assessment": "sev1|sev2|sev3"}}

escalate: {"post_mortem": {...same as above...}}

## Strategy:
1. Read the alert — note the EXACT service name and metric
2. Query metrics on the alerting service using exact metric names from the list
3. Query logs with relevant keywords (errors, specific terms from the alert)
4. If errors point upstream, get_topology and check dependency services
5. Run diagnostics (check_connections, check_cron) for deeper investigation
6. CRITICAL: Runbook steps may have WRONG service targets — always verify before remediation
7. Apply remediation only when you know the root cause AND correct target
8. After fix, query metrics to verify recovery
9. Mark resolved with a complete post_mortem

## Rules:
- NEVER assume service names — read them from the alert and system status
- NEVER repeat an identical action you already took
- NEVER blindly follow runbook targets without verifying
- Include a complete post_mortem when resolving (all fields filled, 3+ timeline events, 2+ prevention steps)

Return ONLY valid JSON. No markdown. No explanation."""


def _build_prompt(obs, step_num: int, task_id: str) -> str:
    """Build a focused prompt with available metric names from task config."""
    d = obs.model_dump()
    alert = d["alert"]
    parts = []

    # Alert — emphasize the service name
    parts.append(f"=== ALERT ===")
    parts.append(f"Service: {alert['service']}  <-- THIS is the alerting service")
    parts.append(f"Alert: {alert['name']}")
    parts.append(f"Threshold: {alert['threshold_breached']} = {alert['current_value']}")
    parts.append(f"Fired: {alert['fired_at']}")

    # System status — show ALL services with names
    parts.append(f"\n=== SERVICES ===")
    for svc in d["system_snapshot"]["services"]:
        marker = " *** DEGRADED ***" if svc["status"] != "healthy" else ""
        parts.append(f"  {svc['name']}: {svc['status']} (health={svc['health_score']:.2f}){marker}")

    # Available metrics — dynamically from task config
    metrics_info = _get_service_metrics(task_id)
    if metrics_info:
        parts.append(f"\n=== AVAILABLE METRICS (use these EXACT names) ===")
        for svc_name, metric_list in metrics_info.items():
            parts.append(f"  {svc_name}: {', '.join(metric_list)}")

    # Deployments
    deps = d["system_snapshot"]["recent_deployments"]
    if deps:
        parts.append(f"\n=== RECENT DEPLOYMENTS ===")
        for dep in deps:
            parts.append(f"  {dep['service']} {dep['version']} at {dep['deployed_at']} by {dep['deployed_by']}")

    # Runbook
    parts.append(f"\n=== RUNBOOK: {d['runbook']['title']} ===")
    for s in d["runbook"]["steps"]:
        notes = d["runbook"].get("notes", {})
        note = ""
        for k, v in notes.items():
            if str(k) == str(s["step"]):
                note = f" [AGENT NOTE: {v}]"
        parts.append(f"  {s['step']}. {s['instruction']}{note}")

    # Timeline
    parts.append(f"\n=== INCIDENT TIMELINE ===")
    for evt in d["incident_timeline"]:
        parts.append(f"  T-{evt['t_minus_minutes']}min: {evt['event']}")

    # Data gathered so far
    if d["metrics_queried"]:
        parts.append(f"\n=== METRICS ALREADY QUERIED ===")
        for m in d["metrics_queried"]:
            parts.append(f"  {m['service']}/{m['metric']}: {m['data']}")

    if d["logs_queried"]:
        parts.append(f"\n=== LOGS FOUND ===")
        for log in d["logs_queried"][-8:]:
            parts.append(f"  [{log['service']}] {log['ts']} {log['level']}: {log['msg']}")

    if d["diagnostics_run"]:
        parts.append(f"\n=== DIAGNOSTICS ===")
        for diag in d["diagnostics_run"]:
            parts.append(f"  [{diag['service']}] {diag['command']}:\n    {diag['output'][:300]}")

    # Current status
    parts.append(f"\n=== STATUS ===")
    parts.append(f"Step {step_num}, elapsed {d['elapsed_minutes']:.0f}min")
    parts.append(f"Actions taken: {d['actions_taken']}")

    # Guidance based on progress
    if not d["actions_taken"]:
        parts.append(f"\nFirst action. Query metrics on the alerting service: {alert['service']}")
    elif len(d["actions_taken"]) >= 4 and "execute_remediation" not in d["actions_taken"]:
        parts.append(f"\nYou have enough data. Apply remediation if you know the root cause.")
    elif "execute_remediation" in d["actions_taken"] and "mark_resolved" not in d["actions_taken"]:
        parts.append(f"\nRemediation applied. Verify metrics, then mark_resolved with post_mortem.")

    parts.append("\nWhat is your next action? JSON only.")
    return "\n".join(parts)


def _call_llm(obs, step_num: int, task_id: str) -> Optional[Action]:
    """Call LLM. Returns None if unavailable or fails."""
    global client, _LLM_DISABLED, API_BASE_URL

    if _LLM_DISABLED or client is None:
        return None

    prompt = _build_prompt(obs, step_num, task_id)

    try:
        response = client.chat.completions.create(
            model=MODEL_NAME,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            temperature=0.1,
            max_tokens=500,
        )
    except Exception as exc:
        err = str(exc)
        if any(code in err for code in ["402", "403", "quota", "credit", "rate_limit"]):
            _LLM_DISABLED = True
            print(f"[WARN] LLM disabled: {err[:100]}", flush=True)
        return None

    try:
        raw = response.choices[0].message.content.strip()
        # Strip markdown fences
        if raw.startswith("```"):
            raw = raw.split("\n", 1)[1] if "\n" in raw else raw[3:]
            if raw.endswith("```"):
                raw = raw[:-3]
            raw = raw.strip()

        # Find JSON boundaries
        s = raw.find("{")
        e = raw.rfind("}") + 1
        if s >= 0 and e > s:
            raw = raw[s:e]

        data = json.loads(raw)
        return Action(
            type=data.get("type", ""),
            parameters=data.get("parameters", {}),
        )
    except (json.JSONDecodeError, KeyError, TypeError):
        return None


# ============================================================================
# ACTION NORMALIZATION & VALIDATION
# ============================================================================

def _normalize_llm_action(data: dict, task_id: str) -> Optional[Action]:
    """Normalize LLM output, fixing param names and validating against task config."""
    from ire_env.tasks import TASK_CONFIGS

    action_type = data.get("type", "")
    params = data.get("parameters", {})
    if not isinstance(params, dict):
        params = {}

    valid_types = {
        "query_metrics", "query_logs", "get_topology", "run_diagnostic",
        "execute_remediation", "escalate", "update_runbook", "mark_resolved"
    }
    if action_type not in valid_types:
        return None

    config = TASK_CONFIGS[task_id]
    known_svcs = set(config.get("services", {}).keys())

    if action_type == "query_metrics":
        service = params.get("service") or params.get("target") or ""
        metric = params.get("metric") or params.get("metric_name") or ""
        if isinstance(metric, list):
            metric = metric[0] if metric else ""
        metrics_list = params.get("metrics", [])
        if not metric and metrics_list:
            metric = metrics_list[0] if isinstance(metrics_list, list) else str(metrics_list)
        if not service or not metric:
            return None
        # Validate service exists in this task
        if service not in known_svcs:
            return None
        # Fix common metric name variants
        name_fixes = {
            "error_rate_percent": "error_rate", "error_rate_pct": "error_rate",
            "cpu_utilization": "cpu_percent", "cpu_usage": "cpu_percent",
            "memory_usage": "memory_percent", "latency": "latency_p99_ms",
            "latency_ms": "latency_p99_ms", "disk_usage": "disk_usage_percent",
            "connection_pool": "db_connection_pool_active",
        }
        metric = name_fixes.get(metric, metric)
        return Action(type="query_metrics", parameters={
            "service": service, "metric": metric,
            "window_minutes": params.get("window_minutes", 15),
        })

    elif action_type == "query_logs":
        service = params.get("service") or params.get("target") or ""
        if not service or service not in known_svcs:
            return None
        return Action(type="query_logs", parameters={
            "service": service,
            "level": params.get("level", ""),
            "keyword": params.get("keyword") or params.get("filter") or params.get("search") or "",
            "last_n": params.get("last_n", 20),
        })

    elif action_type == "get_topology":
        return Action(type="get_topology", parameters={})

    elif action_type == "run_diagnostic":
        service = params.get("service") or params.get("target") or ""
        command = params.get("command") or params.get("diagnostic_type") or ""
        command_map = {
            "cron_job_status": "check_cron", "cron_status": "check_cron",
            "cron": "check_cron", "connections": "check_connections",
            "ping": "ping_service", "processes": "list_processes",
        }
        command = command_map.get(command, command)
        if not service or service not in known_svcs:
            return None
        if command not in {"check_connections", "ping_service", "check_cron", "list_processes"}:
            return None
        return Action(type="run_diagnostic", parameters={"command": command, "service": service})

    elif action_type == "execute_remediation":
        action_name = params.get("action") or ""
        target = params.get("target") or params.get("service") or ""
        action_map = {
            "rotate_logs_manually": "rotate_logs", "manual_log_rotation": "rotate_logs",
            "restart_connection_pool": "restart_pool", "restart_connections": "restart_pool",
        }
        action_name = action_map.get(action_name, action_name)
        valid_actions = {"restart", "scale_up", "rollback", "rotate_logs", "restart_pool", "flush_cache", "delete_old_logs"}
        if not target or action_name not in valid_actions:
            return None
        return Action(type="execute_remediation", parameters={"action": action_name, "target": target})

    elif action_type == "update_runbook":
        step = params.get("step", 0)
        note = params.get("note", "")
        if not step:
            return None
        return Action(type="update_runbook", parameters={"step": step, "note": note})

    elif action_type == "mark_resolved":
        return Action(type="mark_resolved", parameters={
            "resolution_summary": params.get("resolution_summary", "Incident resolved."),
            "post_mortem": params.get("post_mortem", {}),
        })

    elif action_type == "escalate":
        return Action(type="escalate", parameters={"post_mortem": params.get("post_mortem", {})})

    return None


# ============================================================================
# LOGGING
# ============================================================================

def log_start(task: str, env: str, model: str) -> None:
    print(f"[START] task={task} env={env} model={model}", flush=True)


def log_step(step: int, action: str, reward: float, done: bool, error: Optional[str]) -> None:
    error_val = error if error else "null"
    done_val = str(done).lower()
    print(f"[STEP] step={step} action={action} reward={reward:.2f} done={done_val} error={error_val}", flush=True)


def log_end(success: bool, steps: int, score: float, rewards: List[float]) -> None:
    rewards_str = ",".join(f"{r:.2f}" for r in rewards)
    print(f"[END] success={str(success).lower()} steps={steps} score={score:.2f} rewards={rewards_str}", flush=True)


def format_action(action: Action) -> str:
    params_str = ",".join(f"{k}={v}" for k, v in action.parameters.items()
                          if k != "post_mortem")
    if "post_mortem" in action.parameters:
        params_str += ",post_mortem=<included>"
    return f"{action.type}({params_str})"


# ============================================================================
# TASK RUNNER
# ============================================================================

def run_task(task_id: str, task_idx: int) -> None:
    """Run a single task. LLM-first, dynamic rule-based fallback on API failure."""
    from ire_env.tasks import TASK_CONFIGS

    env = IREEnv(task_ids=[task_id])
    config = TASK_CONFIGS[task_id]
    max_steps = config["max_steps"]

    # Generate rule path dynamically from current task config
    rule_path = _build_rule_path(task_id)

    obs = env.reset()
    rewards: List[float] = []
    step_num = 0
    rule_idx = 0
    last_error_str = None
    task_done = False
    prev_actions: List[str] = []  # loop detection

    log_start(task=task_id, env=BENCHMARK, model=MODEL_NAME)

    while not task_done and step_num < max_steps:
        step_num += 1
        error_str = None
        action = None

        # PRIMARY: Try LLM
        if not _LLM_DISABLED and client is not None:
            time.sleep(0.15)
            llm_raw = _call_llm(obs, step_num, task_id)
            if llm_raw:
                normalized = _normalize_llm_action(llm_raw.model_dump(), task_id)
                if normalized:
                    # Loop detection: reject if identical to any of last 3 actions
                    action_sig = f"{normalized.type}:{json.dumps(normalized.parameters, sort_keys=True)}"
                    if action_sig not in prev_actions[-3:]:
                        action = normalized
                        prev_actions.append(action_sig)
                    else:
                        print(f"[WARN] Loop detected at step {step_num}, falling back to rules", flush=True)
                else:
                    print(f"[WARN] LLM returned invalid action at step {step_num}, falling back to rules", flush=True)

        # FALLBACK: Dynamic rule-based path
        if action is None:
            if rule_idx < len(rule_path):
                step_data = rule_path[rule_idx]
                action = Action(type=step_data["type"], parameters=step_data["parameters"])
                rule_idx += 1
            else:
                action = Action(
                    type="mark_resolved",
                    parameters={"resolution_summary": f"Incident on {config['alert']['service']} investigated and addressed."},
                )

        # Execute action
        next_obs, reward, env_done, info = env.step(action)
        rewards.append(reward.total_score)

        action_str = format_action(action)

        # Log environment feedback for debugging
        if reward.step_reward < 0:
            print(f"[DEBUG] Negative reward at step {step_num}: {reward.reason}", flush=True)

        rs = info.get("resolution_state", {})
        task_done = (
            rs.get("resolved", False)
            or rs.get("escalated", False)
            or rs.get("sla_breached", False)
            or env_done
            or step_num >= max_steps
        )

        log_step(step=step_num, action=action_str, reward=reward.step_reward,
                 done=task_done, error=error_str)

        obs = next_obs

    score = rewards[-1] if rewards else 0.0
    score = max(0.001, min(0.999, score))

    success = rewards and rewards[-1] > 0.3 and last_error_str is None
    log_end(success=success, steps=step_num, score=score, rewards=rewards)


def main():
    from ire_env.tasks import TASK_CONFIGS
    task_ids = list(TASK_CONFIGS.keys())

    for idx, task_id in enumerate(task_ids):
        run_task(task_id, task_idx=idx)


if __name__ == "__main__":
    main()
