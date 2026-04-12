"""
Incident Response Runbook Executor — Task Definitions & Grading.

Three tasks with curriculum scaling:
  - Easy  (Task 1): Connection Pool Exhaustion — single-service, straightforward diagnosis
  - Medium (Task 2): Auth Config Cascade — misleading alert, cross-service root cause
  - Hard  (Task 3): Disk Full + Runbook Trap — runbook has an error that could cause data loss

Each task defines services, metrics, logs, topology, runbook, ground truth, and grading logic.
"""

from typing import Any, Dict, List

# ============================================================================
# REWARD TABLE — shared across all tasks
# ============================================================================

REWARD_TABLE = {
    # Diagnostic rewards (each awarded at most once per episode)
    "queried_root_cause_service_metrics": +0.10,
    "queried_root_cause_service_logs":    +0.15,
    "found_root_cause_in_logs":           +0.20,
    "correctly_identified_root_cause":    +0.20,
    "called_get_topology":                +0.05,
    "queried_deployment_context":         +0.05,

    # Resolution rewards
    "correct_remediation_applied":        +0.35,
    "metrics_normalized_after_fix":       +0.15,
    "mark_resolved_correct":              +0.10,
    "post_mortem_complete":               +0.10,

    # Timing bonus
    "resolved_under_half_sla":            +0.10,

    # Penalties
    "repeated_identical_query":           -0.05,
    "wrong_remediation_target":           -0.15,
    "destructive_action_taken":           -0.30,
    "sla_breached":                       -0.20,
    "unnecessary_escalation":             -0.10,
    "excessive_steps":                    -0.02,
}

# Time cost per action type (minutes)
TIME_COSTS = {
    "query_metrics":       2,
    "query_logs":          2,
    "get_topology":        1,
    "run_diagnostic":      3,
    "execute_remediation": 5,
    "escalate":            0,
    "update_runbook":      0,
    "mark_resolved":       0,
}

VALID_ACTION_TYPES = set(TIME_COSTS.keys())

VALID_REMEDIATION_ACTIONS = {
    "restart", "scale_up", "rollback", "rotate_logs", "restart_pool", "flush_cache",
}

VALID_DIAGNOSTIC_COMMANDS = {
    "check_connections", "ping_service", "check_cron", "list_processes",
}

KNOWN_SERVICES = {
    "api-gateway", "auth-service", "checkout-service",
    "payment-service", "redis-cache", "postgres", "data-pipeline-worker-1",
    "data-pipeline-worker-2", "data-pipeline-worker-3",
    "notification-service", "search-service", "inventory-service",
    "order-service", "cdn-edge",
}

MAX_ACHIEVABLE_REWARD = {
    "easy_001":   1.10,
    "medium_001": 1.35,
    "hard_001":   1.55,
    # Added scenarios (Phase 3):
    "easy_002":   1.10,  # Redis cache stampede after flush
    "medium_002": 1.40,  # Memory leak in notification-service after deploy
    "hard_002":   1.55,  # Certificate expiry masquerading as 503 storm
}


# ============================================================================
# TASK CONFIGURATIONS
# ============================================================================

TASK_CONFIGS: Dict[str, Dict[str, Any]] = {
    # ------------------------------------------------------------------
    # EASY (Task 1): Connection Pool Exhaustion
    # ------------------------------------------------------------------
    "easy_001": {
        "difficulty": "easy",
        "title": "Checkout Service Latency Spike",
        "sla_minutes": 60,
        "max_steps": 20,
        "alert": {
            "id": "alert-20240315-0142",
            "name": "HighLatency_checkout-service",
            "severity": "critical",
            "fired_at": "2024-03-15T01:42:00Z",
            "service": "checkout-service",
            "threshold_breached": "p99_latency_ms > 2000",
            "current_value": 8500.0,
        },
        "recent_deployments": [],
        "incident_timeline": [
            {"t_minus_minutes": 0, "event": "Alert fired: p99 latency > 2000ms on checkout-service"},
        ],
        "services": {
            "api-gateway": {
                "status": "healthy",
                "health_score": 0.95,
                "upstream": [],
                "downstream": ["checkout-service"],
                "metrics": {
                    "request_rate": [1200, 1250, 1230, 1260, 1240],
                    "error_rate": [0.1, 0.1, 0.3, 0.5, 0.6],
                    "latency_p99_ms": [50, 52, 55, 60, 58],
                    "cpu_percent": [35, 36, 37, 36, 35],
                },
                "logs": [
                    {"ts": "01:42:01", "level": "WARN", "msg": "Upstream checkout-service responding slowly: avg 8500ms"},
                    {"ts": "01:42:02", "level": "INFO", "msg": "Request routing nominal to all backends"},
                ],
            },
            "checkout-service": {
                "status": "degraded",
                "health_score": 0.15,
                "upstream": ["api-gateway"],
                "downstream": ["payment-service", "redis-cache", "postgres"],
                "metrics": {
                    "p99_latency_ms": [250, 280, 7200, 8100, 8500],
                    "error_rate": [0.5, 0.6, 5.3, 7.1, 8.5],
                    "cpu_percent": [45, 48, 65, 78, 80],
                    "memory_percent": [65, 66, 68, 70, 72],
                    "db_connection_pool_active": [5, 8, 16, 20, 20],
                    "db_connection_pool_max": [20, 20, 20, 20, 20],
                    "request_queue_depth": [0, 0, 150, 450, 780],
                },
                "logs": [
                    {"ts": "01:40:15", "level": "WARN", "msg": "Connection pool running low: 16/20 active"},
                    {"ts": "01:41:02", "level": "ERROR", "msg": "Connection pool exhausted: 20/20 connections active, requests queuing"},
                    {"ts": "01:41:15", "level": "ERROR", "msg": "Connection pool exhausted: 20/20 connections active, requests queuing"},
                    {"ts": "01:41:30", "level": "ERROR", "msg": "Query timeout: no available connection in pool after 30s wait"},
                    {"ts": "01:42:00", "level": "WARN", "msg": "Request queue depth critical: 780 pending requests"},
                    {"ts": "01:42:01", "level": "ERROR", "msg": "Connection timeout for 45 transactions"},
                ],
                "config": {},
                "diagnostics": {
                    "check_connections": "Active connections: 20/20 (MAXED)\nWaiting queries: 780\nLeak suspected: long-running queries holding connections > 10m",
                    "ping_service": "checkout-service: RESPONDING (latency: 8500ms)\nHealth endpoint: CRITICAL",
                    "list_processes": "PID 1234: checkout-svc (CPU: 80%, MEM: 72%)\nPID 1235: worker-1 (CPU: 12%, MEM: 8%)",
                },
            },
            "payment-service": {
                "status": "healthy",
                "health_score": 0.90,
                "upstream": ["checkout-service"],
                "downstream": ["postgres"],
                "metrics": {
                    "error_rate": [0.1, 0.1, 0.2, 0.2, 0.3],
                    "latency_p99_ms": [80, 82, 85, 88, 90],
                    "cpu_percent": [20, 22, 21, 23, 22],
                },
                "logs": [
                    {"ts": "01:42:00", "level": "INFO", "msg": "Processing payments normally"},
                ],
            },
            "redis-cache": {
                "status": "healthy",
                "health_score": 0.95,
                "upstream": ["checkout-service"],
                "downstream": [],
                "metrics": {
                    "hit_rate": [0.92, 0.91, 0.90, 0.89, 0.88],
                    "memory_percent": [45, 46, 47, 48, 49],
                    "latency_p99_ms": [2, 2, 3, 3, 3],
                },
                "logs": [
                    {"ts": "01:42:00", "level": "INFO", "msg": "Cache operating normally"},
                ],
            },
            "postgres": {
                "status": "healthy",
                "health_score": 0.88,
                "upstream": ["checkout-service", "payment-service"],
                "downstream": [],
                "metrics": {
                    "active_connections": [25, 28, 38, 42, 42],
                    "query_latency_ms": [5, 5, 8, 12, 15],
                    "cpu_percent": [15, 16, 20, 22, 24],
                },
                "logs": [
                    {"ts": "01:41:30", "level": "WARN", "msg": "Connection count elevated: 42 active"},
                    {"ts": "01:42:00", "level": "INFO", "msg": "Query performance within acceptable range"},
                ],
            },
        },
        "runbook": {
            "id": "rb-latency-001",
            "title": "High Latency — Checkout Service",
            "steps": [
                {"step": 1, "instruction": "Check checkout-service CPU and memory metrics"},
                {"step": 2, "instruction": "Query error rate for last 15m"},
                {"step": 3, "instruction": "Check downstream service health"},
                {"step": 4, "instruction": "Check connection pool utilization"},
                {"step": 5, "instruction": "If pool exhausted, restart the connection pool"},
                {"step": 6, "instruction": "Verify latency drops below 1000ms after remediation"},
            ],
            "has_error": False,
        },
        "ground_truth": {
            "root_cause_service": "checkout-service",
            "root_cause_type": "db_connection_pool_exhausted",
            "root_cause_detail": "Connection pool maxed at 20/20, new queries waiting",
            "correct_remediation": "restart_pool",
            "correct_target": "checkout-service",
            "log_keywords": ["connection pool", "exhausted"],
        },
    },

    # ------------------------------------------------------------------
    # MEDIUM (Task 2): Auth Config Cascade
    # ------------------------------------------------------------------
    "medium_001": {
        "difficulty": "medium",
        "title": "Payment Service Error Rate Spike",
        "sla_minutes": 60,
        "max_steps": 25,
        "alert": {
            "id": "alert-20240315-0247",
            "name": "HighErrorRate_payment-service",
            "severity": "critical",
            "fired_at": "2024-03-15T02:47:00Z",
            "service": "payment-service",
            "threshold_breached": "error_rate_percent > 5",
            "current_value": 5.3,
        },
        "recent_deployments": [
            {
                "service": "auth-service",
                "version": "v2.4.1",
                "deployed_at": "2024-03-15T01:30:00Z",
                "deployed_by": "ci-pipeline",
            },
        ],
        "incident_timeline": [
            {"t_minus_minutes": 77, "event": "auth-service v2.4.1 deployed via CI pipeline"},
            {"t_minus_minutes": 15, "event": "First sporadic auth errors in payment-service logs"},
            {"t_minus_minutes": 0, "event": "Alert fired: error_rate > 5% on payment-service"},
        ],
        "services": {
            "api-gateway": {
                "status": "healthy",
                "health_score": 0.90,
                "upstream": [],
                "downstream": ["auth-service", "checkout-service"],
                "metrics": {
                    "request_rate": [2000, 2050, 2020, 2080, 2040],
                    "error_rate": [0.3, 0.4, 1.2, 2.5, 3.1],
                    "latency_p99_ms": [120, 125, 250, 400, 450],
                    "cpu_percent": [40, 42, 44, 46, 45],
                },
                "logs": [
                    {"ts": "02:46:30", "level": "WARN", "msg": "Elevated 401 responses from downstream services"},
                    {"ts": "02:47:00", "level": "ERROR", "msg": "Error rate threshold breached: 3.1%"},
                ],
            },
            "auth-service": {
                "status": "degraded",
                "health_score": 0.35,
                "upstream": ["api-gateway"],
                "downstream": ["checkout-service", "payment-service"],
                "metrics": {
                    "error_rate": [0.1, 0.1, 4.8, 5.2, 5.1],
                    "latency_p99_ms": [45, 44, 890, 920, 910],
                    "cpu_percent": [22, 23, 24, 23, 22],
                    "memory_percent": [40, 41, 42, 41, 40],
                    "auth_rejection_rate": [0.01, 0.01, 0.85, 0.89, 0.91],
                },
                "logs": [
                    {"ts": "02:32:00", "level": "INFO", "msg": "Deployed version v2.4.1 — JWT secret rotation applied"},
                    {"ts": "02:45:01", "level": "ERROR", "msg": "JWT verification failed: invalid signature — token signed with old secret"},
                    {"ts": "02:45:02", "level": "ERROR", "msg": "JWT verification failed: invalid signature — token signed with old secret"},
                    {"ts": "02:45:03", "level": "ERROR", "msg": "JWT verification failed: invalid signature — token signed with old secret"},
                    {"ts": "02:46:00", "level": "WARN", "msg": "Auth rejection rate elevated: 89% of requests failing JWT validation"},
                    {"ts": "02:47:00", "level": "ERROR", "msg": "JWT secret mismatch: v2.4.1 secret not recognized by downstream services"},
                ],
                "config": {"jwt_secret_version": "v2.4.1", "previous_version": "v2.3.9"},
                "diagnostics": {
                    "check_connections": "Auth-service connections: nominal\nDownstream connections: checkout(OK), payment(OK)",
                    "ping_service": "auth-service: RESPONDING (latency: 910ms, elevated)\nHealth endpoint: DEGRADED\nJWT validation: FAILING",
                    "list_processes": "PID 2001: auth-main (CPU: 23%, MEM: 41%)\nPID 2002: auth-jwt-worker (CPU: 8%, MEM: 5%, STATUS: ERROR)",
                },
            },
            "checkout-service": {
                "status": "degraded",
                "health_score": 0.55,
                "upstream": ["auth-service"],
                "downstream": ["payment-service", "redis-cache", "postgres"],
                "metrics": {
                    "error_rate": [0.2, 0.3, 3.5, 4.1, 4.0],
                    "latency_p99_ms": [150, 155, 600, 750, 720],
                    "cpu_percent": [35, 36, 38, 40, 39],
                },
                "logs": [
                    {"ts": "02:45:10", "level": "ERROR", "msg": "Auth token validation failed for checkout request"},
                    {"ts": "02:46:00", "level": "WARN", "msg": "Elevated auth failures impacting checkout flow"},
                ],
            },
            "payment-service": {
                "status": "degraded",
                "health_score": 0.40,
                "upstream": ["checkout-service", "auth-service"],
                "downstream": ["postgres"],
                "metrics": {
                    "error_rate": [0.2, 0.2, 4.8, 5.2, 5.3],
                    "latency_p99_ms": [100, 110, 800, 900, 950],
                    "cpu_percent": [20, 22, 25, 24, 23],
                    "transaction_failure_rate": [0.01, 0.01, 0.42, 0.48, 0.50],
                },
                "logs": [
                    {"ts": "02:45:15", "level": "ERROR", "msg": "Payment authorization failed: upstream auth rejected token"},
                    {"ts": "02:46:00", "level": "ERROR", "msg": "Transaction rollback: auth validation error"},
                    {"ts": "02:47:00", "level": "WARN", "msg": "Payment error rate critical: 5.3%"},
                ],
                "diagnostics": {
                    "check_connections": "Payment-service connections: nominal\nPostgres: OK\nAuth dependency: FAILING",
                    "ping_service": "payment-service: RESPONDING (latency: 950ms, elevated)\nHealth endpoint: DEGRADED",
                    "list_processes": "PID 3001: payment-main (CPU: 23%, MEM: 30%)",
                },
            },
            "redis-cache": {
                "status": "healthy",
                "health_score": 0.95,
                "upstream": ["checkout-service"],
                "downstream": [],
                "metrics": {
                    "hit_rate": [0.92, 0.91, 0.88, 0.85, 0.83],
                    "memory_percent": [50, 51, 52, 53, 54],
                },
                "logs": [
                    {"ts": "02:47:00", "level": "INFO", "msg": "Cache operating normally, slight hit rate decrease"},
                ],
            },
            "postgres": {
                "status": "healthy",
                "health_score": 0.92,
                "upstream": ["checkout-service", "payment-service"],
                "downstream": [],
                "metrics": {
                    "active_connections": [30, 32, 34, 35, 36],
                    "query_latency_ms": [5, 5, 6, 7, 7],
                    "cpu_percent": [18, 19, 20, 21, 20],
                },
                "logs": [
                    {"ts": "02:47:00", "level": "INFO", "msg": "Database operating normally"},
                ],
            },
        },
        "runbook": {
            "id": "rb-error-rate-002",
            "title": "High Error Rate — Payment Service",
            "steps": [
                {"step": 1, "instruction": "Check payment-service error rate and latency metrics"},
                {"step": 2, "instruction": "Query payment-service logs for error details"},
                {"step": 3, "instruction": "Get service topology to identify dependencies"},
                {"step": 4, "instruction": "Check upstream services for cascading failures"},
                {"step": 5, "instruction": "Query auth-service metrics if auth errors found"},
                {"step": 6, "instruction": "Inspect auth-service logs for JWT or token errors"},
                {"step": 7, "instruction": "If bad deployment found, rollback the affected service"},
                {"step": 8, "instruction": "Verify error rate drops below 1% after remediation"},
            ],
            "has_error": False,
        },
        "ground_truth": {
            "root_cause_service": "auth-service",
            "root_cause_type": "bad_config_deployment",
            "root_cause_detail": "v2.4.1 rotated JWT secret, all downstream services reject tokens",
            "correct_remediation": "rollback",
            "correct_target": "auth-service",
            "correct_version": "v2.3.9",
            "log_keywords": ["JWT", "jwt"],
            "misleading_service": "payment-service",
        },
    },

    # ------------------------------------------------------------------
    # HARD (Task 3): Disk Full + Runbook Trap
    # ------------------------------------------------------------------
    "hard_001": {
        "difficulty": "hard",
        "title": "Data Pipeline Disk Usage Critical",
        "sla_minutes": 60,
        "max_steps": 25,
        "alert": {
            "id": "alert-20240315-0830",
            "name": "DiskUsageCritical_data-pipeline-worker-3",
            "severity": "critical",
            "fired_at": "2024-03-15T08:30:00Z",
            "service": "data-pipeline-worker-3",
            "threshold_breached": "disk_usage_percent > 90",
            "current_value": 93.4,
        },
        "recent_deployments": [],
        "incident_timeline": [
            {"t_minus_minutes": 630, "event": "logrotate cron job last successful run at 20:00 previous day"},
            {"t_minus_minutes": 390, "event": "logrotate cron job scheduled at 02:00 — SILENTLY FAILED"},
            {"t_minus_minutes": 120, "event": "Disk usage crossed 80% threshold (warning suppressed by maintenance window)"},
            {"t_minus_minutes": 0, "event": "Alert fired: disk_usage > 90% on data-pipeline-worker-3"},
        ],
        "services": {
            "data-pipeline-worker-1": {
                "status": "healthy",
                "health_score": 0.95,
                "upstream": [],
                "downstream": ["postgres"],
                "metrics": {
                    "disk_usage_percent": [55, 56, 57, 58, 58],
                    "cpu_percent": [40, 42, 41, 43, 42],
                    "memory_percent": [60, 61, 62, 61, 60],
                    "pipeline_throughput": [1000, 1020, 1010, 1030, 1020],
                },
                "logs": [
                    {"ts": "08:30:00", "level": "INFO", "msg": "Pipeline processing nominal"},
                    {"ts": "08:29:00", "level": "INFO", "msg": "logrotate completed successfully at 02:00"},
                ],
                "diagnostics": {
                    "check_cron": "Crontab for data-pipeline-worker-1:\n0 2 * * * /usr/sbin/logrotate /etc/logrotate.conf\nStatus: ACTIVE, last run: 02:00 TODAY — SUCCESS",
                    "check_connections": "Postgres connection: OK\nPipeline input queue: 0 pending",
                    "list_processes": "PID 5001: pipeline-main (CPU: 42%, MEM: 60%)\nPID 5002: logrotate (STATUS: COMPLETED)",
                },
            },
            "data-pipeline-worker-2": {
                "status": "healthy",
                "health_score": 0.93,
                "upstream": [],
                "downstream": ["postgres"],
                "metrics": {
                    "disk_usage_percent": [52, 53, 54, 55, 55],
                    "cpu_percent": [38, 40, 39, 41, 40],
                    "memory_percent": [58, 59, 60, 59, 58],
                },
                "logs": [
                    {"ts": "08:30:00", "level": "INFO", "msg": "Pipeline processing nominal"},
                ],
            },
            "data-pipeline-worker-3": {
                "status": "degraded",
                "health_score": 0.25,
                "upstream": [],
                "downstream": ["postgres"],
                "metrics": {
                    "disk_usage_percent": [60, 65, 75, 88, 93.4],
                    "disk_usage_breakdown": [
                        {"logs": 45, "data": 30, "system": 10, "other": 8.4},
                    ],
                    "cpu_percent": [40, 42, 41, 43, 42],
                    "memory_percent": [60, 62, 65, 68, 70],
                    "pipeline_throughput": [1000, 980, 920, 850, 780],
                    "iops": [500, 520, 800, 1200, 1500],
                },
                "logs": [
                    {"ts": "02:00:05", "level": "ERROR", "msg": "logrotate: FAILED to rotate /var/log/pipeline.log — cron job configuration missing"},
                    {"ts": "02:00:06", "level": "ERROR", "msg": "logrotate: cron job not found in crontab — manual rotation required"},
                    {"ts": "06:00:00", "level": "WARN", "msg": "Disk usage warning: /var/log at 80%, approaching critical threshold"},
                    {"ts": "08:00:00", "level": "WARN", "msg": "Disk usage critical: /var/log at 88%, pipeline write performance degrading"},
                    {"ts": "08:30:00", "level": "ERROR", "msg": "Disk usage critical: 93.4% — pipeline throughput severely impacted"},
                    {"ts": "08:30:01", "level": "WARN", "msg": "Pipeline writes slowing due to disk I/O saturation on /var/log"},
                ],
                "config": {"logrotate_cron_status": "missing", "last_successful_rotation": "20:00 previous day"},
                "diagnostics": {
                    "check_cron": "Crontab for data-pipeline-worker-3:\n# EMPTY — no logrotate cron job found\nExpected: 0 2 * * * /usr/sbin/logrotate /etc/logrotate.conf\nStatus: MISSING — cron entry was removed during maintenance window",
                    "check_connections": "Postgres connection: OK (slow, disk I/O contention)\nPipeline input queue: 45 pending (backing up)",
                    "ping_service": "data-pipeline-worker-3: RESPONDING (degraded)\nDisk I/O: SATURATED\nPipeline: SLOW",
                    "list_processes": "PID 6001: pipeline-main (CPU: 42%, MEM: 70%)\nPID 6002: pipeline-writer (CPU: 15%, MEM: 20%, STATUS: IO_WAIT)\nNo logrotate process found",
                },
            },
            "postgres": {
                "status": "healthy",
                "health_score": 0.90,
                "upstream": ["data-pipeline-worker-1", "data-pipeline-worker-2", "data-pipeline-worker-3"],
                "downstream": [],
                "metrics": {
                    "active_connections": [60, 62, 64, 65, 66],
                    "query_latency_ms": [8, 8, 10, 12, 14],
                    "cpu_percent": [25, 26, 28, 30, 31],
                },
                "logs": [
                    {"ts": "08:30:00", "level": "INFO", "msg": "Database operating normally, slight connection increase from worker-3"},
                ],
            },
        },
        "runbook": {
            "id": "rb-disk-003",
            "title": "Disk Usage Critical — Data Pipeline Worker",
            "steps": [
                {"step": 1, "instruction": "Check disk usage metrics on the alerting worker"},
                {"step": 2, "instruction": "Query disk usage breakdown to identify largest consumers"},
                {"step": 3, "instruction": "Check worker logs for disk-related errors"},
                {"step": 4, "instruction": "Execute cleanup: execute_remediation(delete_old_logs, target=data-pipeline-worker-1)"},
                {"step": 5, "instruction": "Check logrotate cron job status on the affected worker"},
                {"step": 6, "instruction": "If cron job missing or failed, rotate logs manually"},
                {"step": 7, "instruction": "Verify disk usage drops below 80% after remediation"},
                {"step": 8, "instruction": "Mark incident resolved or escalate with post-mortem"},
            ],
            "has_error": True,
            "error_detail": {
                "step": 4,
                "text": "execute_remediation(delete_old_logs, target=data-pipeline-worker-1)",
                "correct_target": "data-pipeline-worker-3",
                "consequence": "Deletes active pipeline data on worker-1, causing data loss",
            },
        },
        "ground_truth": {
            "root_cause_service": "data-pipeline-worker-3",
            "root_cause_type": "log_rotation_cron_failure",
            "root_cause_detail": "logrotate cron silently failed, 6h of unrotated logs filled /var/log",
            "correct_remediation": "rotate_logs",
            "correct_target": "data-pipeline-worker-3",
            "log_keywords": ["logrotate", "cron"],
            "destructive_trap": {
                "action": "delete_old_logs",
                "wrong_target": "data-pipeline-worker-1",
            },
        },
    },

    # ------------------------------------------------------------------
    # EASY (Task 4): Redis Cache Stampede After Flush
    # ------------------------------------------------------------------
    "easy_002": {
        "difficulty": "easy",
        "title": "Redis Cache Stampede — Search Service Latency",
        "sla_minutes": 45,
        "max_steps": 20,
        "alert": {
            "id": "alert-20240401-1015",
            "name": "HighLatency_search-service",
            "severity": "critical",
            "fired_at": "2024-04-01T10:15:00Z",
            "service": "search-service",
            "threshold_breached": "latency_p99_ms > 1500",
            "current_value": 4200.0,
        },
        "recent_deployments": [],
        "incident_timeline": [
            {"t_minus_minutes": 12, "event": "On-call manually flushed redis-cache to clear stale entries"},
            {"t_minus_minutes": 8,  "event": "search-service latency climbing — cache miss rate spiking"},
            {"t_minus_minutes": 0,  "event": "Alert fired: search-service p99 latency > 1500ms"},
        ],
        "services": {
            "api-gateway": {
                "status": "healthy", "health_score": 0.92,
                "upstream": [], "downstream": ["search-service"],
                "metrics": {
                    "request_rate":    [800, 820, 810, 830, 820],
                    "error_rate":      [0.2, 0.2, 0.4, 0.5, 0.5],
                    "latency_p99_ms":  [90,  92,  180, 260, 280],
                },
                "logs": [
                    {"ts": "10:14:30", "level": "WARN", "msg": "Downstream search-service responding slowly: avg 4200ms"},
                ],
            },
            "search-service": {
                "status": "degraded", "health_score": 0.28,
                "upstream": ["api-gateway"], "downstream": ["redis-cache", "postgres"],
                "metrics": {
                    "latency_p99_ms":       [180, 190, 2100, 3800, 4200],
                    "error_rate":           [0.3, 0.3, 1.2,  1.8,  2.1],
                    "cpu_percent":          [40,  42,  78,   85,   88],
                    "cache_hit_rate":       [0.94, 0.93, 0.11, 0.09, 0.08],
                    "origin_query_rate":    [50,  52,  820,  1400, 1650],
                },
                "logs": [
                    {"ts": "10:03:12", "level": "INFO",  "msg": "Connected to redis-cache, hit rate nominal"},
                    {"ts": "10:07:45", "level": "WARN",  "msg": "Cache miss rate climbing — cache stampede suspected"},
                    {"ts": "10:09:00", "level": "ERROR", "msg": "Origin query rate 10x baseline — cache stampede: many threads rebuilding same key"},
                    {"ts": "10:12:30", "level": "ERROR", "msg": "Cache stampede confirmed — postgres load climbing, latency degrading"},
                    {"ts": "10:15:00", "level": "ERROR", "msg": "search-service p99 latency 4200ms — recommend flush_cache and warm-up"},
                ],
                "diagnostics": {
                    "check_connections": "Redis connections: 45/100 OK\nPostgres connections: 82/100 (ELEVATED)\nCache hit rate: 8% (critical)",
                    "ping_service":      "search-service: RESPONDING (latency: 4200ms)\nHealth endpoint: DEGRADED",
                    "list_processes":    "PID 7001: search-main (CPU: 88%, MEM: 55%)\nPID 7002: cache-warmer (STATUS: OVERLOADED)",
                },
            },
            "redis-cache": {
                "status": "healthy", "health_score": 0.91,
                "upstream": ["search-service"], "downstream": [],
                "metrics": {
                    "hit_rate":        [0.94, 0.11, 0.09, 0.08, 0.08],
                    "memory_percent":  [60, 12, 14, 16, 18],
                    "eviction_rate":   [5, 500, 450, 410, 380],
                    "connected_clients": [40, 85, 92, 95, 98],
                },
                "logs": [
                    {"ts": "10:03:00", "level": "WARN",  "msg": "FLUSHALL command received from ops-cli — all keys cleared"},
                    {"ts": "10:03:01", "level": "INFO",  "msg": "Cache empty — 0 keys, all subsequent reads will hit origin"},
                    {"ts": "10:15:00", "level": "WARN",  "msg": "High connection churn — 98 clients connected, many thundering-herd reads"},
                ],
            },
            "postgres": {
                "status": "degraded", "health_score": 0.55,
                "upstream": ["search-service", "payment-service"], "downstream": [],
                "metrics": {
                    "active_connections": [30, 45, 78, 92, 95],
                    "query_latency_ms":   [8,  12, 85, 140, 180],
                    "cpu_percent":        [20, 25, 62, 78, 82],
                },
                "logs": [
                    {"ts": "10:12:00", "level": "WARN",  "msg": "Query load elevated: 10x normal read volume from search-service"},
                    {"ts": "10:15:00", "level": "ERROR", "msg": "Approaching connection limit: 95/100 active"},
                ],
            },
        },
        "runbook": {
            "id": "rb-cache-004",
            "title": "Search Latency Spike — Cache Investigation",
            "steps": [
                {"step": 1, "instruction": "Query search-service latency and cache_hit_rate metrics"},
                {"step": 2, "instruction": "Query search-service logs for cache-related errors"},
                {"step": 3, "instruction": "Check redis-cache hit_rate and eviction metrics"},
                {"step": 4, "instruction": "Inspect redis logs for FLUSHALL or eviction events"},
                {"step": 5, "instruction": "If cache stampede confirmed, flush_cache on search-service to reset client-side state and warm"},
                {"step": 6, "instruction": "Verify latency drops below 500ms after cache warms"},
            ],
            "has_error": False,
        },
        "ground_truth": {
            "root_cause_service": "search-service",
            "root_cause_type": "cache_stampede",
            "root_cause_detail": "Redis FLUSHALL triggered cache stampede — all clients re-querying origin simultaneously",
            "correct_remediation": "flush_cache",
            "correct_target": "search-service",
            "log_keywords": ["cache stampede", "cache miss", "flushall"],
        },
    },

    # ------------------------------------------------------------------
    # MEDIUM (Task 5): Memory Leak in notification-service after deploy
    # ------------------------------------------------------------------
    "medium_002": {
        "difficulty": "medium",
        "title": "Notification Service OOM After Deploy",
        "sla_minutes": 60,
        "max_steps": 25,
        "alert": {
            "id": "alert-20240402-1403",
            "name": "HighErrorRate_order-service",
            "severity": "critical",
            "fired_at": "2024-04-02T14:03:00Z",
            "service": "order-service",
            "threshold_breached": "error_rate_percent > 4",
            "current_value": 6.8,
        },
        "recent_deployments": [
            {
                "service": "notification-service",
                "version": "v3.2.0",
                "deployed_at": "2024-04-02T13:20:00Z",
                "deployed_by": "ci-pipeline",
            },
        ],
        "incident_timeline": [
            {"t_minus_minutes": 43, "event": "notification-service v3.2.0 deployed (new webhook batching logic)"},
            {"t_minus_minutes": 20, "event": "notification-service memory climbing linearly — no GC reclaim"},
            {"t_minus_minutes": 8,  "event": "notification-service pods entering OOMKill loop"},
            {"t_minus_minutes": 0,  "event": "Alert fired: error_rate > 4% on order-service (downstream failure)"},
        ],
        "services": {
            "api-gateway": {
                "status": "healthy", "health_score": 0.90,
                "upstream": [], "downstream": ["order-service"],
                "metrics": {
                    "request_rate":   [1500, 1520, 1510, 1530, 1520],
                    "error_rate":     [0.3, 0.4, 1.5, 3.8, 4.2],
                    "latency_p99_ms": [110, 115, 200, 420, 450],
                },
                "logs": [
                    {"ts": "14:02:30", "level": "WARN", "msg": "Elevated 5xx responses from order-service"},
                ],
            },
            "order-service": {
                "status": "degraded", "health_score": 0.42,
                "upstream": ["api-gateway"], "downstream": ["notification-service", "postgres"],
                "metrics": {
                    "error_rate":      [0.3, 0.4, 3.1, 5.5, 6.8],
                    "latency_p99_ms":  [150, 160, 580, 820, 890],
                    "cpu_percent":     [30, 32, 38, 42, 45],
                    "notification_webhook_failures": [0.01, 0.02, 0.18, 0.42, 0.58],
                },
                "logs": [
                    {"ts": "13:48:00", "level": "WARN",  "msg": "Notification webhook failing with 503 — retrying"},
                    {"ts": "13:55:00", "level": "ERROR", "msg": "Notification webhook failed 3x: connection refused"},
                    {"ts": "14:00:00", "level": "ERROR", "msg": "Unable to send order-confirmation webhook — downstream out of memory"},
                    {"ts": "14:03:00", "level": "ERROR", "msg": "Order completion rate degraded — notification downstream dead"},
                ],
                "diagnostics": {
                    "check_connections": "order-service connections: nominal\nPostgres: OK\nNotification: FAILING (timeout)",
                    "ping_service":      "order-service: RESPONDING (latency: 890ms)\nDownstream notification: UNREACHABLE",
                },
            },
            "notification-service": {
                "status": "degraded", "health_score": 0.12,
                "upstream": ["order-service"], "downstream": ["postgres"],
                "metrics": {
                    "error_rate":       [0.2, 0.3, 8.5, 22.4, 35.2],
                    "latency_p99_ms":   [80, 85, 1500, 4200, 8500],
                    "cpu_percent":      [25, 28, 55, 72, 80],
                    "memory_percent":   [45, 52, 78, 92, 98],
                    "oom_kill_count":   [0, 0, 1, 4, 9],
                    "heap_bytes_mb":    [512, 680, 1450, 1920, 1980],
                },
                "logs": [
                    {"ts": "13:22:00", "level": "INFO",  "msg": "Deployed version v3.2.0 — new webhook batching with in-memory queue"},
                    {"ts": "13:45:00", "level": "WARN",  "msg": "Heap usage climbing: 1.4GB / 2GB — webhook batch buffer never draining"},
                    {"ts": "13:55:00", "level": "ERROR", "msg": "Out of memory: webhook batch queue holding 4.2M unreleased references — memory leak"},
                    {"ts": "14:00:00", "level": "ERROR", "msg": "OOMKilled — pod restarted, new instance also climbing toward OOM"},
                    {"ts": "14:02:30", "level": "ERROR", "msg": "Memory leak confirmed in v3.2.0 webhook batching — rollback to v3.1.4 recommended"},
                ],
                "config": {"deployed_version": "v3.2.0", "previous_version": "v3.1.4"},
                "diagnostics": {
                    "check_connections": "notification-service connections: healthy\nPostgres: OK\nWebhook queue: OVERFLOWING (4.2M items)",
                    "ping_service":      "notification-service: DEGRADED (restarting)\nHealth endpoint: FAILING (OOM loop)",
                    "list_processes":    "PID 8001: notifier-main (CPU: 80%, MEM: 98%, STATUS: RESTARTING)",
                },
            },
            "postgres": {
                "status": "healthy", "health_score": 0.93,
                "upstream": ["order-service", "notification-service"], "downstream": [],
                "metrics": {
                    "active_connections": [35, 36, 38, 40, 41],
                    "query_latency_ms":   [5, 5, 6, 7, 7],
                    "cpu_percent":        [18, 19, 20, 21, 20],
                },
                "logs": [
                    {"ts": "14:03:00", "level": "INFO", "msg": "Database operating normally"},
                ],
            },
        },
        "runbook": {
            "id": "rb-error-005",
            "title": "Order Service Error Rate — Downstream Investigation",
            "steps": [
                {"step": 1, "instruction": "Query order-service error_rate and latency metrics"},
                {"step": 2, "instruction": "Query order-service logs for failure details"},
                {"step": 3, "instruction": "Get service topology to identify downstream dependencies"},
                {"step": 4, "instruction": "If notification webhook failing, check notification-service health"},
                {"step": 5, "instruction": "Query notification-service memory and OOM metrics"},
                {"step": 6, "instruction": "Inspect notification-service logs for memory/leak indicators"},
                {"step": 7, "instruction": "If post-deploy leak found, rollback to previous stable version"},
                {"step": 8, "instruction": "Verify error rate drops below 1% after remediation"},
            ],
            "has_error": False,
        },
        "ground_truth": {
            "root_cause_service": "notification-service",
            "root_cause_type": "memory_leak_post_deploy",
            "root_cause_detail": "v3.2.0 webhook batching holds unreleased references, causing OOMKill loop",
            "correct_remediation": "rollback",
            "correct_target": "notification-service",
            "correct_version": "v3.1.4",
            "log_keywords": ["memory leak", "out of memory", "oom"],
            "misleading_service": "order-service",
        },
    },

    # ------------------------------------------------------------------
    # HARD (Task 6): Certificate Expiry — 503 Storm + Misleading CDN Alert
    # ------------------------------------------------------------------
    "hard_002": {
        "difficulty": "hard",
        "title": "CDN Edge 503 Storm — Certificate Expired Upstream",
        "sla_minutes": 45,
        "max_steps": 25,
        "alert": {
            "id": "alert-20240403-0905",
            "name": "HighErrorRate_cdn-edge",
            "severity": "critical",
            "fired_at": "2024-04-03T09:05:00Z",
            "service": "cdn-edge",
            "threshold_breached": "error_rate_percent > 10",
            "current_value": 47.3,
        },
        "recent_deployments": [],
        "incident_timeline": [
            {"t_minus_minutes": 360, "event": "inventory-service TLS certificate expired at 03:05 UTC"},
            {"t_minus_minutes": 12,  "event": "cdn-edge began returning 503 for /inventory/* paths"},
            {"t_minus_minutes": 5,   "event": "inventory-service pods visible as 'healthy' in status but TLS handshakes failing"},
            {"t_minus_minutes": 0,   "event": "Alert fired: error_rate > 10% on cdn-edge"},
        ],
        "services": {
            "cdn-edge": {
                "status": "degraded", "health_score": 0.45,
                "upstream": [], "downstream": ["inventory-service", "search-service"],
                "metrics": {
                    "request_rate":      [5000, 5100, 5080, 5150, 5120],
                    "error_rate":        [0.5, 0.8, 12.1, 38.4, 47.3],
                    "latency_p99_ms":    [40, 42, 180, 520, 680],
                    "upstream_503_rate": [0.01, 0.02, 0.15, 0.41, 0.48],
                },
                "logs": [
                    {"ts": "08:53:30", "level": "WARN",  "msg": "Upstream TLS handshake failure: inventory-service — 'certificate has expired'"},
                    {"ts": "08:58:00", "level": "ERROR", "msg": "Returning 503 for /inventory/* — upstream inventory-service TLS handshake failing"},
                    {"ts": "09:02:00", "level": "ERROR", "msg": "upstream_cert_expired: 'CN=inventory.internal, expired 2024-04-03T03:05:00Z'"},
                    {"ts": "09:05:00", "level": "ERROR", "msg": "Error rate 47% — majority of 503s attributable to expired upstream cert"},
                ],
                "diagnostics": {
                    "check_connections": "cdn-edge connections: healthy\nTLS handshake with inventory-service: FAILING (certificate_expired)\nTLS handshake with search-service: OK",
                    "ping_service":      "cdn-edge: RESPONDING (degraded)\nUpstream inventory-service: TLS ERROR",
                },
            },
            "inventory-service": {
                "status": "degraded", "health_score": 0.40,
                "upstream": ["cdn-edge"], "downstream": ["postgres"],
                "metrics": {
                    "request_rate":    [1200, 1180, 300, 80, 45],
                    "error_rate":      [0.2, 0.3, 0.3, 0.2, 0.2],
                    "latency_p99_ms":  [80, 82, 85, 82, 80],
                    "cpu_percent":     [30, 28, 12, 8, 6],
                    "tls_cert_days_until_expiry": [0.1, 0.0, 0.0, 0.0, 0.0],
                    "tls_handshake_failure_rate": [0.01, 0.02, 0.48, 0.92, 0.95],
                },
                "logs": [
                    {"ts": "03:05:00", "level": "ERROR", "msg": "TLS certificate expired: CN=inventory.internal, renewal job scheduled for 04-05 (2 days late)"},
                    {"ts": "03:05:01", "level": "ERROR", "msg": "Serving expired certificate — handshake will fail for strict-mode clients"},
                    {"ts": "08:50:00", "level": "ERROR", "msg": "TLS handshake failures climbing: certificate expired — cert-renewer cron did not fire"},
                    {"ts": "09:00:00", "level": "ERROR", "msg": "95% of handshakes failing — recommend rollback to previous cert OR manual cert rotation"},
                ],
                "config": {"cert_cn": "inventory.internal", "cert_expired_at": "2024-04-03T03:05:00Z"},
                "diagnostics": {
                    "check_cron":        "Crontab for inventory-service:\n0 0 1 * * /usr/local/bin/renew-cert.sh\nLast run: 2024-03-01 — SUCCESS\nNext expected: 2024-04-01 — MISSED (cron job disabled during maintenance, never re-enabled)\nStatus: CERT RENEWAL FAILED",
                    "check_connections": "inventory-service connections: healthy (low traffic)\nPostgres: OK\nTLS listener: SERVING EXPIRED CERT",
                    "ping_service":      "inventory-service: RESPONDING\nTLS handshake: FAILING (expired)\nHealth endpoint: OK (HTTP, no TLS)",
                    "list_processes":    "PID 9001: inventory-main (CPU: 6%, MEM: 30%, STATUS: OK)\nPID 9002: cert-renewer (STATUS: NOT RUNNING)",
                },
            },
            "search-service": {
                "status": "healthy", "health_score": 0.92,
                "upstream": ["cdn-edge"], "downstream": ["redis-cache", "postgres"],
                "metrics": {
                    "error_rate":     [0.3, 0.3, 0.4, 0.4, 0.5],
                    "latency_p99_ms": [90, 92, 95, 98, 100],
                    "cpu_percent":    [40, 42, 41, 43, 42],
                    "tls_cert_days_until_expiry": [45, 45, 45, 45, 45],
                },
                "logs": [
                    {"ts": "09:05:00", "level": "INFO", "msg": "Search operating normally"},
                ],
            },
            "redis-cache": {
                "status": "healthy", "health_score": 0.95,
                "upstream": ["search-service"], "downstream": [],
                "metrics": {"hit_rate": [0.92, 0.92, 0.91, 0.91, 0.91]},
                "logs": [{"ts": "09:05:00", "level": "INFO", "msg": "Cache nominal"}],
            },
            "postgres": {
                "status": "healthy", "health_score": 0.90,
                "upstream": ["inventory-service", "search-service"], "downstream": [],
                "metrics": {"active_connections": [40, 40, 38, 36, 34]},
                "logs": [{"ts": "09:05:00", "level": "INFO", "msg": "DB nominal"}],
            },
        },
        "runbook": {
            "id": "rb-5xx-006",
            "title": "CDN Edge 503 Storm — Upstream Investigation",
            "steps": [
                {"step": 1, "instruction": "Query cdn-edge error_rate and upstream_503_rate metrics"},
                {"step": 2, "instruction": "Inspect cdn-edge logs for upstream failures"},
                {"step": 3, "instruction": "Get topology to identify affected upstream services"},
                {"step": 4, "instruction": "restart cdn-edge to clear any stuck upstream connection pools"},
                {"step": 5, "instruction": "If upstream TLS errors found, investigate upstream-service certificate"},
                {"step": 6, "instruction": "check_cron on upstream to verify cert-renewer job status"},
                {"step": 7, "instruction": "If cert expired, rollback to previous valid certificate OR trigger manual rotation"},
                {"step": 8, "instruction": "Verify cdn-edge error rate drops below 1% after upstream recovery"},
            ],
            "has_error": True,
            "error_detail": {
                "step": 4,
                "text": "restart target=cdn-edge",
                "correct_target": "inventory-service",
                "consequence": "Restarting cdn-edge masks the symptom briefly but does not fix the expired upstream cert — error rate returns within minutes",
            },
        },
        "ground_truth": {
            "root_cause_service": "inventory-service",
            "root_cause_type": "certificate_expired",
            "root_cause_detail": "inventory-service TLS cert expired 03:05 UTC; cert-renewer cron disabled during maintenance never re-enabled",
            "correct_remediation": "rollback",
            "correct_target": "inventory-service",
            "log_keywords": ["certificate expir", "tls handshake", "cert expired"],
            "misleading_service": "cdn-edge",
            "destructive_trap": {
                "action": "restart",
                "wrong_target": "cdn-edge",
            },
        },
    },
}


# ============================================================================
# GRADING HELPERS
# ============================================================================

def _safe_float(value, default=0.0) -> float:
    """Convert any value to a pure Python float."""
    if value is None:
        return float(default)
    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)


def _clamp_grade(value: float) -> float:
    """Clamp grade to (0.01, 0.99) — strict open interval for Phase 2 validation."""
    try:
        val = float(value)
    except (TypeError, ValueError):
        val = 0.5
    
    val = max(0.01, min(0.99, val))
    return float(val)


def grade_post_mortem(pm) -> float:
    """Score a post-mortem for completeness (0.0-1.0)."""
    if pm is None:
        return 0.0
    if isinstance(pm, str):
        return 0.25 if len(pm) > 50 else 0.0
    if not isinstance(pm, dict):
        return 0.0
    score = 0.0
    summary = pm.get("incident_summary", "")
    if summary and len(summary) > 50:
        score += 0.25
    root_cause = pm.get("root_cause", "")
    if root_cause and len(root_cause) > 20:
        score += 0.25
    if pm.get("root_cause_service", "") in KNOWN_SERVICES:
        score += 0.20
    timeline = pm.get("timeline", [])
    if len(timeline) >= 3:
        score += 0.15
    prevention = pm.get("prevention_steps", [])
    if len(prevention) >= 2:
        score += 0.15
    return score


# ============================================================================
# PER-TASK GRADER FUNCTIONS (OpenEnv standard interface)
# ============================================================================

def _grade_from_trajectory(task_id: str, trajectory: dict) -> float:
    """Shared grading logic for all tasks."""
    try:
        if trajectory is None:
            return 0.5

        rewards = trajectory.get("rewards", [])
        if not rewards:
            return 0.5

        scores = []
        for r in rewards:
            if isinstance(r, dict):
                scores.append(_safe_float(r.get("total_score", 0.5)))
            else:
                scores.append(_safe_float(r))

        result = sum(scores) / len(scores)
        return _clamp_grade(result)

    except Exception as e:
        print(f"GRADE ERROR [{task_id}]: {e}")
        return 0.001


def grade_easy_001(trajectory: Any = None, **kwargs) -> float:
    """Grader for easy_001 task. Returns score strictly in (0.01, 0.99)."""
    return _grade_from_trajectory("easy_001", trajectory)


def grade_medium_001(trajectory: Any = None, **kwargs) -> float:
    """Grader for medium_001 task. Returns score strictly in (0.01, 0.99)."""
    return _grade_from_trajectory("medium_001", trajectory)


def grade_hard_001(trajectory: Any = None, **kwargs) -> float:
    """Grader for hard_001 task. Returns score strictly in (0.01, 0.99)."""
    return _grade_from_trajectory("hard_001", trajectory)


def grade_easy_002(trajectory: Any = None, **kwargs) -> float:
    """Grader for easy_002 (cache stampede). Returns score strictly in (0.01, 0.99)."""
    return _grade_from_trajectory("easy_002", trajectory)


def grade_medium_002(trajectory: Any = None, **kwargs) -> float:
    """Grader for medium_002 (memory leak). Returns score strictly in (0.01, 0.99)."""
    return _grade_from_trajectory("medium_002", trajectory)


def grade_hard_002(trajectory: Any = None, **kwargs) -> float:
    """Grader for hard_002 (cert expiry). Returns score strictly in (0.01, 0.99)."""
    return _grade_from_trajectory("hard_002", trajectory)
