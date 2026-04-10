---
title: IRE-Env SRE Simulator
emoji: 🚨
colorFrom: red
colorTo: yellow
sdk: docker
pinned: false
---

# 🚨 IRE-Env OpenEnv — Incident Response Runbook Executor

An **OpenEnv-compatible** environment that simulates a high-stakes SRE on-call experience. An LLM agent acts as the primary responder — receiving production alerts, querying real-time metrics and logs, following (and correcting) runbooks, and performing remediations to restore system health.

> Built for the **Scaler Hackathon** using the [OpenEnv](https://github.com/openenv) framework.

---

## 🏗️ Architecture

```
ire-env/
├── app.py                      # FastAPI server (root-level entry point)
├── Dockerfile                  # Container config for HF Spaces deployment
├── inference.py                # LLM inference script (Qwen-72B based agent)
├── evaluate_hf.py              # Generalization eval script (ServiceNow dataset)
├── openenv.yaml                # OpenEnv specification manifest
├── pyproject.toml              # Python project metadata & dependencies
├── requirements.txt            # Pip dependencies
│
├── ire_env/                    # Core environment package
│   ├── __init__.py
│   ├── env.py                  # IREEnv — Incident state machine & logic
│   ├── models.py               # Pydantic models (Observation, Action, Reward)
│   └── tasks.py                # Task scenarios, topology, & grading logic
│
└── server/                     # Server implementation
    ├── __init__.py
    └── app.py                  # FastAPI app with uvicorn runner
```

### How It Works

```mermaid
flowchart LR
    A[SRE Agent] -->|Action JSON| B[IREEnv]
    B -->|Logs / Metrics| A
    B -->|Reward / Feedback| A

    subgraph "Infrastructure Simulation"
        B --> C[Metrics API]
        B --> D[Log Store]
        B --> E[Runbook Engine]
        B --> F[Topology Map]
    end
```

1. **Agent receives** an `Observation` containing an active Alert and a snapshot of the system topology.
2. **Agent performs** investigative `Actions` (query_metrics, query_logs) or diagnostic commands.
3. **Agent applies** a `remediation` based on findings (restart_pool, rollback, etc.).
4. **Environment grades** the sequence of actions based on root cause accuracy and remediation safety.

### 📋 Observation Schema (JSON)
Agents receive a rich observation object providing full context of the incident state.

```json
{
  "task_id": "medium_001",
  "alert": {
    "name": "PaymentLatencyHigh",
    "service": "payment-service",
    "severity": "critical"
  },
  "system_snapshot": {
    "services": [
      {
        "name": "auth-service",
        "status": "healthy",
        "health_score": 0.95,
        "upstream": [],
        "downstream": ["payment-service"]
      }
    ],
    "recent_deployments": [
      {
        "service": "auth-service",
        "version": "v1.4.2",
        "timestamp": "2024-03-24T09:45:00Z"
      }
    ]
  },
  "runbook": {
    "id": "RB_AUTH_001",
    "title": "Auth Service Troubleshooting",
    "steps": ["1. Check JWT logs", "2. Verify ConfigMap"],
    "current_step": 1
  },
  "metrics_queried": [],
  "logs_queried": [],
  "incident_timeline": [
    { "time": "2024-03-24T10:00Z", "event": "Alert fired" }
  ],
  "elapsed_minutes": 0,
  "episode_id": "ep-medium_001-s0"
}
```

---

## 🚀 Quick Start

### Prerequisites

- **Python** ≥ 3.10
- **uv** (recommended) or **pip**
- A **Hugging Face API token** (`HF_TOKEN`)

### 1. Clone & Install

```bash
git clone https://github.com/AmoghTalawar/Incident-Response-Runbook-Executor.git
cd Incident-Response-Runbook-Executor

# Using uv (recommended)
uv sync
uv lock

# Or using pip
pip install -r requirements.txt
pip install -e .
```

### 2. Set Environment Variables

Create a `.env` file in the project root:

```env
HF_TOKEN=hf_your_token_here
API_BASE_URL=https://router.huggingface.co/v1
MODEL_NAME=Qwen/Qwen2.5-72B-Instruct
```

| Variable       | Description                          | Default                                  |
| -------------- | ------------------------------------ | ---------------------------------------- |
| `HF_TOKEN`     | Hugging Face API key **(required)**  | —                                        |
| `API_BASE_URL` | LLM API endpoint                     | `https://router.huggingface.co/v1`       |
| `MODEL_NAME`   | Model identifier                     | `Qwen/Qwen2.5-72B-Instruct`              |

### 3. Run Agent Baseline

```bash
# Run the core 3-task benchmark
python inference.py
```

### 4. Run Generalization Evaluation

```bash
# Evaluate against 20 unseen ServiceNow incidents
python evaluate_hf.py

# Analyze the results
python scripts/analyze_generalization.py
```

---

## 📡 API Endpoints

| Method | Endpoint  | Description                                    |
| ------ | --------- | ---------------------------------------------- |
| `GET`  | `/`       | Health check — returns status and version       |
| `POST` | `/reset`  | Start incident episode, returns first alert     |
| `POST` | `/step`   | Submit action (query/fix), receive feedback     |
| `GET`  | `/tasks`  | List available incident tasks                   |

---

## 🛠️ Exhaustive Action Space

Agents interact with the environment through eight distinct action types. Each action incurs a **time cost** (minutes) that counts against the task SLA.

| Action Type | Parameters | Time Cost | Description |
| :--- | :--- | :---: | :--- |
| `query_metrics` | `service`, `metric`, `window_minutes` | 2m | Query time-series data (latency, error_rate, CPU). |
| `query_logs` | `service`, `keyword`, `last_n` | 2m | Search service logs for specific error patterns or keywords. |
| `get_topology` | — | 1m | Inspect the system graph to see service dependencies. |
| `run_diagnostic` | `service`, `command` | 3m | Run specific checks like `check_connections` or `ping`. |
| `execute_remediation` | `action`, `target` | 5m | Apply a fix (e.g., `restart_pool`, `rollback`, `flush_cache`). |
| `update_runbook` | `step`, `note` | 0m | Document findings or correct steps in the active runbook. |
| `mark_resolved` | `resolution_summary`, `post_mortem` | 0m | Submit the incident for final grading and resolution. |
| `escalate` | `post_mortem` | 0m | Escalate the incident when automated tools are insufficient. |

---

## 🎯 Tasks & Difficulty Levels

The environment evaluates agents across **3 complexity tiers**:

| Task ID      | Difficulty | Challenge | Root Cause |
| ------------ | ---------- | :--- | :--- |
| `easy_001`   | Easy       | **Resource exhaustion**: Direct diagnosis of high latency and restart. | `checkout-service` |
| `medium_001` | Medium     | **Dependency Cascade**: Alert fires on Service A, but root cause is Service B. | `auth-service` |
| `hard_001`   | Hard       | **The Runbook Trap**: Runbook instructions are faulty/outdated. | `data-pipeline-3` |

### ⚠️ The Runbook Trap (Hard Task)
In the `hard_001` scenario, the linked runbook mistakenly instructs the agent to restart `worker-1`. However, metrics reveal that `worker-1` is healthy while `worker-3` is failing due to a full disk. 
**Frontier Test**: Agents must detect this discrepancy, update the runbook with the correct target, and remediate the actual failing service to achieve a high score.

---

## 🧩 Data Models & Rewards

### 💰 Granular Reward Signal
The environment provides a dense, non-sparse reward function to guide agents through the diagnostic trajectory.

| Reward Component | Value | Trigger Condition |
| :--- | :---: | :--- |
| **Diagnostic Progress** | `+0.15` | Querying logs of the actual root-cause service. |
| **Discovery** | `+0.20` | Finding specific error keywords in service logs. |
| **Topology Awareness** | `+0.05` | Identifying dependencies via `get_topology`. |
| **Remediation Success** | `+0.35` | Applying the correct fix to the correct target service. |
| **Metric Recovery** | `+0.15` | Verifying metrics normalize after the remediation. |
| **Incident Closure** | `+0.10` | Providing a high-quality post-mortem with root cause details. |

### 🛡️ Safety & Timing Penalties
SRE work requires caution. Points are deducted for inefficient or dangerous behavior.

| Penalty | Value | Condition |
| :--- | :---: | :--- |
| **SLA Breach** | `-0.20` | Incident not resolved within the task's time limit (e.g., 60m). |
| **Misdiagnosis** | `-0.15` | Applying remediation to a healthy service. |
| **Destruction** | `-0.30` | Triggering a trap (e.g., deleting data instead of logs). |
| **Redundancy** | `-0.05` | Executing the exact same query multiple times. |
| **Efficiency** | `-0.02` | Small penalty for every step exceeding 15 actions. |

---

## 🏁 Episode Boundaries
*   **Success**: The agent calls `mark_resolved` after applying the correct remediation.
*   **Failure**: The agent exceeds the SLA time limit or takes a critically destructive action.
*   **Escalation**: The agent may `escalate` after a critical failure to salvage partial points.

---

## 📝 Stdout Log Format

Structured logs for automated competition evaluation:

```
[START] task=<task_name> env=ire-env model=<model_name>
[STEP]  step=<n> action=<action_name> reward=<0.00> done=<true|false> error=<null>
[END]   success=<true|false> steps=<n> score=<score> rewards=<r1,r2,...,rn>
```

---

## ✅ Pre-Submission Checklist

| #  | Check                          | Status |
| -- | ------------------------------ | ------ |
| 1  | HF Space deploys               | ✅ Live |
| 2  | OpenEnv spec compliance         | ✅ Passed |
| 3  | Dockerfile builds               | ✅ Success |
| 4  | Baseline reproduces             | ✅ 1.00 Score |
| 5  | uv.lock present                | ✅ Generated |
| 6  | Generalization eval (85%+)      | ✅ Verified |

---

## 🛠️ Tech Stack

- **Python 3.12** — Core language
- **FastAPI** — API framework
- **Pydantic v2** — Data models
- **OpenAI SDK** — LLM connectivity
- **uv** — High-performance package management
- **Docker** — Containerization

---

## 📜 Citation
```bibtex
@software{ire_env2026,
  title = {IRE-Env: Incident Response Runbook Executor Benchmark},
  author = {Amogh Talawar},
  year = {2026},
  url = {https://huggingface.co/spaces/Amogh707/ire-env},
  note = {OpenEnv-compliant SRE agent benchmark}
}
```

## 📄 License
This project was built for the Scaler Hackathon.

