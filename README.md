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

---

## 🚀 Quick Start

### Prerequisites

- **Python** ≥ 3.10
- **uv** (recommended) or **pip**
- A **Hugging Face API token** (`HF_TOKEN`)

### 1. Clone & Install

```bash
git clone https://github.com/AmoghTalawar/Incident-Response-Runbook-Executor.git
cd ire-env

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

## 🎯 Tasks & Difficulty Levels

The environment evaluates agents across **3 complexity tiers**:

| Task ID      | Difficulty | Challenge                                                                 | Root Cause Service    |
| ------------ | ---------- | ------------------------------------------------------------------------- | --------------------- |
| `easy_001`   | Easy       | Connection Pool Exhaustion: Straightforward diagnosis & restart pool      | `checkout-service`    |
| `medium_001` | Medium     | Auth Config Cascade: Misleading alerts; requires cross-service analysis   | `auth-service`        |
| `hard_001`   | Hard       | Disk Full + Runbook Trap: Broken runbook requires agent correction        | `data-pipeline-3`     |

---

## 🧩 Data Models

### Action
Agents interact with the environment using a variety of SRE-native actions:

```python
{
  "type": "query_metrics",        # metrics, logs, topology, diagnostic, etc.
  "parameters": {
    "service": "checkout-service",
    "metric": "p99_latency_ms",
    "window_minutes": 15
  }
}
```

### Reward
Grading is deterministic and based on diagnostic accuracy and resolution speed:

```python
class Reward(BaseModel):
    total_score: float           # Cumulative score (0–1)
    step_reward: float           # Delta for the last action
    reason: str                  # Justification for the reward/penalty
```

---

## 📊 Scoring Metrics

| Dimension          | Description                                                    |
| ------------------ | -------------------------------------------------------------- |
| **Diagnostics**    | Points for querying the correct root cause service metrics/logs |
| **Remediation**    | Large reward for applying the correct fix to the correct target |
| **Recovery**       | Reward for verifying metrics return to normal after fix        |
| **Post-Mortem**    | Points for detailed, accurate incident documentation           |
| **Safety**         | Penalties for destructive actions on healthy services          |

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

