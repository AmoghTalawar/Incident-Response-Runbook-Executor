"""
Server entry point for OpenEnv multi-mode deployment.
"""

from fastapi import FastAPI
import uvicorn

from ire_env.env import IREEnv
from ire_env.models import Action, Observation, Reward

app = FastAPI(
    title="IRE-Env OpenEnv — Incident Response Runbook Executor",
    version="1.0.0",
)
env = IREEnv()


@app.get("/")
def root():
    return {"status": "ok", "environment": "ire-env", "version": "1.0.0"}


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.get("/metadata")
def metadata():
    return {
        "name": "ire-env",
        "description": (
            "Incident Response Runbook Executor environment. An AI agent acts as "
            "on-call SRE — receiving alerts, querying metrics/logs, following runbooks, "
            "performing diagnostics and remediations, and resolving or escalating incidents."
        ),
        "version": "1.0.0",
        "tasks": [
            {"id": "easy_001",   "difficulty": "easy",   "description": "Connection Pool Exhaustion — single-service latency spike",            "grader": "ire_env.tasks:grade_easy_001"},
            {"id": "medium_001", "difficulty": "medium", "description": "Auth Config Cascade — misleading alert, cross-service JWT failure", "grader": "ire_env.tasks:grade_medium_001"},
            {"id": "hard_001",   "difficulty": "hard",   "description": "Disk Full + Runbook Trap — runbook error could cause data loss",     "grader": "ire_env.tasks:grade_hard_001"},
            {"id": "easy_002",   "difficulty": "easy",   "description": "Cache Stampede — search-service latency after Redis FLUSHALL",       "grader": "ire_env.tasks:grade_easy_002"},
            {"id": "medium_002", "difficulty": "medium", "description": "Memory Leak After Deploy — notification-service OOM cascade",        "grader": "ire_env.tasks:grade_medium_002"},
            {"id": "hard_002",   "difficulty": "hard",   "description": "Certificate Expiry + Runbook Trap — upstream TLS cert expired",      "grader": "ire_env.tasks:grade_hard_002"},
        ],
    }


@app.get("/tasks")
def tasks():
    return {
        "tasks": [
            {"id": "easy_001",   "difficulty": "easy",   "description": "Connection Pool Exhaustion — single-service latency spike",            "grader": "ire_env.tasks:grade_easy_001"},
            {"id": "medium_001", "difficulty": "medium", "description": "Auth Config Cascade — misleading alert, cross-service JWT failure", "grader": "ire_env.tasks:grade_medium_001"},
            {"id": "hard_001",   "difficulty": "hard",   "description": "Disk Full + Runbook Trap — runbook error could cause data loss",     "grader": "ire_env.tasks:grade_hard_001"},
            {"id": "easy_002",   "difficulty": "easy",   "description": "Cache Stampede — search-service latency after Redis FLUSHALL",       "grader": "ire_env.tasks:grade_easy_002"},
            {"id": "medium_002", "difficulty": "medium", "description": "Memory Leak After Deploy — notification-service OOM cascade",        "grader": "ire_env.tasks:grade_medium_002"},
            {"id": "hard_002",   "difficulty": "hard",   "description": "Certificate Expiry + Runbook Trap — upstream TLS cert expired",      "grader": "ire_env.tasks:grade_hard_002"},
        ]
    }


@app.get("/schema")
def schema():
    return {
        "action": Action.model_json_schema(),
        "observation": Observation.model_json_schema(),
        "state": {
            "type": "object",
            "properties": {
                "current_task_index": {"type": "integer"},
                "current_task_id": {"type": "string"},
                "total_tasks": {"type": "integer"},
                "step_count": {"type": "integer"},
                "elapsed_minutes": {"type": "number"},
                "done": {"type": "boolean"},
            },
        },
    }


@app.post("/reset")
def reset():
    obs = env.reset()
    return obs.model_dump()


@app.get("/reset")
def reset_get():
    obs = env.reset()
    return obs.model_dump()


@app.post("/step")
def step(action: Action):
    next_obs, reward, done, info = env.step(action)
    return {
        "observation": next_obs.model_dump() if next_obs else None,
        "reward": reward.model_dump(),
        "done": done,
        "info": info,
    }


@app.get("/state")
def state():
    return env.state()


def main() -> None:
    uvicorn.run("server.app:app", host="0.0.0.0", port=7860)


if __name__ == "__main__":
    main()
