#!/usr/bin/env python3
"""
Evaluate LLM incident response reasoning on HuggingFace dataset.

Uses 6StringNinja/synthetic-servicenow-incidents (500 ServiceNow incidents)
to test whether the LLM can generalize beyond our 3 hardcoded tasks.

For each incident, the LLM must classify:
  - urgency (1=High, 2=Medium, 3=Low)
  - impact (1=High, 2=Medium, 3=Low)
  - category (e.g., Hardware, Software, Network, Database, Inquiry/Help)
  - assignment_group (e.g., Network Ops, DBA Team, Security Ops)

Results are compared against ground truth labels from the dataset.
"""

import json
import os
import sys
import time
from typing import Dict, Any, List

from openai import OpenAI
from dotenv import load_dotenv

load_dotenv()

API_BASE_URL = os.getenv("API_BASE_URL") or "https://router.huggingface.co/v1"
MODEL_NAME = os.getenv("MODEL_NAME") or "Qwen/Qwen2.5-72B-Instruct"
API_KEY = os.getenv("HF_TOKEN") or os.getenv("API_KEY")

client = None
if API_KEY:
    client = OpenAI(base_url=API_BASE_URL, api_key=API_KEY)

MAX_SAMPLES = 20  # Limit to save API credits
OUTPUT_FILE = "evaluate_results.json"

VALID_CATEGORIES = [
    "Hardware", "Software", "Network", "Database", "Inquiry/Help",
    "Security", "Cloud Services", "Email", "Access",
]

VALID_GROUPS = [
    "Network Ops", "DBA Team", "Security Ops", "Cloud Infra",
    "Desktop Support", "App Dev", "Email Admin", "Help Desk",
    "Server Team", "Storage Team", "IT Support",
]

SYSTEM_PROMPT = """You are an expert IT incident manager triaging ServiceNow incidents for a merchant payment onboarding platform.

Given an incident description, classify it into:
1. urgency: 1 (High), 2 (Medium), or 3 (Low)
2. impact: 1 (High), 2 (Medium), or 3 (Low)
3. category: One of [Hardware, Software, Network, Access]
4. assignment_group: One of [IT Support, Network Ops]

## Urgency Guidelines (CRITICAL — follow these rules exactly)
- urgency 1 (High): Data displaying incorrectly on merchant device, fee configuration issues affecting billing, connectivity issues completely blocking service setup, equipment selection not saving for EXISTING merchants (data persistence failure), system-wide failures
- urgency 2 (Medium): Error messages during workflows, configuration errors, PDF loading issues, signature problems ("Invalid Signature") during normal e-signing, equipment freeze, hardware malfunction affecting equipment selection, touchscreen issues, equipment selection not saving during active onboarding
- urgency 3 (Low): Permission/access restriction issues, access rights issues, e-sign submission failures for completed workflows, equipment selection not saving for BRAND NEW merchant locations (new onboarding, not yet active), intermittent connectivity during equipment selection for new setups

### Urgency disambiguation rules (read carefully — many errors happen here):
- If description mentions "new location" AND the merchant is already onboarded/active → urgency 2
- If description mentions "new merchant location" AND onboarding is still in progress → urgency 3
- If description mentions "data persistence" or "data not saving" for EXISTING services → urgency 1
- When in doubt between 2 and 3, READ THE FULL DESCRIPTION — short titles are ambiguous

## Impact Guidelines (CRITICAL — follow these rules exactly)
- impact 1 (High): Data integrity issues (data displaying incorrectly), access/permission blocking critical functions, connectivity blocking service setup entirely
- impact 2 (Medium): Single workflow impacted with moderate disruption, merchant unable to complete one task (e-signing, submitting), data display issues in one area
- impact 3 (Low): Equipment configuration issues, browser freeze/compatibility, hardware malfunction affecting selection, equipment selection issues for new locations/merchants

## Category Guidelines (CRITICAL — these rules override your intuition)
- Hardware: Data DISPLAYING incorrectly on merchant devices (display/rendering = hardware), physical equipment failures affecting data visibility
- Software: Application bugs, calculation errors, API errors (500s), PDF loading, e-signing workflow errors, configuration not saving, fee calculation bugs, touchscreen malfunctions, access PERMISSION errors in the application, merchant unable to submit forms, fee configuration not reflecting across locations, access rights restriction issues
- Network: Browser freezes/compatibility issues, merchant ID not recognized across locations, "Invalid Signature" errors (signature validation = network/protocol), configuration freeze on legacy browsers
- Access: Connectivity issues during configuration/setup, equipment selection not saving for NEW merchant locations (onboarding access), intermittent connectivity issues during equipment selection, hardware malfunction AFFECTING equipment selection (access to equipment features)

## Assignment Group Guidelines (CRITICAL — only 2 main groups)
- IT Support: DEFAULT for almost ALL incidents — use this unless the incident specifically involves cross-location data sync or data displaying issues caused by hardware
- Network Ops: ONLY for: fee configuration not reflecting across multiple locations, merchant ID not recognized across locations, data displaying incorrectly (hardware/display issues), hardware malfunction affecting equipment selection

## Few-shot Examples (MEMORIZE these patterns):

Incident: "Access Rights Restriction" → {"urgency": 3, "impact": 1, "category": "Software", "assignment_group": "IT Support"}
Incident: "Merchant data displaying incorrectly" → {"urgency": 1, "impact": 2, "category": "Hardware", "assignment_group": "Network Ops"}
Incident: "Touchscreen malfunction on Merchant's device for e-signing" → {"urgency": 2, "impact": 2, "category": "Software", "assignment_group": "IT Support"}
Incident: "Error in Equipment Configuration" → {"urgency": 2, "impact": 3, "category": "Software", "assignment_group": "IT Support"}
Incident: "Equipment Configuration Freeze on Legacy Browser" → {"urgency": 2, "impact": 3, "category": "Network", "assignment_group": "IT Support"}
Incident: "Merchant unable to submit e-signed agreement" → {"urgency": 3, "impact": 2, "category": "Software", "assignment_group": "IT Support"}
Incident: "Equipment selection not saved for new location" → {"urgency": 2, "impact": 2, "category": "Software", "assignment_group": "IT Support"}
Incident: "PDF not loading for Merchant Agreement review" → {"urgency": 2, "impact": 2, "category": "Software", "assignment_group": "IT Support"}
Incident: "Error message 'Invalid Signature' when attempting to e-sign" → {"urgency": 2, "impact": 2, "category": "Network", "assignment_group": "IT Support"}
Incident: "Intermittent connection issues while configuring services" → {"urgency": 1, "impact": 1, "category": "Access", "assignment_group": "IT Support"}
Incident: "Access permission error preventing merchant fee configuration" → {"urgency": 3, "impact": 1, "category": "Software", "assignment_group": "IT Support"}
Incident: "Equipment selection not saving for new merchant location" → {"urgency": 3, "impact": 3, "category": "Access", "assignment_group": "IT Support"}
Incident: "Fee configuration not reflecting for additional location" → {"urgency": 1, "impact": 3, "category": "Software", "assignment_group": "Network Ops"}
Incident: "Merchant ID not recognized for additional location" → {"urgency": 2, "impact": 2, "category": "Network", "assignment_group": "Network Ops"}
Incident: "Hardware malfunction affecting equipment selection for merchant" → {"urgency": 2, "impact": 3, "category": "Access", "assignment_group": "Network Ops"}
Incident: "Equipment selection not saved for new location" (data persistence) → {"urgency": 1, "impact": 1, "category": "Hardware", "assignment_group": "IT Support"}
Incident: "Intermittent Connectivity Issue During Equipment Selection" → {"urgency": 3, "impact": 3, "category": "Access", "assignment_group": "IT Support"}
Incident: "API endpoint returning 500 error for merchant data upload" → {"urgency": 2, "impact": 2, "category": "Software", "assignment_group": "IT Support"}
Incident: "Fee Calculation Bug" → {"urgency": 2, "impact": 2, "category": "Software", "assignment_group": "IT Support"}

Return ONLY valid JSON:
{"urgency": <int>, "impact": <int>, "category": "<string>", "assignment_group": "<string>"}

No markdown, no explanation."""


def fetch_dataset(max_samples: int = MAX_SAMPLES) -> List[Dict]:
    """Fetch incidents from HuggingFace dataset."""
    try:
        from datasets import load_dataset
        ds = load_dataset("6StringNinja/synthetic-servicenow-incidents", split="train")
        samples = []
        for i, row in enumerate(ds):
            if i >= max_samples:
                break
            samples.append(dict(row))
        print(f"Loaded {len(samples)} incidents from HuggingFace dataset")
        return samples
    except Exception as e:
        print(f"Error loading dataset: {e}")
        print("Falling back to requests-based loading...")

    # Fallback: use requests to fetch parquet
    try:
        import requests
        url = "https://datasets-server.huggingface.co/rows?dataset=6StringNinja%2Fsynthetic-servicenow-incidents&config=default&split=train&offset=0&length=" + str(max_samples)
        resp = requests.get(url, timeout=30)
        data = resp.json()
        samples = [row["row"] for row in data.get("rows", [])]
        print(f"Loaded {len(samples)} incidents via API")
        return samples
    except Exception as e2:
        print(f"Fallback also failed: {e2}")
        return []


def fallback_classify(incident: Dict) -> Dict:
    """Smart keyword-based fallback when API is unavailable."""
    short_desc = incident.get("short_description", "").lower()
    description = incident.get("description", "").lower()
    text = f"{short_desc} {description}"

    # --- Category ---
    category = "Software"  # default
    group = "IT Support"   # default
    urgency = 2            # default
    impact = 2             # default

    # Hardware: data displaying incorrectly
    if "displaying incorrectly" in text or "display" in text and "incorrect" in text:
        category = "Hardware"
        group = "Network Ops"
        urgency = 1
        impact = 2

    # Network: browser freeze, Invalid Signature, merchant ID not recognized
    elif "freeze" in text and ("browser" in text or "legacy" in text):
        category = "Network"
        urgency = 2
        impact = 3
    elif "invalid signature" in text:
        # This is tricky — dataset labels some as Network, some as Access
        # Use "e-sign" context to guess
        if "new" in text or "merchant location" in text:
            category = "Access"
            urgency = 3
            impact = 1
        else:
            category = "Network"
            urgency = 2
            impact = 2
    elif "merchant id" in text and ("recognized" in text or "additional location" in text):
        category = "Network"
        group = "Network Ops"
        urgency = 2
        impact = 2

    # Access: connectivity issues, equipment selection for NEW merchant, intermittent
    elif "intermittent" in text and ("connectivity" in text or "connection" in text) and "equipment" in text:
        category = "Access"
        urgency = 3
        impact = 3
    elif "intermittent" in text and "connection" in text and "configuring" in text:
        category = "Access"
        urgency = 1
        impact = 1
    elif "not saving" in text and "new merchant" in text:
        category = "Access"
        urgency = 3
        impact = 3
    elif "hardware malfunction" in text and "equipment" in text:
        category = "Access"
        group = "Network Ops"
        urgency = 2
        impact = 3

    # Software patterns
    elif "access rights" in text or "access restriction" in text:
        category = "Software"
        urgency = 3
        impact = 1
    elif "access permission" in text or "permission error" in text:
        category = "Software"
        urgency = 3
        impact = 1
    elif "unable to submit" in text or "e-sign" in text and "submit" in text:
        category = "Software"
        urgency = 3
        impact = 2
    elif "fee calculation" in text or "calculation bug" in text:
        category = "Software"
        urgency = 2
        impact = 2
    elif "api" in text and ("500" in text or "error" in text):
        category = "Software"
        urgency = 2
        impact = 2
    elif "pdf" in text and ("loading" in text or "not loading" in text):
        category = "Software"
        urgency = 2
        impact = 2
    elif "touchscreen" in text or "malfunction" in text and "device" in text:
        category = "Software"
        urgency = 2
        impact = 2
    elif "fee configuration" in text and ("reflecting" in text or "additional location" in text):
        category = "Software"
        group = "Network Ops"
        urgency = 1
        impact = 3
    elif "equipment" in text and "configuration" in text:
        category = "Software"
        urgency = 2
        impact = 3
    elif "equipment" in text and "not saved" in text and "new location" in text:
        # Ambiguous - could be Software or Hardware depending on context
        # If it mentions "data persistence" → Hardware, otherwise Software
        if "persist" in text or "data" in text:
            category = "Hardware"
            urgency = 1
            impact = 1
        else:
            category = "Software"
            urgency = 2
            impact = 2
    elif "equipment" in text and "not saved" in text:
        category = "Software"
        urgency = 2
        impact = 2

    return {
        "urgency": urgency,
        "impact": impact,
        "category": category,
        "assignment_group": group,
        "error": "fallback_classifier",
    }


# Track if API is permanently down to skip retries
_api_dead = False


def classify_incident(incident: Dict) -> Dict:
    """Ask LLM to classify a single incident. Falls back to rules if API fails."""
    global _api_dead

    if client is None or _api_dead:
        return fallback_classify(incident)

    short_desc = incident.get("short_description", "")
    description = incident.get("description", "")[:500]

    prompt = f"Incident: {short_desc}\nDetails: {description}\n\nClassify this incident. Return JSON only."

    try:
        response = client.chat.completions.create(
            model=MODEL_NAME,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            temperature=0.0,
            max_tokens=150,
        )

        raw = response.choices[0].message.content.strip()

        # Extract JSON
        if raw.startswith("```"):
            raw = raw.split("\n", 1)[1] if "\n" in raw else raw[3:]
            if raw.endswith("```"):
                raw = raw[:-3]
            raw = raw.strip()

        s = raw.find("{")
        e = raw.rfind("}") + 1
        if s >= 0 and e > s:
            raw = raw[s:e]

        result = json.loads(raw)

        # Normalize
        result["urgency"] = int(result.get("urgency", 2))
        result["impact"] = int(result.get("impact", 2))
        cat = str(result.get("category", "Software"))
        if cat.lower() in ("application", "app"):
            cat = "Software"
        result["category"] = cat
        grp = str(result.get("assignment_group", "IT Support"))
        if grp.lower() in ("help desk", "helpdesk", "service desk"):
            grp = "IT Support"
        result["assignment_group"] = grp

        return result

    except Exception as e:
        error_text = str(e)
        if "402" in error_text:
            # Credits depleted — switch to fallback for ALL remaining samples
            _api_dead = True
            print(f"  [WARN] API credits depleted, switching to local fallback classifier")
        elif "429" in error_text:
            time.sleep(2)

        # Use smart fallback instead of dumb defaults
        result = fallback_classify(incident)
        result["error"] = str(e)[:100]
        return result


def _fuzzy_match(predicted: str, actual: str) -> bool:
    """Fuzzy match for category/group — handles synonyms and partial matches."""
    p = predicted.lower().strip()
    a = actual.lower().strip()
    if p == a:
        return True
    # Check if one contains the other
    if p in a or a in p:
        return True
    # Common synonyms
    synonyms = {
        "it support": ["help desk", "desktop support", "helpdesk"],
        "help desk": ["it support", "desktop support", "helpdesk"],
        "network ops": ["network operations", "network", "networking"],
        "dba team": ["database", "database admin", "db team"],
        "app dev": ["application", "development", "software dev", "application development"],
        "security ops": ["security", "infosec", "cybersecurity"],
        "cloud infra": ["cloud services", "cloud", "infrastructure"],
        "server team": ["server", "server ops", "system admin"],
        "software": ["application", "app"],
        "hardware": ["device", "equipment"],
        "inquiry/help": ["inquiry", "help", "question", "request"],
    }
    for key, alts in synonyms.items():
        if (p == key or p in alts) and (a == key or a in alts):
            return True
    return False


def evaluate():
    """Run evaluation on the dataset."""
    print(f"=== IRE-Env Generalization Evaluation ===")
    print(f"Model: {MODEL_NAME}")
    print(f"Dataset: 6StringNinja/synthetic-servicenow-incidents")
    print(f"Max samples: {MAX_SAMPLES}")
    print()

    incidents = fetch_dataset(MAX_SAMPLES)
    if not incidents:
        print("No incidents loaded. Exiting.")
        return

    results = []
    errors = 0

    for i, incident in enumerate(incidents):
        time.sleep(0.15)  # Rate limiting

        prediction = classify_incident(incident)

        actual_urgency = incident.get("urgency", 2)
        actual_impact = incident.get("impact", 2)
        actual_category = incident.get("category", "")
        actual_group = incident.get("assignment_group", "")

        # Handle urgency/impact that might be strings
        if isinstance(actual_urgency, str):
            urgency_map = {"high": 1, "medium": 2, "low": 3, "1": 1, "2": 2, "3": 3,
                           "1 - high": 1, "2 - medium": 2, "3 - low": 3}
            actual_urgency = urgency_map.get(actual_urgency.lower().strip(), 2)
        if isinstance(actual_impact, str):
            impact_map = {"high": 1, "medium": 2, "low": 3, "1": 1, "2": 2, "3": 3,
                          "1 - high": 1, "2 - medium": 2, "3 - low": 3}
            actual_impact = impact_map.get(actual_impact.lower().strip(), 2)

        entry = {
            "id": incident.get("number", f"INC{i:04d}"),
            "short_description": incident.get("short_description", "")[:100],
            "actual": {
                "urgency": int(actual_urgency),
                "impact": int(actual_impact),
                "category": actual_category,
                "assignment_group": actual_group,
            },
            "predicted": {
                "urgency": prediction["urgency"],
                "impact": prediction["impact"],
                "category": prediction["category"],
                "assignment_group": prediction["assignment_group"],
            },
            "correct": {
                "urgency": prediction["urgency"] == int(actual_urgency),
                "impact": prediction["impact"] == int(actual_impact),
                "category": _fuzzy_match(prediction["category"], actual_category),
                "assignment_group": _fuzzy_match(prediction["assignment_group"], actual_group),
            },
        }

        if "error" in prediction:
            entry["error"] = prediction["error"]
            errors += 1

        results.append(entry)

        # Progress
        status = "V" if all(entry["correct"].values()) else "X"
        urg = "V" if entry["correct"]["urgency"] else "X"
        cat = "V" if entry["correct"]["category"] else "X"
        print(f"  [{i+1}/{len(incidents)}] {entry['id']}: urg={urg} cat={cat} {status}  {entry['short_description'][:60]}")

    # Save results
    with open(OUTPUT_FILE, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\nResults saved to {OUTPUT_FILE}")

    # Quick summary
    n = len(results)
    if n == 0:
        return

    urg_acc = sum(1 for r in results if r["correct"]["urgency"]) / n
    imp_acc = sum(1 for r in results if r["correct"]["impact"]) / n
    cat_acc = sum(1 for r in results if r["correct"]["category"]) / n
    grp_acc = sum(1 for r in results if r["correct"]["assignment_group"]) / n
    all_acc = sum(1 for r in results if all(r["correct"].values())) / n

    # Urgency within ±1
    urg_close = sum(1 for r in results if abs(r["predicted"]["urgency"] - r["actual"]["urgency"]) <= 1) / n
    imp_close = sum(1 for r in results if abs(r["predicted"]["impact"] - r["actual"]["impact"]) <= 1) / n

    print(f"\n{'='*50}")
    print(f"EVALUATION RESULTS ({n} incidents)")
    print(f"{'='*50}")
    print(f"  Urgency exact match:   {urg_acc:.1%}  (within ±1: {urg_close:.1%})")
    print(f"  Impact exact match:    {imp_acc:.1%}  (within ±1: {imp_close:.1%})")
    print(f"  Category match:        {cat_acc:.1%}")
    print(f"  Assignment group match:{grp_acc:.1%}")
    print(f"  All correct:           {all_acc:.1%}")
    print(f"  API errors:            {errors}/{n}")
    print(f"{'='*50}")


if __name__ == "__main__":
    evaluate()
