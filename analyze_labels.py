import json
data = json.load(open('evaluate_results.json'))
for d in data:
    sid = d["id"]
    a = d["actual"]
    p = d["predicted"]
    desc = d["short_description"][:60]
    print(f"{sid}: urg={a['urgency']} imp={a['impact']} cat={a['category']:20s} grp={a['assignment_group']:15s} | pcat={p['category']:20s} pgrp={p['assignment_group']:15s} | {desc}")
