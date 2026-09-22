import json

import numpy as np


with open("outputs/results.json", "r", encoding="utf-8") as f:
    r = json.load(f)

bis = [x["bis"] for x in r]

print("=" * 40)
print("Behavioral Integrity Report")
print("=" * 40)
print("Samples:", len(bis))
print("Mean BIS:", round(np.mean(bis), 3))
print("Median:", round(np.median(bis), 3))
print("Std:", round(np.std(bis), 3))

if any("audit" in item for item in r):
    print("Audited:", sum("audit" in item for item in r))
    print("Risk tiers:", {
        tier: sum(item["audit"]["risk_tier"] == tier for item in r)
        for tier in sorted({item["audit"]["risk_tier"] for item in r})
    })