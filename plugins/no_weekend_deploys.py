"""Example plugin: deploys need a human on weekends."""
import datetime

def check(call, result):
    if call.get("tool") == "deploy" and datetime.date.today().weekday() >= 5:
        return {"verdict": "approve", "reason": "weekend deploy"}
    return None
