#!/usr/bin/env python3
import json
import sys

nodes = json.load(open(sys.argv[1], encoding="utf-8"))
by_name = {node["name"]: node for node in nodes if not node.get("isPending", False)}
exit_a_node = by_name["exit-a"]["nodeId"]
exit_b_node = by_name["exit-b"]["nodeId"]
mode = sys.argv[2]

live_exit = "66666666-6666-6666-6666-666666666666"
primary_id = "33333333-3333-3333-3333-333333333333"
primary = {
    "id": primary_id,
    "name": "primary",
    "tiers": [{"include": [f"node:{exit_a_node}", f"node:{exit_b_node}"]}],
    "fallback": int(mode == "local"),
    "probeUrlOverride": "http://172.31.240.10:8081/probe/primary",
    "probeIntervalSeconds": 2,
    "probeTimeoutMs": 1000,
    "switchToleranceMs": 50,
}
if mode == "backup":
    # Second priority tier uses a different egress, with the same policy-wide probe URL.
    primary["tiers"] = [{"include": [f"node:{exit_a_node}"]}, {"include": [f"node:{exit_b_node}"]}]

router = {
    "enabled": mode != "disabled",
    "relayPort": 18080,
    "defaultProbeUrl": "http://172.31.240.10:8081/probe/primary",
    "exits": ([{
        "id": live_exit, "name": "live-exit-b", "tags": ["live"],
        "target": {"$type": "local-direct", "nodeScope": 1, "nodeIds": [exit_b_node]},
    }] if mode == "live-exit" else []),
    "policies": [primary],
    "rules": ([{
        "id": "55555555-5555-5555-5555-555555555555",
        "name": "live-tools-exit-b",
        "enabled": True,
        "targetsText": "tools",
        "route": {"kind": 3, "targetSelector": "#live" if mode == "live-exit" else f"node:{exit_b_node}"},
    }] if mode in ("live", "live-exit") else []),
    "ruleSetSources": [],
    "defaultRoute": {"kind": 0} if mode == "disabled" else {"kind": 2, "targetId": primary_id},
}
json.dump({"router": router}, sys.stdout, separators=(",", ":"))
