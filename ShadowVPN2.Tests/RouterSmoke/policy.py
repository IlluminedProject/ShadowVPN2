#!/usr/bin/env python3
import json
import sys

nodes = json.load(open(sys.argv[1], encoding="utf-8"))
by_name = {node["name"]: node for node in nodes if not node.get("isPending", False)}
exit_a_node = by_name["exit-a"]["nodeId"]
exit_b_node = by_name["exit-b"]["nodeId"]
mode = sys.argv[2]

exit_a = "11111111-1111-1111-1111-111111111111"
exit_b = "22222222-2222-2222-2222-222222222222"
live_exit = "66666666-6666-6666-6666-666666666666"
primary_id = "33333333-3333-3333-3333-333333333333"
backup_id = "44444444-4444-4444-4444-444444444444"

primary = {
    "id": primary_id,
    "name": "primary",
    "exitIds": [exit_a, exit_b],
    "probeUrl": "http://172.31.240.10:8081/probe/primary",
    "probeIntervalSeconds": 2,
    "probeTimeoutMilliseconds": 1000,
    "switchToleranceMilliseconds": 50,
}
backup = {
    "id": backup_id,
    "name": "backup",
    "exitIds": [exit_a, exit_b],
    "probeUrl": "http://172.31.240.10:8081/probe/backup",
    "probeIntervalSeconds": 2,
    "probeTimeoutMilliseconds": 1000,
    "switchToleranceMilliseconds": 50,
}

if mode == "disabled":
    route = {"kind": 0, "failureAction": 0}
else:
    route = {
        "kind": 3,
        "targetId": primary_id,
        "failureAction": {"block": 0, "local": 1, "backup": 2}.get(mode, 0),
    }
    if mode == "backup":
        route["backupGroupId"] = backup_id

router = {
    "enabled": mode != "disabled",
    "relayPort": 18080,
    "defaultProbeUrl": "http://172.31.240.10:8081/probe/primary",
    "exits": [
        {"id": exit_a, "name": "exit-a", "target": {"$type": "node", "nodeId": exit_a_node}},
        {"id": exit_b, "name": "exit-b", "target": {"$type": "node", "nodeId": exit_b_node}},
    ] + ([{"id": live_exit, "name": "live-exit-b", "target": {"$type": "node", "nodeId": exit_b_node}}]
         if mode == "live-exit" else []),
    "groups": [primary, backup],
    "rules": ([{
        "id": "55555555-5555-5555-5555-555555555555",
        "name": "live-tools-exit-b",
        "enabled": True,
        "domains": ["tools"],
        "route": {"kind": 2, "targetId": (live_exit if mode == "live-exit" else exit_b), "failureAction": 0},
    }] if mode in ("live", "live-exit") else []),
    "ruleSets": [],
    "defaultRoute": ({"kind": 3, "targetId": primary_id, "failureAction": 0} if mode in ("live", "live-exit") else route),
}
json.dump({"router": router}, sys.stdout, separators=(",", ":"))
