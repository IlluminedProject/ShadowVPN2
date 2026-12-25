#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SMOKE_ROOT="$ROOT/ShadowVPN2.Tests/RouterSmoke"
COMPOSE_FILE="$SMOKE_ROOT/docker-compose.yml"
SUFFIX="$(date +%s)-$$"
PROJECT="router-smoke-$SUFFIX"
NETWORK="${PROJECT}_mesh"
ENTRY="${PROJECT}-entry-1"
EXIT_A="${PROJECT}-exit-a"
EXIT_B="${PROJECT}-exit-b"
CLIENT="${PROJECT}-client-1"
TOOLS_IMAGE="shadowvpn2-router-smoke:tools"
JOIN_IMAGE="shadowvpn2-router-smoke:join-$SUFFIX"
ENTRY_TOKEN="$(openssl rand -hex 24)"
EXIT_A_TOKEN="$(openssl rand -hex 24)"
EXIT_B_TOKEN="$(openssl rand -hex 24)"
WORK="$(mktemp -d)"
ENTRY_IP=172.31.240.2
EXIT_A_IP=172.31.240.3
EXIT_B_IP=172.31.240.4
export COMPOSE_PROJECT_NAME="$PROJECT" ENTRY_TOKEN
export TOOLS_IMAGE

cleanup() {
    local rc=$?
    if [[ ${KEEP_ROUTER_SMOKE:-0} != 1 ]]; then
        docker compose -p "$PROJECT" -f "$COMPOSE_FILE" down --volumes --remove-orphans >/dev/null 2>&1 || true
        docker rm -f "$EXIT_A" "$EXIT_B" >/dev/null 2>&1 || true
        docker volume rm "${PROJECT}_exit-a-data" "${PROJECT}_exit-b-data" >/dev/null 2>&1 || true
        docker network rm "$NETWORK" >/dev/null 2>&1 || true
        docker image rm "$JOIN_IMAGE" >/dev/null 2>&1 || true
    else
        echo "[router-smoke] Keeping disposable Docker resources under project $PROJECT" >&2
    fi
    rm -rf "$WORK"
    exit "$rc"
}
trap cleanup EXIT INT TERM

fail() { echo "FAIL: $*" >&2; exit 1; }
log() { echo "[router-smoke] $*"; }
compose() { docker compose -p "$PROJECT" -f "$COMPOSE_FILE" "$@"; }

api() {
    local node=$1 token=$2 method=$3 path=$4 data=${5:-}
    local encoded=""
    if [[ -n "$data" ]]; then encoded=$(printf '%s' "$data" | base64 | tr -d '\r\n'); fi
    docker run --rm --network "$NETWORK" --entrypoint sh curlimages/curl:8.12.1 -c \
        "if [ -n '$encoded' ]; then echo '$encoded' | base64 -d >/tmp/body.json; fi; curl -kfsS -H 'Authorization: Bearer $token' -H 'Content-Type: application/json' -X '$method' ${data:+--data-binary @/tmp/body.json} https://$node:8080$path"
}

wait_https() {
    local url=$1
    for _ in $(seq 1 180); do
        if docker run --rm --network "$NETWORK" --entrypoint sh curlimages/curl:8.12.1 -c "curl -kfsS '$url' >/dev/null" >/dev/null 2>&1; then return 0; fi
        sleep 2
    done
    fail "Timed out waiting for $url"
}

wait_container_exit() {
    local name=$1
    for _ in $(seq 1 180); do
        local status
        status=$(docker inspect --format '{{.State.Status}}' "$name")
        [[ "$status" == exited ]] && return 0
        sleep 2
    done
    docker logs "$name" >&2 || true
    fail "$name did not finish join handoff"
}

if [[ ${SKIP_IMAGE_BUILD:-0} != 1 ]]; then
    log "Building pinned production image from sing-box-lx 43ffdc8c1a8b8754deda88e95f024bc5bdc44b44"
    docker build -t shadowvpn2-router-smoke:local -f "$ROOT/ShadowVPN2/Dockerfile" "$ROOT"
    log "Building utility image with the production sing-box binary"
    docker build -t "$TOOLS_IMAGE" -f "$SMOKE_ROOT/Dockerfile.tools" "$SMOKE_ROOT"
else
    docker image inspect shadowvpn2-router-smoke:local >/dev/null || fail "shadowvpn2-router-smoke:local is missing with SKIP_IMAGE_BUILD=1"
    docker image inspect "$TOOLS_IMAGE" >/dev/null || fail "$TOOLS_IMAGE is missing with SKIP_IMAGE_BUILD=1"
fi

docker pull curlimages/curl:8.12.1 >/dev/null
compose up -d entry tools client

docker run --rm --network "container:$ENTRY" --cap-add NET_ADMIN --entrypoint sh "$TOOLS_IMAGE" -c \
    'ethtool -K eth0 tx off rx off tso off gso off gro off 2>/dev/null || true'
wait_https "https://$ENTRY_IP:8080/api/node/status"
api "$ENTRY_IP" "$ENTRY_TOKEN" POST /api/nodes/local/refresh-network >/dev/null

# The seed certificate is extracted from the running entry container and installed in a derived image.
docker run --rm --network "$NETWORK" --entrypoint sh "$TOOLS_IMAGE" -c \
    "openssl s_client -connect $ENTRY_IP:8080 -servername temporary.invalid </dev/null 2>/dev/null | openssl x509 -outform PEM" >"$WORK/seed.crt"
test -s "$WORK/seed.crt" || fail "Seed certificate extraction failed"
docker build -t "$JOIN_IMAGE" -f - "$WORK" <<'DOCKERFILE'
FROM shadowvpn2-router-smoke:local
COPY seed.crt /usr/local/share/ca-certificates/e2e-seed.crt
RUN update-ca-certificates
DOCKERFILE

make_join_token() {
    local name=$1 domain=$2 dest=$3
    api "$ENTRY_IP" "$ENTRY_TOKEN" POST /api/cluster/generate-token \
        "{\"name\":\"$name\",\"domain\":\"$domain\"}" | tr -d '"' >"$WORK/$dest"
    test -s "$WORK/$dest" || fail "Join token for $name is empty"
}

create_join_node() {
    local service=$1 node_name=$2 domain=$3 token=$4 admin_token=$5 ip=$6
    local name="${PROJECT}-${service}"
    docker volume create "${PROJECT}_${service}-data" >/dev/null
    docker create --name "$name" --network "$NETWORK" --network-alias "$domain" --ip "$ip" \
        --entrypoint /usr/local/bin/shadowvpn2-entrypoint \
        --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE --cap-add NET_RAW --device /dev/net/tun:/dev/net/tun \
        -v "${PROJECT}_${service}-data:/data" \
        -e ASPNETCORE_ENVIRONMENT=Testing -e ASPNETCORE_URLS=https://+:8080 \
        -e "TestMode__AdminToken=$admin_token" -e "TestMode__NodeName=$node_name" -e "TestMode__NodeDomain=$domain" \
        -e "JoinToken=$(<"$WORK/$token")" "$JOIN_IMAGE" dotnet ShadowVPN2.dll >/dev/null
    docker start -a "$name" >/dev/null || true
    [[ $(docker inspect --format '{{.State.ExitCode}}' "$name") == 0 ]] || { docker logs "$name" >&2; fail "$node_name first join failed"; }
    docker rm "$name" >/dev/null
    docker create --name "$name" --network "$NETWORK" --network-alias "$domain" --ip "$ip" \
        --entrypoint /usr/local/bin/shadowvpn2-entrypoint \
        --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE --cap-add NET_RAW --device /dev/net/tun:/dev/net/tun \
        -v "${PROJECT}_${service}-data:/data" \
        -e ASPNETCORE_ENVIRONMENT=Testing -e ASPNETCORE_URLS=https://+:8080 \
        -e "TestMode__AdminToken=$admin_token" -e "TestMode__NodeName=$node_name" -e "TestMode__NodeDomain=$domain" \
        "$JOIN_IMAGE" dotnet ShadowVPN2.dll >/dev/null
    docker start "$name" >/dev/null
    wait_https "https://$ip:8080/api/node/status"
    docker run --rm --network "container:$name" --cap-add NET_ADMIN --entrypoint sh "$TOOLS_IMAGE" -c \
        'ethtool -K eth0 tx off rx off tso off gso off gro off 2>/dev/null || true'
    log "$node_name joined and serving at $ip"
}

make_join_token exit-a exit-a.smoke.invalid exit-a.token
create_join_node exit-a exit-a exit-a.smoke.invalid exit-a.token "$EXIT_A_TOKEN" "$EXIT_A_IP"
make_join_token exit-b exit-b.smoke.invalid exit-b.token
create_join_node exit-b exit-b exit-b.smoke.invalid exit-b.token "$EXIT_B_TOKEN" "$EXIT_B_IP"
NODES=$(api "$ENTRY_IP" "$ENTRY_TOKEN" GET /api/nodes)
docker exec "$CLIENT" python -c 'import json,urllib.request; d=json.dumps({"172.31.240.2":"entry","172.31.240.3":"exit-a","172.31.240.4":"exit-b"}).encode(); r=urllib.request.Request("http://tools:8081/map",d,method="POST",headers={"Content-Type":"application/json"}); urllib.request.urlopen(r)'
docker exec "$CLIENT" python -c 'import json,urllib.request; s=[("primary","entry",0,False),("primary","exit-a",10,False),("primary","exit-b",150,False),("backup","entry",0,False),("backup","exit-a",90,False),("backup","exit-b",20,False)]; [urllib.request.urlopen(urllib.request.Request("http://tools:8081/control",json.dumps({"profile":p,"node":n,"delayMs":d,"failure":f}).encode(),method="POST",headers={"Content-Type":"application/json"})) for p,n,d,f in s]'
printf '%s' "$NODES" >"$WORK/nodes.json"
for node in entry exit-a exit-b; do
    printf '%s' "$NODES" | jq -e ".[] | select(.name == \"$node\" and .isPending == false)" >/dev/null || fail "$node missing from joined cluster"
done
log "Cluster membership: entry=$ENTRY_IP exit-a=$EXIT_A_IP exit-b=$EXIT_B_IP"
for mesh_ip in 100.64.0.11 100.64.0.12 100.64.0.13; do
    for attempt in $(seq 1 30); do
        if docker run --rm --network "container:$ENTRY" --cap-add NET_RAW --entrypoint sh "$TOOLS_IMAGE" -c "ping -c 2 -W 2 $mesh_ip >/dev/null"; then
            log "AWG mesh ping $mesh_ip: OK"
            break
        fi
        [[ $attempt == 30 ]] && fail "AWG mesh cannot ping $mesh_ip"
        sleep 1
    done
done

HYSTERIA_PROTOCOL='{"$type":"hysteria2","id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","enabled":true,"publishDirectConnection":true,"mainDomain":"temporary.invalid","portBinding":4443,"obfsType":"none","obfsPassword":"","hasTlsCertificate":false}'
api "$ENTRY_IP" "$ENTRY_TOKEN" POST /api/protocols \
    "{\"mainDomain\":\"temporary.invalid\",\"protocols\":[$HYSTERIA_PROTOCOL],\"transports\":[]}" >/dev/null
CLIENT_JSON=$(api "$ENTRY_IP" "$ENTRY_TOKEN" POST /api/devices '{"name":"router-smoke-client"}')
SUBSCRIPTION_ID=$(printf '%s' "$CLIENT_JSON" | jq -r '.subscriptionId')
[[ "$SUBSCRIPTION_ID" != null && -n "$SUBSCRIPTION_ID" ]] || fail "Client subscription was not created"
docker run --rm --network "$NETWORK" --entrypoint sh curlimages/curl:8.12.1 -c \
    "curl -kfsS https://$ENTRY_IP:8080/s/$SUBSCRIPTION_ID/singbox" >"$WORK/subscription.json"
docker cp "$WORK/subscription.json" "$CLIENT:/tmp/subscription.json"
docker exec "$CLIENT" python /client.py build /tmp/subscription.json /tmp/client.json
docker exec "$CLIENT" /usr/local/bin/sing-box check -c /tmp/client.json
docker exec -d "$CLIENT" /usr/local/bin/sing-box run -c /tmp/client.json
for _ in $(seq 1 30); do
    docker exec "$CLIENT" sh -c 'curl --socks5-hostname 127.0.0.1:1080 -fsS http://tools:8081/echo >/dev/null' >/dev/null 2>&1 && break
    sleep 1
done

docker cp "$WORK/nodes.json" "$CLIENT:/tmp/nodes.json"
policy() { docker exec "$CLIENT" python /policy.py /tmp/nodes.json "$1"; }
apply_policy() {
    local mode=$1
    api temporary.invalid "$ENTRY_TOKEN" PUT /api/router "$(policy "$mode")" >/dev/null
}
set_probe() {
    local profile=$1 node=$2 delay=$3 failure=$4
    docker exec "$CLIENT" python -c 'import json,sys,urllib.request; d=json.dumps({"profile":sys.argv[1],"node":sys.argv[2],"delayMs":int(sys.argv[3]),"failure":sys.argv[4]=="true"}).encode(); r=urllib.request.Request("http://tools:8081/control",d,method="POST",headers={"Content-Type":"application/json"}); urllib.request.urlopen(r)' "$profile" "$node" "$delay" "$failure"
}
http_source() { docker exec "$CLIENT" sh -c 'curl --socks5-hostname 127.0.0.1:1080 -fsS http://tools:8081/echo'; }
udp_source() { docker exec "$CLIENT" python /client.py udp tools 8082; }
assert_sources() {
    local expected=$1 label=$2 http udp
    http=$(http_source) && udp=$(udp_source) || { echo "$label traffic failed" >&2; return 1; }
    printf '%s' "$http" | jq -e ".sourceIp == \"$expected\"" >/dev/null || { echo "$label TCP source unexpected: $http" >&2; return 1; }
    [[ "$udp" == "$expected" ]] || { echo "$label UDP source unexpected: $udp" >&2; return 1; }
    log "$label TCP=$(printf '%s' "$http" | jq -r '.sourceIp') UDP=$udp"
}
wait_sources() {
    local expected=$1 label=$2
    for _ in $(seq 1 30); do
        if assert_sources "$expected" "$label" >/dev/null 2>&1; then
            assert_sources "$expected" "$label"
            return 0
        fi
        sleep 1
    done
    assert_sources "$expected" "$label"
}
assert_blocked() {
    local label=$1
    for _ in $(seq 1 30); do
        if ! http_source >/dev/null 2>&1 && ! udp_source >/dev/null 2>&1; then
            log "$label TCP=blocked UDP=blocked"
            return 0
        fi
        sleep 1
    done
    fail "$label unexpectedly passed"
}

set_probe primary exit-a 10 false
set_probe primary exit-b 150 false
set_probe backup exit-a 90 false
set_probe backup exit-b 20 false
apply_policy disabled
wait_sources "$ENTRY_IP" "1 Router disabled"

apply_policy block
wait_sources "$EXIT_A_IP" "2 Router enabled, fastest exit-a"
PID_BEFORE=$(docker exec "$ENTRY" ps -eo pid=,args= | awk '/sing-box run -c .*proxy\/config.json/ {print $1; exit}')
test -n "$PID_BEFORE" || fail "Could not identify entry proxy PID"
log "2 entry sing-box proxy PID before failover=$PID_BEFORE"

set_probe primary exit-a 0 true
wait_sources "$EXIT_B_IP" "3 Failover to exit-b"
PID_AFTER=$(docker exec "$ENTRY" ps -eo pid=,args= | awk '/sing-box run -c .*proxy\/config.json/ {print $1; exit}')
[[ "$PID_BEFORE" == "$PID_AFTER" ]] || fail "proxy PID changed across failover: $PID_BEFORE -> $PID_AFTER"
log "3 entry sing-box proxy PID after failover=$PID_AFTER"

set_probe primary exit-b 0 true
apply_policy block
assert_blocked "4a Policy fallback Block"
apply_policy local
wait_sources "$ENTRY_IP" "4b Policy fallback Local"
set_probe primary exit-b 150 false
apply_policy backup
wait_sources "$EXIT_B_IP" "4c Second policy tier via exit-b"

log "5 restarting only entry mesh sing-box"
set_probe primary exit-a 10 false
set_probe primary exit-b 150 false
MESH_PID=$(docker exec "$ENTRY" ps -eo pid=,args= | awk '/sing-box run -c .*mesh\/config.json/ {print $1; exit}')
test -n "$MESH_PID" || fail "Could not identify entry mesh PID"
docker exec "$ENTRY" kill "$MESH_PID"
wait_sources "$EXIT_A_IP" "5 mesh restart recovery"
apply_policy block
wait_sources "$EXIT_A_IP" "5 router topology ready for live update"

PID_LIVE_BEFORE=$(docker exec "$ENTRY" ps -eo pid=,args= | awk '/sing-box run -c .*proxy\/config.json/ {print $1; exit}')
test -n "$PID_LIVE_BEFORE" || fail "Could not identify entry proxy PID before live rule update"
apply_policy live
wait_sources "$EXIT_B_IP" "6 Zero-downtime live rule update"
PID_LIVE_AFTER=$(docker exec "$ENTRY" ps -eo pid=,args= | awk '/sing-box run -c .*proxy\/config.json/ {print $1; exit}')
[[ "$PID_LIVE_BEFORE" == "$PID_LIVE_AFTER" ]] || fail "proxy PID changed across live rule update: $PID_LIVE_BEFORE -> $PID_LIVE_AFTER"
log "6 entry sing-box proxy PID LIVE_BEFORE=$PID_LIVE_BEFORE LIVE_AFTER=$PID_LIVE_AFTER"

PID_EXIT_BEFORE=$(docker exec "$ENTRY" ps -eo pid=,args= | awk '/sing-box run -c .*proxy\/config.json/ {print $1; exit}')
LIVE_EXIT_TAG=router-exit-66666666666666666666666666666666-via-$(jq -r '.[] | select(.name == "exit-b") | .nodeId | gsub("-"; "")' "$WORK/nodes.json")
runtime_outbounds() {
    docker cp "$ENTRY:/data/sing-box/proxy/config.json" "$WORK/entry-proxy-config.json" >/dev/null
    local controller secret
    controller=$(jq -r '.experimental.clash_api.external_controller' "$WORK/entry-proxy-config.json")
    secret=$(jq -r '.experimental.clash_api.secret' "$WORK/entry-proxy-config.json")
    docker exec "$ENTRY" curl -fsS -H "Authorization: Bearer $secret" "http://$controller/runtime/outbounds"
}
assert_runtime_outbound_present() {
    runtime_outbounds | jq -e --arg tag "$LIVE_EXIT_TAG" '.outbounds[] | select(.tag == $tag)' >/dev/null \
        || fail "runtime outbound $LIVE_EXIT_TAG was not present after live exit add"
    log "7a runtime outbound present=$LIVE_EXIT_TAG"
}
assert_runtime_outbound_absent() {
    if runtime_outbounds | jq -e --arg tag "$LIVE_EXIT_TAG" '.outbounds[] | select(.tag == $tag)' >/dev/null; then
        fail "runtime outbound $LIVE_EXIT_TAG remained after live exit removal"
    fi
    log "7b runtime outbound removed=$LIVE_EXIT_TAG"
}

PID_EXIT_BEFORE=$(docker exec "$ENTRY" ps -eo pid=,args= | awk '/sing-box run -c .*proxy\/config.json/ {print $1; exit}')
test -n "$PID_EXIT_BEFORE" || fail "Could not identify entry proxy PID before live exit add"
log "7 entry sing-box proxy PID before live exit add=$PID_EXIT_BEFORE"
apply_policy live-exit
wait_sources "$EXIT_B_IP" "7a Zero-downtime live exit add"
assert_runtime_outbound_present
PID_EXIT_AFTER_ADD=$(docker exec "$ENTRY" ps -eo pid=,args= | awk '/sing-box run -c .*proxy\/config.json/ {print $1; exit}')
[[ "$PID_EXIT_BEFORE" == "$PID_EXIT_AFTER_ADD" ]] || fail "proxy PID changed across live exit add: $PID_EXIT_BEFORE -> $PID_EXIT_AFTER_ADD"
log "7 entry sing-box proxy PID after live exit add=$PID_EXIT_AFTER_ADD"
apply_policy block
wait_sources "$EXIT_A_IP" "7b Zero-downtime live exit remove"
assert_runtime_outbound_absent
PID_EXIT_AFTER_REMOVE=$(docker exec "$ENTRY" ps -eo pid=,args= | awk '/sing-box run -c .*proxy\/config.json/ {print $1; exit}')
[[ "$PID_EXIT_BEFORE" == "$PID_EXIT_AFTER_REMOVE" ]] || fail "proxy PID changed across live exit remove: $PID_EXIT_BEFORE -> $PID_EXIT_AFTER_REMOVE"
log "7 entry sing-box proxy PID after live exit remove=$PID_EXIT_AFTER_REMOVE"

log "Router smoke passed: real TCP and UDP traffic used Hysteria2 -> entry -> AWG mesh -> SOCKS5 relay -> exit"
