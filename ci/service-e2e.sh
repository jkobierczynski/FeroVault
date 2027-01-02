#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Jurgen Kobierczynski
#
# Step 1h end to end: install the server as a real service (systemd,
# launchd or the Windows service manager), check that the admin API
# answers, stop the proxy through the API and check that the API stays up,
# start it again, stop and start the service, and uninstall it.
#
# CI runs the system service (needs sudo on Linux and macOS, an
# administrator on Windows). FEROVAULT_SERVICE_SCOPE=user runs a user
# service instead (Linux and macOS, no sudo), with its config and data in
# a temporary folder; its unit or launch agent is removed at the end.

set -euo pipefail

scope=${FEROVAULT_SERVICE_SCOPE:-system}
api_port=18737
proxy_port=18080
api="http://127.0.0.1:$api_port/api/v1"
os=$(uname -s)
case "$os" in
  Linux) kind=linux ;;
  Darwin) kind=macos ;;
  MINGW* | MSYS* | CYGWIN*) kind=windows ;;
  *) echo "::error title=service e2e::unknown system $os"; exit 1 ;;
esac

if [ "$kind" = windows ]; then
  src=target/debug/ferovault-server.exe
else
  src=target/debug/ferovault-server
fi
[ -x "$src" ] || cargo build --locked -p ferovault-server
uflag=""
[ "$scope" = user ] && uflag=--user

log=$(mktemp)
server_log=/dev/null
fail() {
  local msg="$1"
  {
    echo "$msg"
    echo "--- server log"
    case "$kind/$scope" in
      linux/system) sudo journalctl -u ferovault --no-pager -n 60 || true ;;
      linux/user) journalctl --user -u ferovault --no-pager -n 60 || true ;;
      *) cat "$server_log" 2>/dev/null | tail -n 60 || true ;;
    esac
    echo "--- script"
    tail -n 40 "$log" || true
  } > "$log.msg" 2>&1
  echo "::error title=service e2e ($kind, $scope)::$(sed 's/%/%25/g' "$log.msg" | awk '{printf "%s%%0A", $0}')"
  exit 1
}
trap 'fail "failed at line $LINENO: $BASH_COMMAND"' ERR
exec > >(tee "$log") 2>&1

# bash 3.2 (macOS) has no empty arrays under set -u, so no "${as[@]}".
run_as() {
  if [ "$scope" = system ] && [ "$kind" != windows ]; then sudo "$@"; else "$@"; fi
}
svc() { run_as "$exe" service "$@" $uflag; }
tmp=$(mktemp -d)
case "$kind/$scope" in
  linux/system)
    exe=/usr/local/bin/ferovault-server
    sudo install -m 755 "$src" "$exe"
    config=/etc/ferovault/ferovault.toml
    data=/var/lib/ferovault
    server_log=/dev/null
    ;;
  macos/system)
    exe=/usr/local/bin/ferovault-server
    sudo mkdir -p /usr/local/bin
    sudo install -m 755 "$src" "$exe"
    config="/Library/Application Support/FeroVault/ferovault.toml"
    data="/Library/Application Support/FeroVault/data"
    server_log="$data/server.log"
    ;;
  windows/system)
    exe=$(pwd)/$src
    # Git Bash keeps Windows' spelling of the name.
    pd=$(cygpath -u "${PROGRAMDATA:-${ProgramData:-C:\\ProgramData}}")
    config="$pd/FeroVault/ferovault.toml"
    data="$pd/FeroVault/data"
    server_log="$data/server.log"
    ;;
  */user)
    exe=$(pwd)/$src
    config="$tmp/ferovault.toml"
    data="$tmp/data"
    server_log="$data/server.log"
    ;;
esac

cleanup() {
  svc uninstall >/dev/null 2>&1 || true
  case "$kind/$scope" in
    linux/system) sudo rm -rf /etc/ferovault /var/lib/ferovault /var/lib/ferovault-secret \
      /var/lib/private/ferovault /var/lib/private/ferovault-secret "$exe" ;;
    macos/system) sudo rm -rf "/Library/Application Support/FeroVault" "$exe" ;;
    windows/system) rm -rf "$pd/FeroVault" || true ;;
  esac
  rm -rf "$tmp"
}
trap cleanup EXIT

if [ "$kind/$scope" = linux/user ] && [ -e "$HOME/.config/systemd/user/ferovault.service" ]; then
  echo "a user service named ferovault exists already; not touching it"; exit 1
fi

# The default config for the scope, on the test ports; a user scope keeps
# everything in the temporary folder.
"$exe" config default $uflag > "$tmp/cfg"
sed -i.bak -e "s/127.0.0.1:8080/127.0.0.1:$proxy_port/" -e "s/127.0.0.1:8737/127.0.0.1:$api_port/" "$tmp/cfg"
if [ "$scope" = user ]; then
  cat > "$tmp/cfg" <<EOF
data_dir = "$tmp/data"
ca_secret = "$tmp/secret/ca.secret"

[proxy]
listen = "127.0.0.1:$proxy_port"

[api]
listen = "127.0.0.1:$api_port"
EOF
fi
grep -q "$api_port" "$tmp/cfg"
run_as mkdir -p "$(dirname "$config")"
run_as cp "$tmp/cfg" "$config"
cat "$config"

cfg_arg=$config
[ "$kind" = windows ] && cfg_arg=$(cygpath -w "$config")

echo "== install"
run_as "$exe" service install $uflag --config "$cfg_arg"

token=""
wait_api() {
  for _ in $(seq 1 120); do
    if [ -z "$token" ]; then
      token=$(run_as cat "$data/admin.token" 2>/dev/null | tr -d '\r\n' || true)
    fi
    if [ -n "$token" ] && curl -sf -o /dev/null -H "Authorization: Bearer $token" "$api/status"; then
      return 0
    fi
    sleep 0.5
  done
  fail "the admin API did not come up"
}
call() { curl -sf -X "$1" -H "Authorization: Bearer $token" "$api$2"; }
# 0: something listens on the proxy port; 7: connection refused.
proxy_up() {
  local rc=0
  curl -s -o /dev/null --max-time 5 "http://127.0.0.1:$proxy_port/" || rc=$?
  [ "$rc" != 7 ]
}
api_down() {
  for _ in $(seq 1 60); do
    local rc=0
    curl -s -o /dev/null --max-time 5 "$api/status" || rc=$?
    [ "$rc" = 7 ] && return 0
    sleep 0.5
  done
  fail "the admin API still answers"
}

wait_api
call GET /status | tee "$tmp/s"; echo
grep -q '"running":true' "$tmp/s" || fail "the proxy did not start with the service"
proxy_up || fail "nothing listens on the proxy port"
[ "$(svc status | tr -d '\r')" = running ]
if [ "$kind/$scope" = linux/system ]; then
  user=$(ps -o user= -C ferovault-server | head -n 1 | tr -d ' ')
  echo "runs as $user"
  [ -n "$user" ] && [ "$user" != root ] || fail "the system service runs as '$user'"
fi

echo "== proxy stop; the API stays up"
call POST /proxy/stop | tee "$tmp/s"; echo
grep -q '"running":false' "$tmp/s"
if proxy_up; then fail "the proxy port still accepts after stop"; fi
for _ in 1 2 3; do
  call GET /status | grep -q '"running":false'
done

echo "== proxy start"
call POST /proxy/start | grep -q '"running":true'
proxy_up || fail "the proxy did not start again"

echo "== service stop and start"
svc stop
api_down
[ "$(svc status | tr -d '\r')" = stopped ]
svc start
wait_api
call GET /status | grep -q '"running":true'

echo "== uninstall"
svc uninstall
api_down
[ "$(svc status | tr -d '\r')" = "not installed" ]
echo "service e2e ($kind, $scope): ok"
