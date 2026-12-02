#!/usr/bin/env bash
# jp-auth: JotunheimPress sign-in, as a container on ai-net (docs/plan-auth-server.md, D-9).
# Clients reach http://jp-auth:8080. No host port unless --publish asks for one (127.0.0.1 only).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="localhost/jp-auth:latest"
CONTAINER="jp-auth"
NETWORK="ai-net"
PUBLISH=""
REBUILD=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --rebuild|-r) REBUILD=1; shift ;;
    --publish|-p)
      [[ "${2:-}" =~ ^[0-9]+$ ]] || { echo "--publish needs a port number"; exit 1; }
      PUBLISH="$2"; shift 2 ;;
    --help|-h)
      echo "Usage: $0 [--rebuild] [--publish PORT]"
      echo "  --rebuild       Build the image again"
      echo "  --publish PORT  Also answer on 127.0.0.1:PORT on this machine (development)"
      echo "Then, once:  podman exec -it $CONTAINER python -m bifrost.auth.server create-admin NAME"
      exit 0 ;;
    *) echo "Unknown flag: $1"; exit 1 ;;
  esac
done

DB_ENV="${AI_ECOSYSTEM:-$SCRIPT_DIR/..}/postgres/clients/jp_auth.env"
if [[ ! -f "$DB_ENV" ]]; then
  echo "jp-auth needs its database login ($DB_ENV). Run:"
  echo "    stack install postgres && stack db add jp_auth --in jotunheim"
  exit 1
fi
if ! podman network exists "$NETWORK"; then
  echo "The $NETWORK network is missing: start the AI Ecosystem stack first."
  exit 1
fi

if [[ "$REBUILD" -eq 1 ]] || ! podman image exists "$IMAGE"; then
  echo "==> Building image $IMAGE …"
  podman build --format docker --platform linux/amd64 -t "$IMAGE" -f "$SCRIPT_DIR/Containerfile" "$SCRIPT_DIR"
fi

mkdir -p "$SCRIPT_DIR/data"
chmod 700 "$SCRIPT_DIR/data"

if podman container exists "$CONTAINER"; then
  podman rm -f "$CONTAINER" >/dev/null
fi

PORTS=()
[[ -n "$PUBLISH" ]] && PORTS=(-p "127.0.0.1:$PUBLISH:8080")

podman run -d --name "$CONTAINER" --network "$NETWORK" "${PORTS[@]}" \
  -v "$SCRIPT_DIR/data:/data:Z" \
  -v "$DB_ENV:/run/jp-auth/jp_auth.env:ro,z" \
  --restart unless-stopped \
  "$IMAGE" >/dev/null

echo "==> $CONTAINER is starting on $NETWORK (http://$CONTAINER:8080)${PUBLISH:+, and http://127.0.0.1:$PUBLISH}"
echo "    logs: podman logs -f $CONTAINER"
