#!/usr/bin/env bash
# Deploy Still Valid to three Sprites. Demo and recipient gateway are
# public with no Box access. Worker stays private, is the only Sprite on
# the Box connector policy, and exposes retrieval internally by grant.
set -euo pipefail
cd "$(dirname "$0")"
BIN="${SPRITE_BIN:-$HOME/workspace/goals/menang-fly-io-hack-mas-2026/hidden_files/tools/bin/sprite}"
ORG="andi-pangeran-maulana"
TAR="$(mktemp /tmp/still-valid-XXXXXX.tar.gz)"
printf '{"commit": "%s"}\n' "$(git rev-parse HEAD)" > release.json
tar --exclude='__pycache__' --exclude='*.db' --exclude='docs/qa' -czf "$TAR" \
  release.json app.py core.py box_client.py evidence.py attestation.py tick.py gateway.py retrieve_service.py requirements.txt requirements.lock static tests README.md ARCHITECTURE.md DESIGN.md docs/THREAT_MODEL.md docs/evidence
echo "bundle: $(du -h "$TAR" | cut -f1)"

deploy() {
  local sprite="$1" mode="$2"
  local extra_env=""
  if [ "$mode" = "worker" ]; then
    # Worker-only secrets, passed through only when set in the caller env.
    # Values are hashes or keys for synthetic data; never commit them.
    [ -n "${STILL_VALID_PHRASE_SHA256:-}" ] && extra_env="$extra_env,STILL_VALID_PHRASE_SHA256=$STILL_VALID_PHRASE_SHA256"
    [ -n "${STILL_VALID_PACKET_KEY_HEX:-}" ] && extra_env="$extra_env,STILL_VALID_PACKET_KEY_HEX=$STILL_VALID_PACKET_KEY_HEX"
    [ -n "${STILL_VALID_RECIPIENT_SHA256:-}" ] && extra_env="$extra_env,STILL_VALID_RECIPIENT_SHA256=$STILL_VALID_RECIPIENT_SHA256"
    for tier in 0 1 2; do
      hash_var="STILL_VALID_RECIPIENT_SHA256_TIER$tier"
      exp_var="STILL_VALID_RECIPIENT_EXPIRES_TIER$tier"
      [ -n "${!hash_var:-}" ] && extra_env="$extra_env,$hash_var=${!hash_var}"
      [ -n "${!exp_var:-}" ] && extra_env="$extra_env,$exp_var=${!exp_var}"
    done
  fi
  echo "== $sprite ($mode) =="
  "$BIN" file push -p -o "$ORG" -s "$sprite" "$TAR" /home/sprite/still-valid.tar.gz
  "$BIN" exec -o "$ORG" -s "$sprite" --no-stdin -- sh -c "
    set -e
    mkdir -p /home/sprite/still-valid
    sudo tar -xzf /home/sprite/still-valid.tar.gz -C /home/sprite/still-valid
    sudo chown -R sprite:sprite /home/sprite/still-valid
    cd /home/sprite/still-valid
    pip3 install -q --user -r requirements.txt
    python3 -m unittest discover -s tests 2>&1 | tail -3
    sprite-env services delete http 2>/dev/null || true
    sprite-env services create http --cmd python3 --args app.py \
      --dir /home/sprite/still-valid --http-port 8080 \
      --env STILL_VALID_MODE=$mode,STILL_VALID_DB=/home/sprite/still-valid-$mode.db,PORT=8080$extra_env
    sleep 2
    curl -s http://localhost:8080/api/health; echo
  "
}
deploy still-valid-demo demo
deploy still-valid-worker worker
# Recipient gateway: public, no Box, no key, forwards to worker retrieve.
"$BIN" file push -p -o "$ORG" -s still-valid-recipient "$TAR" /home/sprite/still-valid.tar.gz
"$BIN" exec -o "$ORG" -s still-valid-recipient --no-stdin -- sh -c '
  mkdir -p /home/sprite/still-valid
  sudo tar -xzf /home/sprite/still-valid.tar.gz -C /home/sprite/still-valid
  sudo chown -R sprite:sprite /home/sprite/still-valid
  sprite-env services delete http 2>/dev/null || true
  sprite-env services create http --cmd python3 --args gateway.py \
    --dir /home/sprite/still-valid --http-port 8080 \
    --env PORT=8080,STILL_VALID_WORKER_INTERNAL_URL=http://retrieve--still-valid-worker--default.sprite.internal
  sleep 2; curl -s http://localhost:8080/api/health; echo
'
"$BIN" config update -o "$ORG" -s still-valid-recipient --url-auth public
# Service grant: recipient gateway may call worker retrieve service only.
"$BIN" api -o "$ORG" /v1/service-grants -- -s -X POST \
  -H 'Sprites-Api-Version: 2026-12-01' -H 'Content-Type: application/json' \
  -d '{"id":"still-valid-recipient-retrieve","service_name":"retrieve","description":"Recipient gateway may call worker retrieve only","source":{"labels_all":["role=recipient"]},"target":{"labels_all":["role=worker"]}}' || true

# Worker daily automation: wake, tick the silence machine, sleep again.
"$BIN" exec -o "$ORG" -s still-valid-worker --no-stdin -- sh -c '
  sprite-env automation delete daily-tick 2>/dev/null || true
  sprite-env automation create daily-tick --cron "0 8 * * *" --exec \
    --after sleep_if_woken --timeout 300 -- \
    sh -c "cd /home/sprite/still-valid && STILL_VALID_MODE=worker STILL_VALID_DB=/home/sprite/still-valid-worker.db python3 tick.py"
  sprite-env automation list
'
# Demo URL public; worker URL stays authenticated/private.
"$BIN" config update -o "$ORG" -s still-valid-demo --url-auth public
"$BIN" info -o "$ORG" -s still-valid-demo
"$BIN" info -o "$ORG" -s still-valid-worker
rm -f "$TAR"
