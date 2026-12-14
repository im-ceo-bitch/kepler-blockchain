#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $# != 4 ]]; then echo 'usage: spider_cloud_build.sh CHAIN_REPO MESSENGER_REPO NEW_OUTPUT_DIR SEQUENCE' >&2; exit 2; fi
chain=$(realpath "$1"); messenger=$(realpath "$2"); output=$(realpath -m "$3"); sequence=$4
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]]
for repo in "$chain" "$messenger"; do
  [[ -z $(git -C "$repo" status --porcelain --untracked-files=normal) ]]
  [[ "$output" != "$repo" && "$output" != "$repo/"* ]]
done
chain_rev=$(git -C "$chain" rev-parse HEAD); messenger_rev=$(git -C "$messenger" rev-parse HEAD)
mkdir -m 700 "$output"
export RUSTFLAGS="--remap-path-prefix=$chain=/spider-chain --remap-path-prefix=$messenger=/spider-messenger"
# Use venv Python selected by caller. Do not build or download dependencies on VPS.
python3 "$chain/tools/spider_cloud_baseline.py" --chain "$chain" --messenger "$messenger" --output "$output/baseline" --build
[[ $(git -C "$chain" rev-parse HEAD) == "$chain_rev" && $(git -C "$messenger" rev-parse HEAD) == "$messenger_rev" ]]
python3 - "$output/baseline/report.json" "$chain_rev" "$messenger_rev" <<'PY'
import json,sys,pathlib
p=pathlib.Path(sys.argv[1]); r=json.loads(p.read_text()); r['source_revisions']={'chain':sys.argv[2],'messenger':sys.argv[3]}; p.write_text(json.dumps(r,indent=2)+'\n')
PY
python3 "$chain/tools/spider_cloud_release.py" pack --chain "$chain" --messenger "$messenger" --baseline "$output/baseline" --output "$output/spider-runtime.tar.gz" --sequence "$sequence"
