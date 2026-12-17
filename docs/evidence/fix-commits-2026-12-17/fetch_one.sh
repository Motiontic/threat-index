#!/bin/bash
# fetch_one.sh <idx> <repo> <sha|""> <pr|""> <outdir>
# Anonymous shallow fetch of one commit (or PR merge/head ref) and a capped dump of its change.
set -u
idx=$1 repo=$2 sha=$3 pr=$4 out=$5
dir="$out/repos/$idx"; rm -rf "$dir"; mkdir -p "$dir"; cd "$dir"
G="git -c credential.helper= -c protocol.version=2"
$G init -q . && $G remote add origin "$repo"
res="$out/commits/$idx.txt"; : > "$res"
host=$(echo "$repo" | awk -F/ '{print $3}')
if [ -n "$sha" ]; then
  if $G fetch -q --depth=2 --filter=blob:none origin "$sha" 2>>"$res.err" || { [ ${#sha} -lt 40 ] && $G fetch -q --depth=50 --filter=blob:none origin 2>>"$res.err"; }; then
    tgt=$($G rev-parse --verify -q "$sha^{commit}" 2>/dev/null || echo FETCH_HEAD)
  else echo "FETCH_FAILED" >> "$res"; exit 0; fi
else
  if [ "$host" = "github.com" ]; then
    $G fetch -q --depth=2 --filter=blob:none origin "refs/pull/$pr/merge" 2>>"$res.err" && kind=merge || { $G fetch -q --depth=15 --filter=blob:none origin "refs/pull/$pr/head" 2>>"$res.err" && kind=head; } || { echo FETCH_FAILED >> "$res"; exit 0; }
  else
    $G fetch -q --depth=15 --filter=blob:none origin "refs/merge-requests/$pr/head" 2>>"$res.err" && kind=head || { echo FETCH_FAILED >> "$res"; exit 0; }
  fi
  tgt=FETCH_HEAD; echo "PR_REF=$kind" >> "$res"
  if [ "$kind" = head ]; then echo "--- PR head log:" >> "$res"; $G log --format='%h %s' -15 FETCH_HEAD >> "$res" 2>/dev/null; fi
fi
{
  $G log -1 --format='COMMIT %H%nPARENTS %P%nDATE %cI%n%n%B' "$tgt" | head -c 1800; echo
  echo "--- stat"; $G diff --stat=120 "$tgt^1" "$tgt" 2>&1 | tail -25
  echo "--- diff (capped)"; $G diff -U2 "$tgt^1" "$tgt" -- . ':(exclude)*.lock' ':(exclude)*lock.json' ':(exclude)*.min.js' 2>&1 | head -160
} >> "$res" 2>&1
