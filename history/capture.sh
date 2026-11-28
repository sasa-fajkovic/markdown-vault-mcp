#!/usr/bin/env bash
set -euo pipefail
umask 077

vault=$(realpath -- "${1:?Pass the vault directory as the first argument}")
history=$(realpath -m -- "${2:?Pass a dedicated history directory as the second argument}")
[[ -d "$vault" && "$vault" != / && "$history" != / ]]
if [[ "$history/" == "$vault/"* || "$vault/" == "$history/"* ]]; then
    echo "The vault and its history need separate directories." >&2
    exit 1
fi
mkdir -p -- "$history"
exec 9<"$history"
flock -w 55 9
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1
export GIT_AUTHOR_NAME='Vault history' GIT_AUTHOR_EMAIL='history@localhost'
export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"
repo=$history/vault.git
if [[ ! -e "$repo" ]]; then
    git -c init.defaultBranch=main init --bare --quiet "$repo"
fi
stage=$(mktemp -d -- "$history/stage.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
rsync -rt --exclude='.*' -- "$vault/" "$stage/"
cd -- "$stage"
snapshot=(git --git-dir="$repo" --work-tree="$stage" -c core.hooksPath=/dev/null -c core.fileMode=false -c gc.auto=0)
"${snapshot[@]}" add --all --force -- .
if "${snapshot[@]}" diff --cached --quiet; then
    exit 0
else
    result=$?
    [[ "$result" == 1 ]] || exit "$result"
fi
"${snapshot[@]}" commit --quiet -m "Vault snapshot $(date -u +%FT%TZ)"
