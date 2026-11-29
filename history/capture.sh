#!/usr/bin/env bash
set -euo pipefail
umask 077

fail() {
    echo "$1" >&2
    exit 1
}

vault=$(realpath -- "${1:?Pass the vault directory as the first argument}")
history=$(realpath -m -- "${2:?Pass a dedicated history directory as the second argument}")
[[ -d "$vault" ]] || fail "The vault must be an existing directory: $vault"
[[ "$vault" != / && "$history" != / ]] || fail "Use directories other than the filesystem root."
if [[ "$history/" == "$vault/"* || "$vault/" == "$history/"* ]]; then
    fail "The vault and its history need separate directories."
fi
mkdir -p -- "$history"
exec 9<"$history"
flock -w 55 9
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1
export GIT_AUTHOR_NAME='Vault history' GIT_AUTHOR_EMAIL='history@localhost'
export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"
repo=$history/vault.git
stage=$history/stage
if [[ ! -e "$repo" ]]; then
    git -c init.defaultBranch=main init --bare --quiet "$repo"
fi
mkdir -p -- "$stage"
[[ -d "$stage" && ! -L "$stage" ]] || fail "The history stage must be a directory, not a link: $stage"
rsync -rtl --modify-window=-1 --delete --delete-excluded --exclude='.*' -- "$vault/" "$stage/" || {
    result=$?
    [[ "$result" == 24 ]] || exit "$result"
}
find "$stage" -type l -delete
cd -- "$stage"
repository=(git --git-dir="$repo" -c core.hooksPath=/dev/null)
snapshot=("${repository[@]}" --work-tree="$stage" -c core.fileMode=false -c gc.auto=0)
"${snapshot[@]}" add --all --force -- .
if "${snapshot[@]}" diff --cached --quiet; then
    exit 0
else
    result=$?
    [[ "$result" == 1 ]] || exit "$result"
fi
"${snapshot[@]}" commit --quiet -m "Vault snapshot $(date -u +%FT%TZ)"
"${repository[@]}" -c gc.autoDetach=false gc --auto --quiet
