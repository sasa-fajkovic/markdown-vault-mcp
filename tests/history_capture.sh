#!/usr/bin/env bash
set -euo pipefail

capture=$(realpath -- "$(dirname -- "$0")/../history/capture.sh")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
vault=$work/vault
history=$work/history
git_history=(git --git-dir="$history/vault.git")

fail() {
    echo "history_capture: $1" >&2
    exit 1
}

commits() {
    "${git_history[@]}" rev-list --count main
}

files() {
    "${git_history[@]}" ls-tree -r --name-only main | paste -sd ' ' -
}

changes() {
    "${git_history[@]}" diff --name-status main~1 main | tr '\t' ' ' | paste -sd ',' -
}

refuses() {
    local expected=$1 output status=0
    shift
    output=$("$@" 2>&1) || status=$?
    [[ "$status" == 1 && "$output" == *"$expected"* ]] || fail "expected exit 1 with \"$expected\", got $status: $output"
}

mkdir -p "$vault/Projects/Garden/Design" "$vault/.brain-mcp-trash" "$vault/.brain-mcp-edits" "$vault/.brain-mcp-log" \
    "$vault/.obsidian" "$vault/Inbox" "$vault/Projects/.cache"
printf 'hidden draft\n' > "$vault/Projects/.draft.md"
printf 'hidden cache\n' > "$vault/Projects/.cache/index.md"
printf '# Plan\n\nSow in spring.\n' > "$vault/Projects/Garden/Plan.md"
printf '\x00\x01\x02binary' > "$vault/Projects/Garden/Design/plot.bin"
printf 'Remove me\n' > "$vault/Inbox/Old.md"
printf 'archived bytes' > "$vault/.brain-mcp-trash/0123456789abcdef0123456789abcdef"
printf '"Inbox/Gone.md"' > "$vault/.brain-mcp-trash/0123456789abcdef0123456789abcdef.json"
printf 'zip' > "$vault/.brain-mcp-edits/edit.zip"
printf '{}' > "$vault/.brain-mcp-log/entry"
printf 'partial' > "$vault/Inbox/.brain-write-0123"
printf '{}' > "$vault/.obsidian/workspace.json"
ln -s Projects/Garden/Plan.md "$vault/Link.md"
ln -s Projects "$vault/Linked folder"

"$capture" "$vault" "$history" || fail "the first snapshot failed"
[[ "$(commits)" == 1 ]] || fail "the first snapshot made $(commits) commits"
[[ "$(files)" == "Inbox/Old.md Projects/Garden/Design/plot.bin Projects/Garden/Plan.md" ]] ||
    fail "the first snapshot holds $(files) instead of only the visible regular files"
[[ "$("${git_history[@]}" log -1 --format=%s main)" =~ ^Vault\ snapshot\ [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$ ]] ||
    fail "unexpected commit message"
"${git_history[@]}" show main:Projects/Garden/Design/plot.bin | cmp -s - "$vault/Projects/Garden/Design/plot.bin" ||
    fail "binary bytes changed in history"
[[ "$(stat -c %a "$history" "$history/stage/Projects/Garden/Plan.md" | paste -sd ' ' -)" == "700 600" ]] ||
    fail "the history directory and its stage copy are not private"

"$capture" "$vault" "$history" || fail "the second snapshot failed"
[[ "$(commits)" == 1 ]] || fail "a run without changes added a commit"

printf 'stray\n' > "$history/stage/.stray.md"
"$capture" "$vault" "$history" || fail "the snapshot after a hidden file appeared in the stage failed"
[[ ! -e "$history/stage/.stray.md" && "$(commits)" == 1 ]] || fail "a hidden file in the stage was kept or committed"

printf '# Plan\n\nSow in April.\n' > "$vault/Projects/Garden/Plan.md"
printf '# Notes\n' > "$vault/Inbox/New.md"
rm -- "$vault/Inbox/Old.md"
"$capture" "$vault" "$history" || fail "the snapshot of changes failed"
[[ "$(commits)" == 2 ]] || fail "changes made $(commits) commits in total instead of 2"
[[ "$(changes)" == "A Inbox/New.md,D Inbox/Old.md,M Projects/Garden/Plan.md" ]] || fail "unexpected changes: $(changes)"

touch -r "$vault/Projects/Garden/Plan.md" "$work/time"
printf '# Plan\n\nSow in early.\n' > "$vault/Projects/Garden/Plan.md"
touch -r "$work/time" "$vault/Projects/Garden/Plan.md"
"$capture" "$vault" "$history" || fail "the snapshot of a same-size edit failed"
[[ "$(changes)" == "M Projects/Garden/Plan.md" && "$(commits)" == 3 ]] ||
    fail "an edit that kept the size and modification time was missed"

mkdir "$work/bin"
real_rsync=$(command -v rsync)
for code in 24 23; do
    printf '#!/bin/sh\n"%s" "$@" || exit\nexit %s\n' "$real_rsync" "$code" > "$work/bin/rsync"
    chmod +x "$work/bin/rsync"
    printf 'Copied before rsync exit %s\n' "$code" > "$vault/Inbox/Copied $code.md"
    status=0
    PATH="$work/bin:$PATH" "$capture" "$vault" "$history" || status=$?
    if [[ "$code" == 24 ]]; then
        [[ "$status" == 0 && "$(changes)" == "A Inbox/Copied 24.md" ]] ||
            fail "rsync exit 24, a source file vanished, stopped the snapshot: exit $status, changes $(changes)"
    else
        [[ "$status" == 23 && "$(commits)" == 4 ]] || fail "rsync exit 23 did not stop the snapshot: exit $status"
    fi
done

printf 'not a folder\n' > "$work/file"
refuses "The vault must be an existing directory: $work/file" "$capture" "$work/file" "$work/other"
refuses "The vault must be an existing directory: $work/missing" "$capture" "$work/missing" "$work/other"
refuses "No such file or directory" "$capture" "$work/missing/vault" "$work/other"
refuses "Pass the vault directory as the first argument" "$capture"
refuses "Pass a dedicated history directory as the second argument" "$capture" "$vault"
refuses "The vault and its history need separate directories." "$capture" "$vault" "$vault/history"
refuses "The vault and its history need separate directories." "$capture" "$vault/Projects" "$vault"
[[ ! -e "$work/other" && ! -e "$vault/history" ]] || fail "a refused run created a history directory"
[[ "$(commits)" == 4 ]] || fail "a refused run changed the history"
echo "Passed the first snapshot, an unchanged rerun, added, changed, removed and same-size edits, rsync exit codes 24 and 23, hidden entries in the vault and the stage, linked entries, and refused arguments."
