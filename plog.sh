#!/bin/sh

set -e

SOURCE=${SOURCE:-stable/26.7}
TARGET=${TARGET:-releng/15.2}

git rev-parse --verify "${SOURCE}^{commit}" >/dev/null
git rev-parse --verify "${TARGET}^{commit}" >/dev/null

COMMITS=$(
    {
        git log --format='%x1etarget %H%n%B' "${SOURCE}..${TARGET}"
        git log --format='%x1esource %H%n%B' \
            --right-only --cherry-pick --no-merges \
            "${TARGET}...${SOURCE}" -- "$@"
    } | awk '
        /^\036target [0-9a-f]+$/ {
            target = 1
            picked[$2] = 1
        }
        /^\036source [0-9a-f]+$/ {
            if (commit != "" && !skip)
                print commit
            target = 0
            commit = $2
            skip = (commit in picked)
        }
        /^\(cherry picked from commit [0-9a-f]+\)$/ {
            hash = $5
            sub(/\)$/, "", hash)
            if (target)
                picked[hash] = 1
            else if (hash in picked)
                skip = 1
        }
        END {
            if (commit != "" && !skip)
                print commit
        }'
)

if [ -n "${COMMITS}" ]; then
    printf '%s\n' "${COMMITS}" |
        git log --no-walk=unsorted --stat -p --full-diff --stdin -- "$@"
fi
