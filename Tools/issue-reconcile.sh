#!/usr/bin/env bash
# Shared shell helpers for the audit issue steps and `verify-release-audit.yml`.
#
# Every scheduled audit and the release audit used to carry its own copy of the marker
# comparator, the issue read, and the close/reopen reconciliation. A step sources this file
# after setting `run_url`, `run_id`, `run_attempt` and `observed_at`; GitHub Actions sets
# `GITHUB_REPOSITORY` for the step. Keeping one copy means marker ordering and post-close
# recovery cannot drift between reports and between workflows.

# Callers read the variables this file sets; shellcheck cannot see across `source`.
# shellcheck disable=SC2034

GITHUB_REPOSITORY=${GITHUB_REPOSITORY:-}
run_url=${run_url:-}
run_id=${run_id:-}
run_attempt=${run_attempt:-1}
observed_at=${observed_at:-0}

# Compare two markers by observation time when both carry one, and by run id and attempt
# otherwise. Older markers without a time or attempt stay ordered by run id and count as
# attempt 1.
is_newer() {
    local a_at="${1:-0}" a_run="${2:-0}" a_attempt="${3:-1}" b_at="${4:-0}" b_run="${5:-0}" b_attempt="${6:-1}"
    if [ "$a_at" -gt 0 ] && [ "$b_at" -gt 0 ]; then
        [ "$a_at" -gt "$b_at" ] || { [ "$a_at" -eq "$b_at" ] && { [ "$a_run" -gt "$b_run" ] || { [ "$a_run" -eq "$b_run" ] && [ "$a_attempt" -gt "$b_attempt" ]; }; }; }
    else
        [ "$a_run" -gt "$b_run" ] || { [ "$a_run" -eq "$b_run" ] && [ "$a_attempt" -gt "$b_attempt" ]; }
    fi
}

# The number of the issue with this title and author in the given state. Keeping the
# limit, author filter and sort in one place stops the audit steps from drifting into a
# short page or another account's issue.
audit_issue_lookup() {
    gh issue list --state "$1" --limit 1000 --json number,title,author --jq ".[] | select(.title == \"$2\" and (.author.login == \"github-actions[bot]\" or .author.login == \"app/github-actions\")) | .number" | sort -n | head -1
}

# The newest marker tuple on stdin as `at run attempt`, chosen with is_newer so a marker
# without a time is still ordered by run id against a timed one. Marker lines must match
# `<!-- failure-report: <run url> attempt=<n> at=<epoch> -->` (or the URL-only and
# single-field older forms). A malformed marker is reported on stderr and fails the read
# closed, so format drift cannot look like an issue with no report.
marker_key() {
    local best_at=0 best_run='' best_attempt=1 at run attempt key
    key=$(awk '
        function valid_number(value, allow_zero) {
            return (allow_zero && value == "0") || (value ~ /^[0-9]+$/ && length(value) <= 18 && value !~ /^0/)
        }
        function marker_tuple(text,    run, attempt, at, part) {
            if (match(text, /actions\/runs\/[0-9]+/)) {
                run = substr(text, RSTART+13, RLENGTH-13)
                if (length(run) <= 18 && run !~ /^0/) {
                    attempt = 1
                    at = 0
                    if (match(text, / attempt=[0-9]+/)) {
                        part = substr(text, RSTART+9, RLENGTH-9)
                        if (valid_number(part, 0)) attempt = part
                    }
                    if (match(text, / at=[0-9]+/)) {
                        part = substr(text, RSTART+4, RLENGTH-4)
                        if (valid_number(part, 1)) at = part
                    }
                    print at, run, attempt
                }
            }
        }
        function malformed(why) {
            printf "malformed issue marker (%s)\n", why > "/dev/stderr"
            bad = 1
        }
        /^<!--[[:space:]]*failure-report-drill([^[:alnum:]_-]|$)/ { next }
        /^<!--[[:space:]]*(failure-report|resolution)([^-]|$)/ {
            line = $0
            if (line !~ /^<!-- (failure-report|resolution): /) { malformed("bad marker prefix"); next }
            rest = line
            sub(/^<!-- (failure-report|resolution): /, "", rest)
            if (rest !~ / -->$/) { malformed("missing closing delimiter"); next }
            sub(/ -->$/, "", rest)
            if (rest ~ /^ / || rest ~ / $/ || rest ~ /  /) { malformed("unexpected spacing"); next }
            count = split(rest, fields, " ")
            if (count < 1 || fields[1] == "") { malformed("missing run URL"); next }
            url = fields[1]
            if (url !~ /^[^[:space:]]+\/actions\/runs\/[0-9]+$/) { malformed("missing run URL"); next }
            run = url
            sub(/^.*\/actions\/runs\//, "", run)
            if (!valid_number(run, 0)) { malformed("invalid run id"); next }
            attempt = 1
            at = 0
            seen_attempt = 0
            seen_at = 0
            ok = 1
            for (i = 2; i <= count; i++) {
                token = fields[i]
                if (token ~ /^attempt=/) {
                    if (seen_attempt) { ok = 0; break }
                    seen_attempt = 1
                    value = substr(token, 9)
                    if (!valid_number(value, 0)) { ok = 0; break }
                    attempt = value
                } else if (token ~ /^at=/) {
                    if (seen_at) { ok = 0; break }
                    seen_at = 1
                    value = substr(token, 4)
                    if (!valid_number(value, 1)) { ok = 0; break }
                    at = value
                } else {
                    ok = 0
                    break
                }
            }
            if (!ok) { malformed("invalid field"); next }
            print at, run, attempt
            next
        }
        {
            marker_tuple($0)
        }
        END { if (bad) exit 1 }
    ') || return 1
    while read -r at run attempt; do
        [ -n "$run" ] || continue
        if [ -z "$best_run" ] || is_newer "$at" "$run" "${attempt:-1}" "$best_at" "$best_run" "$best_attempt"; then
            best_at=$at
            best_run=$run
            best_attempt=${attempt:-1}
        fi
    done <<< "$key"
    [ -n "$best_run" ] && printf '%s %s %s\n' "$best_at" "$best_run" "$best_attempt"
    return 0
}

# The marker tuple of the newest failure report in the body and app comments.
issue_newest_marker() {
    awk 'NR == 1 || /^<!--[[:space:]]*failure-report([^-]|$)/ { print }' | marker_key
}

# Whether the newest failure report is newer than this pass and newer than the resolution
# recorded on the issue. Shared by the reporter and the closer so the reopen rule cannot
# drift between callers.
report_is_newer() {
    [ -n "${reported:-}" ] && is_newer "${reported_at:-0}" "$reported" "${reported_attempt:-1}" "${observed_at:-0}" "$run_id" "${run_attempt:-1}" && { [ -z "${resolved:-}" ] || is_newer "${reported_at:-0}" "$reported" "${reported_attempt:-1}" "${resolved_at:-0}" "$resolved" "${resolved_attempt:-1}"; }
}

# Whether the newest resolution on the issue is newer than this pass and not older than
# the newest failure report, so a closed issue stays closed.
resolved_is_newer() {
    [ -n "${resolved:-}" ] && is_newer "${resolved_at:-0}" "$resolved" "${resolved_attempt:-1}" "${observed_at:-0}" "$run_id" "${run_attempt:-1}" && { [ -z "${reported:-}" ] || ! is_newer "${reported_at:-0}" "$reported" "${reported_attempt:-1}" "${resolved_at:-0}" "$resolved" "${resolved_attempt:-1}"; }
}

# Read the newest failure and resolution markers from the issue body and app comments.
read_runs() {
    body=$(gh issue view "$1" --json body --jq '.body') || return 1
    comments=$(gh api --paginate "repos/$GITHUB_REPOSITORY/issues/$1/comments" --jq '.[] | select(.user.login == "github-actions[bot]") | .body') || return 1
    issue_body=$body
    issue_comments=$comments
    reported_key=$(printf '%s\n%s\n' "$body" "$comments" | awk '(NR == 1 && /^(The .*audit|Verifying )/) || /^<!--[[:space:]]*failure-report([^-]|$)/ || /^(Verifying .* (failed|was drilled) on run|The key audit (failed|was drilled) on run|The .* key audit (failed|was drilled) on run)/' | marker_key) || return 1; resolved_key=$(printf '%s\n%s\n' "$body" "$comments" | awk '/^<!--[[:space:]]*resolution/' | marker_key) || return 1; reported_at=${reported_key%% *}; reported=${reported_key#* }; reported_attempt=${reported##* }; reported=${reported% *}; resolved_at=${resolved_key%% *}; resolved=${resolved_key#* }; resolved_attempt=${resolved##* }; resolved=${resolved% *}
}

# Retry the read after a close, and reopen the issue with a recovery comment when the read
# still fails, so a newer report cannot stay on a closed issue.
read_after_close() {
    for _ in 1 2 3; do
        if read_runs "$1"; then return 0; fi
    done
    if ! gh issue reopen "$1"; then
        printf 'run %s could not reopen issue #%s after closing it, so it could not be read or reopened\n' "$run_url" "$1"
        return 1
    fi
    if ! gh issue comment "$1" --body "Run $run_url could not read this issue after closing it, so it is open again until the next pass can read it."; then
        printf 'run %s reopened issue #%s after closing it, but could not post the recovery comment\n' "$run_url" "$1"
        return 1
    fi
    return 1
}

# Reconcile an issue a failure report wrote to. A closed issue stays closed when a newer
# pass already resolved it; otherwise it is reopened, or closed again if a newer pass
# resolved it between the read and the reopen. A failure reported during the close reopens
# the issue.
reconcile_issue() {
    state=$(gh issue view "$1" --json state --jq '.state') || exit 1
    if [ "$state" = "CLOSED" ]; then
        read_runs "$1" || exit 1
        if resolved_is_newer; then
            printf 'run %s already resolved issue #%s after this failure started, so it stays closed\n' "$resolved" "$1"
        else
            gh issue reopen "$1"
            # A pass can record its resolution between the read above and this reopen.
            read_runs "$1" || exit 1
            if resolved_is_newer; then
                gh issue close "$1"
                # A failure can be reported between the read above and this close, so read
                # again after closing and reopen the issue when a newer failure is there.
                read_after_close_ok=''
                for _ in 1 2 3; do
                    if read_runs "$1"; then read_after_close_ok='true'; break; fi
                done
                if [ -z "$read_after_close_ok" ]; then
                    gh issue reopen "$1" || return 1
                    gh issue comment "$1" --body "Run $run_url could not read this issue after closing it, so it is open again until the next pass can read it." || return 1
                    return 1
                elif report_is_newer; then
                    gh issue reopen "$1" || return 1
                    gh issue comment "$1" --body "Run $reported reported on this issue while this pass was closing it, so it is open again." || return 1
                else
                    printf 'run %s already resolved issue #%s after this failure started, so it stays closed\n' "$resolved" "$1"
                fi
            else
                printf 'run %s reported on issue #%s as a pass closed it, so it is open again\n' "$run_id" "$1"
            fi
        fi
    fi
}
