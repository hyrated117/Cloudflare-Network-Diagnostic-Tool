#!/usr/bin/env bash
# Close an audit issue after recording its resolution, and reopen it when a newer failure
# report appeared before the close.
#
# Sourced by steps that already sourced Tools/issue-reconcile.sh and set `number`,
# `run_url`, `run_id`, `run_attempt`, `observed_at` and `close_failed`. The resolution text
# is the caller's first argument.

close_resolved_issue() {
    gh issue comment "$number" --body "$1"
    gh issue close "$number"
    read_after_close "$number" || close_failed=1
    if [ -n "$reported" ] && is_newer "${reported_at:-0}" "$reported" "${reported_attempt:-1}" "${observed_at:-0}" "$run_id" "${run_attempt:-1}" && { [ -z "$resolved" ] || is_newer "${reported_at:-0}" "$reported" "${reported_attempt:-1}" "${resolved_at:-0}" "$resolved" "${resolved_attempt:-1}"; }; then
        gh issue reopen "$number"
        gh issue comment "$number" --body "Run $reported reported on this issue while this pass was closing it, so it is open again."
    fi
}
