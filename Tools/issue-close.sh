#!/usr/bin/env bash
# Close an audit issue after recording its resolution, and reopen it when a newer failure
# report appeared before the close.
#
# Sourced by steps that already sourced Tools/issue-reconcile.sh and set `number`,
# `run_url`, `run_id`, `run_attempt`, `observed_at` and `close_failed`. The resolution text
# is the caller's first argument.
# The caller sets these variables and reads `close_failed`; shellcheck cannot see across
# `source`.
# shellcheck disable=SC2154,SC2034

close_resolved_issue() {
    gh issue comment "$number" --body "$1"
    gh issue close "$number"
    read_after_close "$number" || close_failed=1
    if report_is_newer; then
        gh issue reopen "$number"
        gh issue comment "$number" --body "Run $reported reported on this issue while this pass was closing it, so it is open again."
    fi
}
