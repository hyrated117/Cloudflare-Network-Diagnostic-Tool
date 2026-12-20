#!/usr/bin/env bash
# Shared reconciliation helpers for `verify-release.yml`'s per-tag issue job.
#
# The workflow sets `run_id`, `GH_REPO`, `AUDIT_ISSUE` and `RELEASE_TAG`, then sources
# this file and calls `reconcile_release_issues`. Marker parsing, report extraction and
# the close/reopen policy live here so the initial scan and the pre-close reread cannot
# drift, and so the ordering rules have one tested implementation.
# The workflow sets `run_id`; shellcheck cannot see across `source`.
# shellcheck disable=SC2154

release_report_read() {
    awk '(NR == 1 && /^(The .*audit|Verifying )/ && !/ was drilled on run/) || /^<!-- failure-report: [^>]*-->$/ || /^(Verifying .* failed on run|The key audit failed on run|The .* key audit failed on run)/ { print }'
}

release_marker_key() {
    local sort_field=$1
    grep -o 'actions/runs/[0-9]*\( attempt=[0-9]*\)\?\( from=[0-9]*\)\?\( at=[0-9]*\)\?' | awk -v sort_field="$sort_field" '{
      run=$1; sub("actions/runs/", "", run)
      att=1; frm=0; at=0
      for (i = 2; i <= NF; i++) {
        if ($i ~ /^attempt=/) { att=substr($i, 9) }
        else if ($i ~ /^from=/) { frm=substr($i, 6) }
        else if ($i ~ /^at=/) { at=substr($i, 4) }
      }
      if (att == "") att=1
      if (at == "") at=0
      if (frm == "" || frm == "0") { if (at != "0") frm=at }
      if (frm == "") frm=0
      if (length(at) <= 18 && (at == "0" || at ~ /^[1-9][0-9]*$/) && length(frm) <= 18 && (frm == "0" || frm ~ /^[1-9][0-9]*$/) && length(run) <= 18 && run ~ /^[1-9][0-9]*$/ && length(att) <= 9 && att ~ /^[1-9][0-9]*$/) {
        key = (sort_field == "from") ? frm : at
        other = (sort_field == "from") ? at : frm
        printf "%018s %018s %09s %018s %s %s %s %s\n", key, run, att, other, run, att, frm, at
      }
    }' | sort | tail -1 || true
}
release_key() { release_marker_key at; }
resolution_key() { release_marker_key from; }
is_newer() {
    [ -n "$2" ] && { [ -z "$5" ] || [ "$1" -gt "$4" ] || { [ "$1" -eq "$4" ] && { [ "$2" -gt "$5" ] || { [ "$2" -eq "$5" ] && [ "$3" -gt "$6" ]; }; }; }; }
}
resolves_later() {
    if [ "$2" = 0 ] && [ "$5" = 0 ]; then
        [ "$3" -gt "$6" ] || { [ "$3" -eq "$6" ] && [ "$4" -gt "$7" ]; }
    else
        [ "$1" -gt "$5" ]
    fi
}
reconcile_release_issues() {
    title_json=$(jq -cn --arg title "$AUDIT_ISSUE" '$title')
    open_numbers=$(gh api --paginate "repos/$GH_REPO/issues?state=open&per_page=100" --jq ".[] | select(.title == $title_json and .pull_request == null and (.user.login == \"github-actions[bot]\" or .user.login == \"app/github-actions\")) | .number")
    closed_numbers=$(gh api --paginate "repos/$GH_REPO/issues?state=closed&per_page=100" --jq ".[] | select(.title == $title_json and .pull_request == null and (.user.login == \"github-actions[bot]\" or .user.login == \"app/github-actions\")) | .number")
    numbers=$(printf '%s\n%s\n' "$open_numbers" "$closed_numbers" | grep -E '^[0-9]+$' | sort -n | uniq || true)
    if [ -z "$numbers" ]; then
        printf 'no issue holds the report title for %s\n' "$RELEASE_TAG"
        return 0
    fi
    number=$(printf '%s\n' "$open_numbers" | head -1)
    if [ -z "$number" ]; then
        number=$(printf '%s\n' "$closed_numbers" | head -1)
    fi
    primary=$number
    best_reported_at=0
    best_reported=''
    best_reported_attempt=1
    best_resolved_at=0
    best_resolved_from=0
    best_resolved=''
    best_resolved_attempt=1
    reported_issue=''
    reported_state=OPEN
    while IFS= read -r number; do
        body=$(gh issue view "$number" --json body --jq '.body') || exit 1
        state=$(gh issue view "$number" --json state --jq '.state') || exit 1
        comments=$(gh api --paginate "repos/$GH_REPO/issues/$number/comments" --jq '.[] | select(.user.login == "github-actions[bot]") | .body') || exit 1
        reports=$(printf '%s\n%s\n' "$body" "$comments" | release_report_read)
        resolutions=$(printf '%s\n%s\n' "$body" "$comments" | grep -o '^<!-- resolution: [^>]*-->$' || true)
        reported_key=$(printf '%s\n' "$reports" | release_key)
        resolved_key=$(printf '%s\n' "$resolutions" | resolution_key)
        reported=$(printf '%s\n' "$reported_key" | awk '{print $5}')
        reported_attempt=$(printf '%s\n' "$reported_key" | awk '{print $6}')
        reported_at=$(printf '%s\n' "$reported_key" | awk '{print $8}')
        if [ -z "$reported" ]; then reported_attempt=1; reported_at=0; fi
        resolved=$(printf '%s\n' "$resolved_key" | awk '{print $5}')
        resolved_attempt=$(printf '%s\n' "$resolved_key" | awk '{print $6}')
        resolved_from=$(printf '%s\n' "$resolved_key" | awk '{print $7}')
        resolved_at=$(printf '%s\n' "$resolved_key" | awk '{print $8}')
        if [ -z "$resolved" ]; then resolved_attempt=1; resolved_from=0; resolved_at=0; fi
        if is_newer "$reported_at" "$reported" "$reported_attempt" "$best_reported_at" "$best_reported" "$best_reported_attempt"; then
            best_reported_at=$reported_at
            best_reported=$reported
            best_reported_attempt=$reported_attempt
            reported_issue=$number
            reported_state=$state
        fi
        if is_newer "$resolved_from" "$resolved" "$resolved_attempt" "$best_resolved_from" "$best_resolved" "$best_resolved_attempt"; then
            best_resolved_from=$resolved_from
            best_resolved_at=$resolved_at
            best_resolved=$resolved
            best_resolved_attempt=$resolved_attempt
        fi
    done <<< "$numbers"
    number=$primary
    if [ -n "$best_resolved" ] && { [ -z "$best_reported" ] || resolves_later "$best_resolved_from" "$best_resolved_at" "$best_resolved" "$best_resolved_attempt" "$best_reported_at" "$best_reported" "$best_reported_attempt"; }; then
        if [ -n "$open_numbers" ]; then
            # Reporters append comments outside this queue, so reread each open issue
            # immediately before closing it: a failure appended after the scan above must
            # keep the issue open rather than land on a thread this job closes.
            blocked=''
            while IFS= read -r open_number; do
                body=$(gh issue view "$open_number" --json body --jq '.body') || exit 1
                comments=$(gh api --paginate "repos/$GH_REPO/issues/$open_number/comments" --jq '.[] | select(.user.login == "github-actions[bot]") | .body') || exit 1
                reports=$(printf '%s\n%s\n' "$body" "$comments" | release_report_read)
                late_key=$(printf '%s\n' "$reports" | release_key)
                late_reported=$(printf '%s\n' "$late_key" | awk '{print $5}')
                late_attempt=$(printf '%s\n' "$late_key" | awk '{print $6}')
                late_at=$(printf '%s\n' "$late_key" | awk '{print $8}')
                if [ -z "$late_reported" ]; then late_attempt=1; late_at=0; fi
                if [ -n "$late_reported" ] && ! resolves_later "$best_resolved_from" "$best_resolved_at" "$best_resolved" "$best_resolved_attempt" "$late_at" "$late_reported" "$late_attempt"; then
                    blocked=$open_number
                    break
                fi
            done <<< "$open_numbers"
            if [ -n "$blocked" ]; then
                printf 'run %s keeps issue #%s open: failure %s appeared before close\n' "$run_id" "$blocked" "$late_reported"
            else
                printf 'run %s closes issue #%s: resolution %s is newer than failure %s\n' "$run_id" "$number" "$best_resolved" "${best_reported:-none}"
                while IFS= read -r open_number; do
                    gh issue close "$open_number"
                done <<< "$open_numbers"
            fi
        else
            printf 'issue #%s stays closed: resolution %s is newer than failure %s\n' "$number" "$best_resolved" "${best_reported:-none}"
        fi
    elif [ -n "$best_reported" ] && { [ -z "$best_resolved" ] || ! resolves_later "$best_resolved_from" "$best_resolved_at" "$best_resolved" "$best_resolved_attempt" "$best_reported_at" "$best_reported" "$best_reported_attempt"; }; then
        if [ "$reported_state" = CLOSED ]; then
            printf 'run %s reopens issue #%s: failure %s is newer than resolution %s\n' "$run_id" "$reported_issue" "$best_reported" "${best_resolved:-none}"
            gh issue reopen "$reported_issue"
        else
            printf 'issue #%s stays open: failure %s is newer than resolution %s\n' "$number" "$best_reported" "${best_resolved:-none}"
        fi
    else
        printf 'issue #%s has no newer failure or resolution to apply\n' "$number"
    fi
}
