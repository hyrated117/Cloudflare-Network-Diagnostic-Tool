#!/bin/sh
# Validate a numeric option shared by the issue body helpers.
#
# The three body scripts accept `--attempt N` and `--observed-at EPOCH`, and each used to
# carry its own copy of the digit check. One copy keeps the refusal message, the status and
# the accepted values the same everywhere; a caller sources this file and calls
# `require_digits OPTION VALUE`.

# Refuse a value that is not one or more ASCII digits. The option name is the one printed in
# the error, so the caller gives it with its leading dashes.
require_digits() {
    case $2 in
        '' | *[!0-9]*)
            printf '%s: %s takes digits, not %s\n' "${0##*/}" "$1" "$2" >&2
            exit 2
            ;;
    esac
}
