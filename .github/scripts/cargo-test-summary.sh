#!/usr/bin/env bash
# Run a `cargo test` invocation, stream its output verbatim, and append a
# Markdown test-suite summary table to $GITHUB_STEP_SUMMARY (when set).

set -euo pipefail
unset CDPATH GLOBIGNORE

usage() {
  printf 'usage: %s <title> <command> [args...]\n' "$0" >&2
  exit 2
}

main() {
  if (($# < 2)); then
    usage
  fi

  local title=$1
  shift

  command -v awk >/dev/null 2>&1 || {
    printf 'cargo-test-summary: missing required tool: awk\n' >&2
    exit 127
  }
  command -v tee >/dev/null 2>&1 || {
    printf 'cargo-test-summary: missing required tool: tee\n' >&2
    exit 127
  }

  local summary_file=${GITHUB_STEP_SUMMARY:-}
  local -a pipe_status=()

  exec 3>&1
  if "$@" 2>&1 | tee /dev/fd/3 | awk -v title="$title" -v summary_file="$summary_file" '
    BEGIN {
      suite_count = 0
      total_passed = 0
      total_failed = 0
      total_ignored = 0
      current_suite = ""
    }

    function strip_ansi(s) {
      gsub(/\033\[[0-9;]*[A-Za-z]/, "", s)
      return s
    }

    function escape_md(s) {
      gsub(/\|/, "\\|", s)
      return s
    }

    {
      line = strip_ansi($0)

      if (line ~ /^[ \t]*Running .+ \(.+\)$/) {
        body = line
        sub(/^[ \t]*Running /, "", body)
        paren = index(body, " (")
        target = substr(body, 1, paren - 1)
        bin_path = substr(body, paren + 2)
        sub(/\)$/, "", bin_path)

        crate = ""
        if (match(bin_path, /\/build\/[^\/]+\//)) {
          crate = substr(bin_path, RSTART + 7, RLENGTH - 8)
        } else {
          n = split(bin_path, parts, "/")
          stem = parts[n]
          sub(/-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]+$/, "", stem)
          crate = stem
        }

        if (crate != "") {
          current_suite = crate " :: " target
        } else {
          current_suite = target
        }
        next
      }

      if (line ~ /^[ \t]*Doc-tests[ \t]+/) {
        suite = line
        sub(/^[ \t]*/, "", suite)
        current_suite = suite
        next
      }

      if (line ~ /^test result: (ok|FAILED)\./) {
        status = (line ~ /^test result: ok\./) ? "ok" : "FAILED"

        p = 0; f = 0; ig = 0
        if (match(line, /[0-9]+ passed;/)) {
          p = substr(line, RSTART, RLENGTH - 8) + 0
        }
        if (match(line, /[0-9]+ failed;/)) {
          f = substr(line, RSTART, RLENGTH - 8) + 0
        }
        if (match(line, /[0-9]+ ignored;/)) {
          ig = substr(line, RSTART, RLENGTH - 9) + 0
        }

        suite_count++
        suite_name[suite_count] = (current_suite != "" ? current_suite : "suite-" suite_count)
        suite_status[suite_count] = status
        suite_passed[suite_count] = p
        suite_failed[suite_count] = f
        suite_ignored[suite_count] = ig

        total_passed += p
        total_failed += f
        total_ignored += ig
        current_suite = ""
      }
    }

    END {
      if (summary_file == "") {
        exit 0
      }

      printf "## %s\n\n", title >> summary_file
      if (suite_count == 0) {
        printf "_No test suites completed._\n\n" >> summary_file
        close(summary_file)
        exit 0
      }

      printf "| Suite | Result | Passed | Failed | Ignored |\n" >> summary_file
      printf "| --- | --- | ---: | ---: | ---: |\n" >> summary_file
      for (i = 1; i <= suite_count; i++) {
        printf "| `%s` | %s | %d | %d | %d |\n",
          escape_md(suite_name[i]),
          suite_status[i],
          suite_passed[i],
          suite_failed[i],
          suite_ignored[i] >> summary_file
      }
      overall = (total_failed == 0) ? "ok" : "FAILED"
      unit = (suite_count == 1) ? "suite" : "suites"
      printf "| **Total (%d %s)** | **%s** | **%d** | **%d** | **%d** |\n\n",
        suite_count, unit, overall, total_passed, total_failed, total_ignored >> summary_file
      close(summary_file)
    }
  '; then
    pipe_status=("${PIPESTATUS[@]}")
  else
    pipe_status=("${PIPESTATUS[@]}")
  fi
  exec 3>&-

  local cmd_status=${pipe_status[0]:-1}
  local tee_status=${pipe_status[1]:-0}
  local awk_status=${pipe_status[2]:-0}

  if ((cmd_status != 0)); then
    if [[ -n $summary_file ]]; then
      printf '> **Command exited with status %d.**\n\n' "$cmd_status" >>"$summary_file"
    fi
    return "$cmd_status"
  fi
  if ((tee_status != 0)); then
    return "$tee_status"
  fi
  if ((awk_status != 0)); then
    return "$awk_status"
  fi
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
