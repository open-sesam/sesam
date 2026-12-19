#!/usr/bin/env bash
#
# Count lines of code with scc: by language, then split into Go code, Go tests
# and testscripts. Run from the repository root (task loc).
set -euo pipefail

scc --no-cocomo --no-complexity

# Same files as above, bucketed by path; laid out like scc's table.
scc --by-file --format csv | awk -F, '
  function n(x,   s, r) {
    s = sprintf("%d", x)
    while (length(s) > 3) { r = "," substr(s, length(s) - 2) r; s = substr(s, 1, length(s) - 3) }
    return s r
  }
  function row(a, b, c, d, e, f) { printf "%-25s %7s %11s %10s %11s %10s\n", a, b, c, d, e, f }
  function line(   i, s) { for (i = 0; i < 79; i++) s = s "─"; print s }
  NR > 1 {
    k = $2 ~ /^cli\/testdata\/scripts\// ? "Testscripts" : $1 != "Go" ? "" : $2 ~ /_test\.go$/ ? "Go tests" : "Go code"
    if (k != "") { files[k]++; lines[k] += $4; blanks[k] += $7; comments[k] += $6; code[k] += $5 }
  }
  END {
    line(); row("Kind", "Files", "Lines", "Blanks", "Comments", "Code"); line()
    split("Go code,Go tests,Testscripts", kinds, ",")
    for (i = 1; i <= 3; i++) { k = kinds[i]; row(k, n(files[k]), n(lines[k]), n(blanks[k]), n(comments[k]), n(code[k])) }
    line()
  }'
