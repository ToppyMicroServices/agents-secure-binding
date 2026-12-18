#!/bin/sh
# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0
set -eu
cd "$(dirname "$0")/.."

# CI can check the complete source/render set without installing TeX.
hashes() {
    sha256sum docs/SSOT.md scripts/render-ssot.sh docs/SSOT.tex docs/SSOT.pdf
}
case ${1:-} in
    --check) hashes | diff -u docs/SSOT.sha256 -; exit ;;
    "") ;;
    *) echo "usage: $0 [--check]" >&2; exit 2 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
version=$(grep -m1 '^Draft v[0-9]' docs/SSOT.md)
title=$(sed -n '1s/^# //p' docs/SSOT.md)

# Pipe tables need paragraph widths in print. Permit long field names to
# wrap and resolve repository links for someone reading the PDF offline.
cat > "$work/print.lua" <<'LUA'
function Table(t)
  local widths = {[2]={.29,.71}, [3]={.22,.37,.41}, [4]={.24,.27,.35,.14}}
  local first = pandoc.utils.stringify(t.head.rows[1].cells[1].contents)
  if first == "Review item" then widths[4] = {.13,.28,.38,.21} end
  if first == "Observation" then widths[3] = {.36,.15,.49} end
  for i, col in ipairs(t.colspecs) do
    t.colspecs[i] = {pandoc.AlignLeft, widths[#t.colspecs][i]}
  end
  return t
end
function Code(c)
  if #c.text > 13 and c.text:match("^[%w_.:/%-]+$") then
    return pandoc.RawInline("latex", "\\nolinkurl{" .. c.text .. "}")
  end
end
function Link(l)
  if not l.target:match("^%a+:") and not l.target:match("^#") then
    local path = ("docs/" .. l.target):gsub("^docs/%.%./", "")
    l.target = "https://github.com/ToppyMicroServices/agents-secure-binding/blob/main/" .. path
  end
  return l
end
LUA
cat > "$work/header.tex" <<'TEX'
\pdfinfoomitdate=1
\pdftrailerid{}
\usepackage{fancyhdr,titlesec,fvextra,xurl}
\definecolor{ink}{HTML}{163750}
\definecolor{accent}{HTML}{08675E}
\titleformat{\section}{\LARGE\bfseries\color{ink}}{}{0pt}{}
\titleformat{\subsection}{\Large\bfseries\color{ink}}{}{0pt}{}
\titleformat{\subsubsection}{\large\bfseries\color{accent}}{}{0pt}{}
\pagestyle{fancy}
\fancyhf{}
\fancyhead[L]{\sffamily\small\color{accent}ASB\quad SECURITY PROFILE}
\fancyfoot[R]{\sffamily\small\thepage}
\renewcommand{\headrulewidth}{0.35pt}
\renewcommand{\arraystretch}{1.22}
\setlength{\tabcolsep}{4pt}
\BeforeBeginEnvironment{longtable}{\begingroup\small}
\AfterEndEnvironment{longtable}{\endgroup}
\RecustomVerbatimEnvironment{verbatim}{Verbatim}{fontsize=\small,breaklines,breakanywhere}
\raggedbottom
TEX
printf '\\fancyhead[R]{\\sffamily\\small\\color{ink}%s}\n' "$version" >> "$work/header.tex"
pandoc --from=gfm --to=latex --standalone --no-highlight \
    --lua-filter="$work/print.lua" --include-in-header="$work/header.tex" \
    -V papersize=a4 -V geometry:margin=22mm -V geometry:headheight=15pt \
    -V colorlinks -V urlcolor=accent -M title-meta="$title" \
    -o "$work/SSOT.tex" docs/SSOT.md
(
    cd "$work"
    for pass in 1 2; do
        pdflatex -no-shell-escape -halt-on-error -interaction=nonstopmode SSOT.tex \
            > build.log || { tail -40 build.log; exit 1; }
    done
    if grep -E 'Overfull|Missing character:|undefined references' SSOT.log; then
        echo "Review SSOT typesetting before updating the checked-in copies." >&2
        exit 1
    fi
)
cp "$work/SSOT.tex" "$work/SSOT.pdf" docs/
hashes > docs/SSOT.sha256
