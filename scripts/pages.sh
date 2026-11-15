#!/bin/sh
# Rebuild the GitHub Pages copy in docs/: the grid page, which replays recorded run 1 when no
# local server answers, plus the recorded runs.
set -e
cd "$(dirname "$0")/.."
mkdir -p docs
cp web/grid.html docs/index.html
cp web/tokens.css web/components.css docs/
cp results/runs.json docs/runs.json
touch docs/.nojekyll
