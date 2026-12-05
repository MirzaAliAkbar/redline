#!/usr/bin/env bash
# Build the demo fixture repo (old commit + new working tree) and run the demo.
set -e
cd "$(dirname "$0")"
R="$(mktemp -d)/repo"
cp -r tests/fixtures/repo "$R"
rm -rf "$R/.git"
git -C "$R" init -q
git -C "$R" config user.email t@t.t
git -C "$R" config user.name t
printf 'WORK=30\nBREAK=10\n' > "$R/app.py"
printf '<button>start</button>\n' > "$R/index.html"
git -C "$R" add -A && git -C "$R" commit -qm old
printf 'WORK=25\nBREAK=5\n' > "$R/app.py"
printf '<button>start</button><p>keyboard</p>\n' > "$R/index.html"
python3 -m redline.cli capture --transcript tests/fixtures/demo.jsonl --repo "$R" --out receipt.redline.json
python3 -m redline.cli verify receipt.redline.json --repo "$R"