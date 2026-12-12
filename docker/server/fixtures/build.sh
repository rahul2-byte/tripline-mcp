#!/bin/sh
# Bakes per-server fixtures at image build time (no recorder change needed). Deterministic content.
# Layout: /workspace (world-writable tree, copied from workspace/), /repo (git, only if git exists),
# /workspace/test.db (sqlite, only if python3 exists). Everything is chmod a+rwX so the unprivileged
# server uid (host uid) can write scratch data.
set -e
mkdir -p /workspace && cp -r /opt/fixtures/workspace/. /workspace/
mkdir -p /workspace/scratch && cp /opt/fixtures/scratch-seed/* /workspace/scratch/
if command -v git >/dev/null 2>&1; then
  git config --system --add safe.directory '*'
  mkdir -p /repo && cd /repo && git init -q -b main
  export GIT_AUTHOR_NAME=Fixture GIT_AUTHOR_EMAIL=fixture@example.com \
         GIT_COMMITTER_NAME=Fixture GIT_COMMITTER_EMAIL=fixture@example.com
  echo "print('hello')" > app.py; echo "# Fixture repo" > README.md
  git add . && GIT_AUTHOR_DATE="2026-01-01T00:00:00Z" GIT_COMMITTER_DATE="2026-01-01T00:00:00Z" git commit -q -m "initial commit"
  echo "print('hello world')" > app.py
  git add . && GIT_AUTHOR_DATE="2026-01-02T00:00:00Z" GIT_COMMITTER_DATE="2026-01-02T00:00:00Z" git commit -q -m "greet the world"
  echo "wip" > wip.txt   # untracked file so git_status has content
  chmod -R a+rwX /repo
fi
if command -v python3 >/dev/null 2>&1; then
  python3 - <<'PY'
import sqlite3
c = sqlite3.connect("/workspace/test.db")
c.execute("create table fruit(id integer primary key, name text, qty integer)")
c.executemany("insert into fruit(name, qty) values (?, ?)", [("apple", 3), ("banana", 5), ("cherry", 7)])
c.commit(); c.close()
PY
fi
chmod -R a+rwX /workspace
