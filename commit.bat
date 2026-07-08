@echo off
rem ── remctl quick commit & push ──────────────────────────────────────────
rem Run this from the project folder (or double-click it). It stages all
rem changes, commits them, and pushes to origin/master. Secrets in .env
rem are excluded via .gitignore and will NOT be committed.

cd /d "%~dp0"

git add -A
git diff --cached --quiet
if %errorlevel%==0 (
    echo Nothing to commit.
    goto :eof
)

set "MSG=remctl update: %date% %time%"
git commit -m "%MSG%"
git push origin master
