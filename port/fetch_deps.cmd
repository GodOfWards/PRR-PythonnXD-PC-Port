@echo off
rem PRR: new file (Project Resurrection, 2026-11-30, issue #1223).
rem PRR: Fetches the pinned dependencies (third_party.lock.json) into
rem PRR: third_party\ and checks their SHA-256. Needs Python 3.8+ and git.
rem PRR: Arguments go to fetch_deps.py, e.g. "fetch_deps.cmd verify" or
rem PRR: "fetch_deps.cmd --replace".
setlocal
set "PY=py -3"
where py >nul 2>nul || set "PY=python"
%PY% "%~dp0fetch_deps.py" %*
exit /b %errorlevel%
