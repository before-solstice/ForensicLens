@echo off
cd /d "%~dp0"
python -m forensic_lens.gui
if errorlevel 1 (
  echo Check Python and dependencies: python -m pip install -r requirements.txt
  pause
)
