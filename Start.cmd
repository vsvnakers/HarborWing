@echo off
cd /d "%~dp0"
python -c "import yaml, tkinter" >nul 2>&1
if errorlevel 1 (
    echo Python 3.11+ with Tk and PyYAML required. Run python -m pip install -r requirements.txt
    pause
    exit /b 1
)
if not exist "build\view\WingView.exe" python scripts\build_view.py
start "" pythonw.exe "%~dp0HarborWing.pyw"
