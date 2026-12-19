@echo off
cd /d "%~dp0"
if /i "%1"=="test" goto test
if /i "%1"=="docker" goto docker
if /i "%1"=="local" set BALLOT_LOCAL=1
python -m streamlit run app.py --server.address 127.0.0.1
exit /b %errorlevel%
:test
python -m pytest tests -q && python tests/ui_smoke.py
exit /b %errorlevel%
:docker
docker build -t cryptoballot . && docker run --rm -p 127.0.0.1:8501:8501 cryptoballot
