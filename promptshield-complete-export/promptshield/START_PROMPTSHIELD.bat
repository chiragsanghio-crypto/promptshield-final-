@echo off
cd /d "%~dp0"

where python >nul 2>nul
if %ERRORLEVEL%==0 (
    echo Starting PromptShield Python Backend & Website...
    python run_ui.py
    goto :eof
)

echo Python not found. Starting PromptShield Java 11 Backend & Website...
javac -encoding UTF-8 PromptShieldEngine.java PromptShieldWebServer.java
if %ERRORLEVEL% NEQ 0 (
    echo Failed to compile Java backend. Opening static website...
    start "" "%~dp0promptshield\static\website.html"
    goto :eof
)
java -Dport=8000 -Dopen=true PromptShieldWebServer
