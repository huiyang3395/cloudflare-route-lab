@echo off
chcp 65001 >nul
setlocal
cd /d %~dp0
echo === Cloudflare 线路实验室 Windows 打包 ===
where py >nul 2>nul
if %errorlevel%==0 (set PY=py -3) else (set PY=python)
%PY% --version || (echo 未找到 Python，请安装 Python 3.11+ 并勾选 Add to PATH & pause & exit /b 1)
if not exist .venv (
  %PY% -m venv .venv || (echo 创建虚拟环境失败 & pause & exit /b 1)
)
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
python -m pip install -r requirements-build.txt || (echo 安装 PyInstaller 失败 & pause & exit /b 1)
python tools\make_icon.py
python main.py --self-test || (echo 自检失败，停止打包 & pause & exit /b 1)
python -m PyInstaller --noconfirm --clean --onefile --noconsole ^
  --name CloudflareRouteLab --icon assets\app.ico ^
  --add-data "assets\app.ico;assets" main.py || (echo 打包失败 & pause & exit /b 1)
copy /Y README.md dist\使用说明.md >nul
echo.
echo 打包完成：dist\CloudflareRouteLab.exe
echo 双击即可运行；数据保存在 %%LOCALAPPDATA%%\CloudflareRouteLab
pause
endlocal
