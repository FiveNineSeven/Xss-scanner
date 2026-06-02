"""
Xsscaner UI Launcher
Quick start script for launching the Xsscaner Web UI
"""

import os
import sys
import webbrowser
import time
import subprocess
from pathlib import Path

def check_dependencies():
    """Check if required dependencies are installed"""
    try:
        import fastapi
        import uvicorn
        return True
    except ImportError as e:
        print("错误: 缺少必要的依赖")
        print(f"详情: {e}")
        print("\n请运行以下命令安装依赖:")
        print("  pip install fastapi uvicorn python-multipart")
        return False

def check_ui_files():
    """Check if UI files exist"""
    required_files = [
        "templates/index.html",
        "static/css/app.css",
        "static/js/api.js",
        "static/js/components.js",
        "static/js/app.js"
    ]
    missing = []
    for file in required_files:
        if not Path(file).exists():
            missing.append(file)
    if missing:
        print("错误: 缺少 UI 文件:")
        for f in missing:
            print(f"  - {f}")
        return False
    return True

def main():
    print("=" * 60)
    print("Xsscaner Web UI 启动器")
    print("=" * 60)

    # Check dependencies
    if not check_dependencies():
        sys.exit(1)

    # Check UI files
    if not check_ui_files():
        sys.exit(1)

    # Configuration
    host = "127.0.0.1"
    port = 8000
    ui_url = f"http://localhost:{port}"

    print(f"\n正在启动 Xsscaner API 服务器...")
    print(f"地址: {ui_url}")
    print(f"按 Ctrl+C 停止服务器\n")

    # Open browser after a short delay
    def open_browser():
        time.sleep(1.5)
        webbrowser.open(ui_url)

    import threading
    browser_thread = threading.Thread(target=open_browser, daemon=True)
    browser_thread.start()

    # Start server
    try:
        import uvicorn
        uvicorn.run(
            "api_server:app",
            host=host,
            port=port,
            log_level="info"
        )
    except KeyboardInterrupt:
        print("\n服务器已停止")
    except Exception as e:
        print(f"启动失败: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
