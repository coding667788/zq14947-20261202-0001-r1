# -*- coding: utf-8 -*-
"""判定器入口脚本：在 -I 隔离模式下自定位项目根目录后转调引擎。

用法：
    python -I run_chaincheck.py <场景.json> [--json-out OUT] [--report-out OUT]
"""

import os
import sys

# Windows 控制台/管道默认按本地代码页编码，显式切到 UTF-8，避免中文报告乱码
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from certchain.chaincheck import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
