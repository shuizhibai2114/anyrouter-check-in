#!/usr/bin/env python3
"""兼容入口：新版 NewAPI 签到流程已移至 checkin_newapi.py。

旧版 checkin.py（session Cookie + /api/user/sign_in）因站点升级已失效，
且其登录依赖邮箱密码，对 GitHub OAuth 账号不可用，故由 checkin_newapi.py
（new_api_refresh 会话 Cookie -> refresh -> Bearer -> /api/user/checkin）取代。

直接运行本文件等价于运行 checkin_newapi.py。
"""

import os
import runpy

os.chdir(os.path.dirname(os.path.abspath(__file__)))
runpy.run_path('checkin_newapi.py', run_name='__main__')
