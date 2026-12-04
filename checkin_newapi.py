#!/usr/bin/env python3
"""AnyRouter 新版 NewAPI 签到脚本（session refresh 认证路径）。

适用于 GitHub OAuth 登录的账号（库中无密码，账密登录不可用）：
  new_api_refresh 会话 Cookie -> POST /api/user/auth/refresh -> 短期 Bearer
  -> GET /api/user/checkin 查询当日状态 -> POST /api/user/checkin 执行签到

账号配置（ANYROUTER_ACCOUNTS secret）：
  [
    {
      "name": "AnyRouter 主账号",
      "cookies": { "new_api_refresh": "<30 天会话 Cookie 值>" }
    }
  ]
"""

import asyncio
import json
import os
import sys
from datetime import datetime

import httpx

DOMAIN = 'https://anyrouter.top'
REFRESH_COOKIE = 'new_api_refresh'
REFRESH_PATH = '/api/user/auth/refresh'
CHECKIN_PATH = '/api/user/checkin'
SELF_PATH = '/api/user/self'
WAF_COOKIE_NAMES = ['acw_tc', 'cdn_sec_tc', 'acw_sc__v2']

HEADERS = {
	'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36',
	'Accept': 'application/json, text/plain, */*',
	'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8',
	'Referer': DOMAIN + '/',
	'Origin': DOMAIN,
}


def load_accounts():
	"""解析 ANYROUTER_ACCOUNTS，要求 cookies 中含 new_api_refresh"""
	raw = os.getenv('ANYROUTER_ACCOUNTS', '').strip()
	if not raw:
		print('ERROR: ANYROUTER_ACCOUNTS environment variable not found')
		return None

	try:
		data = json.loads(raw)
	except json.JSONDecodeError as e:
		print(f'ERROR: ANYROUTER_ACCOUNTS JSON 解析失败: {e}')
		return None

	if not isinstance(data, list) or not data:
		print('ERROR: Account configuration must be a non-empty array [{}]')
		return None

	accounts = []
	for i, item in enumerate(data):
		if not isinstance(item, dict):
			print(f'ERROR: Account {i + 1} must be a JSON object')
			return None

		cookies = item.get('cookies') or {}
		if isinstance(cookies, str):
			cookies = dict(pair.split('=', 1) for pair in cookies.split(';') if '=' in pair)

		if REFRESH_COOKIE not in cookies or not cookies[REFRESH_COOKIE]:
			print(f'ERROR: Account {i + 1} cookies must contain a non-empty "{REFRESH_COOKIE}"')
			return None

		accounts.append({
			'name': (item.get('name') or f'Account {i + 1}').strip() or f'Account {i + 1}',
			'cookies': cookies,
		})

	return accounts


async def get_waf_cookies():
	"""无头浏览器访问登录页，获取 Cloudflare WAF cookies"""
	from cloakbrowser import launch_async

	print('[PROCESSING] Starting browser to get WAF cookies...')
	browser = await launch_async(headless=True)
	try:
		page = await browser.new_page()
		await page.goto(f'{DOMAIN}/login', wait_until='domcontentloaded')

		waf = {}
		for _ in range(20):
			cookies = await page.context.cookies()
			waf = {c['name']: c['value'] for c in cookies if c.get('name') in WAF_COOKIE_NAMES}
			if all(waf.get(name) for name in WAF_COOKIE_NAMES):
				break
			await page.wait_for_timeout(500)

		await browser.close()
		if not all(waf.get(name) for name in WAF_COOKIE_NAMES):
			print(f'[FAILED] Missing WAF cookies: {[n for n in WAF_COOKIE_NAMES if not waf.get(n)]}')
			return None

		print(f'[SUCCESS] Got {len(waf)} WAF cookies')
		return waf

	except Exception as e:
		print(f'[FAILED] Error while getting WAF cookies: {e}')
		await browser.close()
		return None


def refresh_access_token(client, account_name, cookies):
	"""会话 Cookie 换短期 Bearer token，返回 (token, error)"""
	print(f'[NETWORK] {account_name}: Refreshing access token via {REFRESH_PATH}')

	try:
		response = client.post(
			f'{DOMAIN}{REFRESH_PATH}',
			headers={**HEADERS, 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest'},
			timeout=30,
		)

		if response.status_code != 200:
			return None, f'HTTP {response.status_code}'

		result = response.json()
		if not result.get('success'):
			return None, result.get('message') or result.get('msg') or 'refresh failed'

		token = (result.get('data') or {}).get('access_token')
		if not token:
			return None, 'access_token missing in refresh response'

		print(f'[SUCCESS] {account_name}: Got access token (Bearer)')
		return token, None

	except Exception as e:
		return None, f'{type(e).__name__}: {str(e)[:80]}'


def get_user_info(client, account_name, token):
	"""Bearer 查询用户信息，返回 (info, error)"""
	try:
		response = client.get(
			f'{DOMAIN}{SELF_PATH}',
			headers={**HEADERS, 'Authorization': f'Bearer {token}'},
			timeout=30,
		)

		if response.status_code != 200:
			return None, f'HTTP {response.status_code}'

		result = response.json()
		if not result.get('success'):
			return None, result.get('message') or 'user info query failed'

		user_data = result.get('data') or {}
		return {
			'quota': round(user_data.get('quota', 0) / 500000, 2),
			'used': round(user_data.get('used_quota', 0) / 500000, 2),
		}, None

	except Exception as e:
		return None, f'{type(e).__name__}: {str(e)[:80]}'


def get_checkin_status(client, account_name, token):
	"""查询当日签到状态，返回 (stats, error)"""
	try:
		response = client.get(
			f'{DOMAIN}{CHECKIN_PATH}',
			headers={**HEADERS, 'Authorization': f'Bearer {token}'},
			timeout=30,
		)

		if response.status_code != 200:
			return None, f'HTTP {response.status_code}'

		result = response.json()
		if not result.get('success'):
			return None, result.get('message') or 'checkin status query failed'

		stats = (result.get('data') or {}).get('stats') or {}
		print(
			f'[INFO] {account_name}: Check-in status - '
			f'checked_in_today={stats.get("checked_in_today")}, '
			f'checkin_count={stats.get("checkin_count")}'
		)
		return stats, None


except Exception as e:
	return None, f'{type(e).__name__}: {str(e)[:80]}'


def execute_check_in(client, account_name, token):
	"""POST /api/user/checkin 执行签到"""
	print(f'[NETWORK] {account_name}: Executing check-in (new API)')

	try:
		response = client.post(
			f'{DOMAIN}{CHECKIN_PATH}',
			headers={
				**HEADERS,
				'Authorization': f'Bearer {token}',
				'Content-Type': 'application/json',
				'X-Requested-With': 'XMLHttpRequest',
			},
			timeout=30,
		)

		print(f'[RESPONSE] {account_name}: Response status code {response.status_code}')

		if response.status_code != 200:
			print(f'[FAILED] {account_name}: Check-in failed - HTTP {response.status_code}')
			return False

		result = response.json()
		if result.get('success'):
			print(f'[SUCCESS] {account_name}: Check-in successful!')
			return True

		error_msg = result.get('message') or result.get('msg') or 'Unknown error'
		if 'turnstile' in error_msg.lower():
			print(f'[FAILED] {account_name}: Check-in blocked by Turnstile captcha - {error_msg}')
			return False

		if any(k in error_msg.lower() for k in ['已经签到', '已签到', '重复签到', 'already checked', 'already signed', 'checked in today']):
			print(f'[SUCCESS] {account_name}: Already checked in today')
			return True

		print(f'[FAILED] {account_name}: Check-in failed - {error_msg}')
		return False


except Exception as e:
	print(f'[FAILED] {account_name}: Check-in request error - {str(e)[:80]}')
	return False


async def main():
	print('[SYSTEM] AnyRouter new-API check-in script started (session refresh auth)')
	print(f'[TIME] Execution time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')

	accounts = load_accounts()
	if not accounts:
		print('[FAILED] Unable to load account configuration, program exits')
		sys.exit(1)

	print(f'[INFO] Found {len(accounts)} account configuration(s)')

	results = []
	success_count = 0

	for account in accounts:
		account_name = account['name']
		print(f'\n[PROCESSING] Starting to process {account_name}')

		waf_cookies = await get_waf_cookies()
		if not waf_cookies:
			results.append(f'[FAIL] {account_name}: unable to get WAF cookies')
			continue

		cookies = {**waf_cookies, **account['cookies']}

		try:
			with httpx.Client(http2=True, timeout=30.0) as client:
				client.cookies.update(cookies)

				token, token_error = refresh_access_token(client, account_name, cookies)
				if not token:
					results.append(f'[FAIL] {account_name}: token refresh failed - {token_error}')
					continue

				info_before, info_error = get_user_info(client, account_name, token)
				if info_before:
					print(f':money: {account_name} Current balance: ${info_before["quota"]}, Used: ${info_before["used"]}')
				else:
					print(f'[WARN] {account_name}: user info query failed - {info_error}')

				stats, stats_error = get_checkin_status(client, account_name, token)
				if stats is not None and stats.get('checked_in_today'):
					print(f'[SUCCESS] {account_name}: Already checked in today')
					success = True
				elif stats is not None:
					success = execute_check_in(client, account_name, token)
				else:
					print(f'[WARN] {account_name}: status query failed ({stats_error}); attempting check-in anyway')
					success = execute_check_in(client, account_name, token)

				info_after, _ = get_user_info(client, account_name, token)
				if info_after:
					print(f':money: {account_name} Current balance: ${info_after["quota"]}, Used: ${info_after["used"]}')

				if success:
					success_count += 1
				results.append(f'[{"SUCCESS" if success else "FAIL"}] {account_name}')

		except Exception as e:
			print(f'[FAILED] {account_name}: unexpected error - {str(e)[:80]}')
			results.append(f'[FAIL] {account_name}: unexpected error')

	total = len(accounts)
	print('\n[STATS] Check-in result statistics:')
	print(f'[SUCCESS] Success: {success_count}/{total}')
	print(f'[FAIL] Failed: {total - success_count}/{total}')

	if success_count == total:
		print('[SUCCESS] All accounts check-in successful!')
	elif success_count > 0:
		print('[WARN] Some accounts check-in successful')
	else:
		print('[ERROR] All accounts check-in failed')
		sys.exit(1)

	sys.exit(0)


if __name__ == '__main__':
	asyncio.run(main())
