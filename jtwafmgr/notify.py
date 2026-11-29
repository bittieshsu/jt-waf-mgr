"""Notifications: e-mail and chat channels (Telegram, Microsoft Teams, Slack, Discord, Zulip, Nextcloud Talk and
a signed generic webhook) for the events people must hear about, and reminders of open alerts.

  Audit.log(...) -> event_of() -> one `notifications` row per channel (pending) + a request file
  jt-waf-mgr-notify.service (path unit, one-minute timer) -> run() -> sent | retried | failed | suppressed

- The web service never connects out: it only queues rows. Sending happens in the notify unit.
- A message is rendered when it is sent, from the stored details, in the configured language. Values that may
  come from outside (user names, addresses, paths, host names, what the language model wrote) are always shown
  as code or escaped for the channel: never as markup, never as a mention, never as a link.
- Bot tokens, webhook URLs and passwords are write-only settings; recorded errors never contain them.
- A failed delivery is retried after 1, 5 and 15 minutes, then recorded as failed (audit notify.failed). Each
  channel sends at most notify.max_per_hour messages an hour; the rest are recorded as suppressed.
"""
import base64
import datetime
import email.message
import email.utils
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import smtplib
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from . import __version__, util

CHANNELS = ('email', 'telegram', 'teams', 'slack', 'discord', 'zulip', 'nextcloud', 'webhook')
REQUEST_FILE = 'notify.request'
BACKOFF = (60, 300, 900)            # seconds before the 2nd, 3rd and 4th attempt
DEDUP_SECONDS = 600
KEEP_DAYS = 90
TIMEOUT = 15
TELEGRAM_API = 'https://api.telegram.org'    # tests point this at a local server
SEVERITIES = ('critical', 'warning', 'info', 'success')

# event -> (category, severity, on by default). The matrix (Settings > Notifications) decides per channel.
EVENTS = {
    'alert.created': ('alerts', 'warning', True),
    'alert.reminder': ('alerts', 'warning', True),
    'integrity.audit_chain_failed': ('security', 'critical', True),
    'integrity.audit_chain_failed_recovered': ('security', 'success', True),
    'integrity.program_failed': ('security', 'critical', True),
    'integrity.program_failed_recovered': ('security', 'success', True),
    'config.changed_outside': ('security', 'critical', True),
    'change.apply_blocked_drift': ('security', 'critical', True),
    'auth.step_up_locked': ('security', 'critical', True),
    'account.locked': ('security', 'warning', True),
    'totp.disabled': ('security', 'warning', True),
    'change.awaiting_approval': ('changes', 'info', True),
    'change.check_failed': ('changes', 'warning', True),
    'change.applied': ('changes', 'success', True),
    'change.auto_nginx': ('changes', 'warning', True),
    'change.apply_failed': ('changes', 'critical', True),
    'change.rejected': ('changes', 'info', False),
    'change.rollback_requested': ('changes', 'warning', True),
    'report.daily': ('system', 'info', True),
    'report.review': ('analysis', 'info', True),
    'analyst.proposals': ('analysis', 'info', True),
    'analyst.failed': ('analysis', 'warning', True),
    'intel.new_threats': ('analysis', 'warning', True),
    'intel.failed': ('analysis', 'warning', True),
    'backup.failed': ('system', 'critical', True),
    'system.version_changed': ('system', 'info', True),
    'waf.paused': ('system', 'critical', True),
    'waf.resumed': ('system', 'warning', True),
    'waf.still_paused': ('system', 'warning', True),
    'waf.pause_apply_failed': ('system', 'critical', True),
    'change.result_error': ('changes', 'critical', True),
    'user.created': ('accounts', 'info', False),
    'token.created': ('accounts', 'info', False),
    'settings.changed': ('system', 'info', False),
}
TEST_EVENT = 'notify.test'

# --- texts (three languages; values are inserted as data, never as markup) ---------------------------------

TEXT = {
    'zh-TW': {
        'alert.created': '新的待處理警示：{kind}',
        'alert.reminder': '還有 {open} 個警示待處理',
        'integrity.audit_chain_failed': '稽核記錄的雜湊鏈驗證失敗',
        'integrity.audit_chain_failed_recovered': '稽核記錄的雜湊鏈驗證恢復正常',
        'integrity.program_failed': '程式檔案與簽章清單不符',
        'integrity.program_failed_recovered': '程式檔案驗證恢復正常',
        'config.changed_outside': 'nginx / ModSecurity 設定被 jt-waf-mgr 以外的方式修改',
        'change.apply_blocked_drift': '套用已停止：受管理的規則檔被外部修改',
        'auth.step_up_locked': '一次性驗證碼錯誤太多次，已暫停驗證',
        'account.locked': '帳號因登入失敗太多次被鎖定',
        'totp.disabled': '帳號的雙因素驗證被關閉',
        'change.awaiting_approval': '變更 #{change_id} 檢查通過，等待核准',
        'change.check_failed': '變更 #{change_id} 檢查沒有通過',
        'change.applied': '變更 #{change_id} 已套用（版本 {version}）',
        'change.auto_nginx': 'nginx 安全更新已自動核准，開始套用：變更 #{change_id}',
        'change.apply_failed': '變更 #{change_id} 套用失敗',
        'change.rejected': '變更 #{change_id} 被退回',
        'change.rollback_requested': '已要求退回版本（變更 #{change_id}）',
        'analyst.proposals': '事件分析提出 {n} 筆變更',
        'analyst.failed': '事件分析執行失敗',
        'backup.failed': '資料庫備份失敗',
        'system.version_changed': 'jt-waf-mgr 版本變更：{previous} → {current}',
        'waf.paused': 'WAF 已暫停 (只偵測、不封鎖)：{what}',
        'waf.resumed': 'WAF 已恢復：{what}',
        'waf.still_paused': '提醒：WAF 仍在暫停中 (只偵測、不封鎖)：{what}',
        'waf.pause_apply_failed': 'WAF 暫停或恢復沒有套用成功：{what}',
        'change.result_error': '變更 #{change_id} 的套用結果無法記錄：檔案可能已寫入，請檢查版本頁',
        'user.created': '新增帳號',
        'token.created': '新增 API 權杖',
        'settings.changed': '設定已變更',
        'report.daily': '每日摘要（{day}）',
        'f.events': '事件',
        'f.blocked': '封鎖',
        'f.logged': '只記錄',
        'f.sources': '外部來源',
        'f.top_hosts': '事件最多的站台',
        'f.top_rules': '命中最多的規則',
        'f.open_alerts': '待處理警示',
        'report.review': 'WAF 定期檢討（{window}）',
        'rv.ok': '沒有誤封鎖的跡象。',
        'rv.attention': '有 {n} 項要看一下。',
        'intel.new_threats': '威脅情報：找到 {n} 個新的漏洞',
        'intel.failed': '威脅情報搜尋失敗',
        'f.threat': '漏洞',
        'f.threats_total': '新漏洞數',
        'k.exploited_vulnerability': '已被利用的漏洞',
        'th.exploited': '已被利用',
        'th.affects': '影響本站的版本',
        'th.maybe': '不確定是否影響',
        'r.aff_yes': '影響本站的版本',
        'r.aff_maybe': '可能影響本站',
        'r.ver_unknown': ' (本站版本未知)',
        'r.intel_urgent': '{sw} 的 {cve} 已被利用，{affects}{vu}：請盡快更新軟體，或決定是否加上預防規則。',
        'r.intel_check': '{sw} 的 {cve} 已被利用，但只在特定條件下才會受影響{vu}；無法確認本站是否符合，請確認是否適用。',
        'r.intel_elsewhere': '{cve} 已被利用，但 NVD 只列出 {products}，沒有 {product}：可能歸錯產品，請確認後標記不適用。',
        'r.intel_built_on': '{cve} 已被利用；漏洞在 {product} 所用的 {tech}，本站不知道那台主機的 {tech} 版本：請確認主機上的 {tech} 已更新，並重新啟動執行中的 {tech} 程序或重建容器映像；只看命令列的版本不夠。{patch}',
        'r.intel_tech_hit': '{cve} 已被利用；漏洞在 {product} 所用的 {tech}，後端主機回報執行中的 {tech} 是 {versions}，在受影響的範圍內：請更新那台主機的 {tech}，並重新啟動執行中的 {tech} 程序。{patch}',
        'r.llm_truncated': '模型的回答超過輸出上限，加大上限重試到最大值仍被截斷：請換思考較少的模型，或在 LLM 伺服器關閉 JSON 回答的思考。',
        'r.intel_patched': '虛擬修補 (規則 {rule}) 已在封鎖這種攻擊。',
        'r.crs_update': 'OWASP CRS {v} 已下載並驗證 (目前安裝 {installed})：請在 CRS 頁用沙箱比對後提出並核准。',
        'r.blocks_full': 'IP 封鎖清單已滿 ({max} 筆)，新的封鎖會被拒絕。',
        'r.blocks_apply_failed': 'IP 封鎖清單寫入失敗：{summary}',
        'r.countries_apply_failed': '國家清單寫入失敗：{summary}',
        'r.traffic_spike': '{at} 起的一小時有 {n} 個請求，是平常每小時 {usual} 個的 {factor} 倍。',
        'r.traffic_errors': '{at} 起的一小時 {n} 個請求中有 {s5xx} 個回 5xx ({percent}%)。',
        'r.intel_search_empty': '威脅情報的 {of} 次搜尋中有 {n} 次沒有任何網頁結果：搜尋服務 ({service}) 沒有在搜尋，這一輪只看了可以直接讀取的網站。請檢查搜尋服務。',
        'r.intel_release': '{product} 預定 {at} 發布安全更新{ids}：{title}。本站用到它的應用：{products}。發布後會自動再搜尋一次。{mit}',
        'r.intel_release_mit': '暫時處置：{m}',
        'r.intel_distro': '{sw} 的 {cve} 已被利用，但這是發行版的套件，修正常會移植到原本的版本號；本機找不到可確認的修改記錄，請以發行版的安全公告為準。',
        'r.nginx_security': 'nginx {v} 有 {n} 個安全問題出在本站設定有用到的功能 ({cves})。WAF 規則封鎖不了這類問題：請更新 nginx。{ready}',
        'r.nginx_ready': '更新到 {v} 已準備好 (ModSecurity 模組已用它驗證過)。',
        'r.backend_security': '站台 {sites} 的後端主機跑 nginx {v}，nginx.org 公告列出 {n} 個安全問題 ({cves})。那台主機不由這裡更新：請在該主機更新 nginx；如果是發行版的套件，可能已經回補修正，請以發行版公告為準。',
        'r.intel_patch': '{sw} 的 {cve} 已被利用，{affects}{vu}，但預先防護規則沒有生效：請更新軟體，或決定要不要用規則。',
        'r.intel_remove': '{product} 已更新為 {now} (寫 {cve} 的預先防護規則時是 {was})：確認新版已修補後，移除規則 {rule_id}。',
        'f.conditions': '前提條件',
        'f.rv_events': '事件',
        'f.rv_counts': '{events}（封鎖 {blocked}、只記錄 {logged}）',
        'f.rv_suspects': '可能誤封鎖',
        'f.rv_score_only': '只靠分數封鎖',
        'f.rv_internal_new': '新的內部命中',
        'f.rv_not_refused': '外部攻擊未被封鎖',
        'f.rv_done': '本輪自動處理',
        'f.rv_done_v': '套用 {applied} 筆變更、新封鎖 IP {blocks} 個、分析提案 {proposals} 筆',
        'f.rv_waiting': '等人處理',
        'f.rv_waiting_v': '警示 {alerts}、待核准變更 {approvals}',
        'f.rv_focus': '重點站台 {host}',
        'f.rv_focus_v': '事件 {events}（封鎖 {blocked}）、外部攻擊未封鎖 {open}、登入路徑 {login}、請求 {requests}、429 {s429}',
        'f.rv_focus_rest': '其他重點站台',
        'f.rv_focus_rest_v': '{n} 個,沒有異常',
        'f.rv_not_through': '沒得手的外部攻擊',
        'f.rv_not_through_v': '站台回 4xx {a} 筆、只拿到轉址 {b} 筆',
        'f.rv_repeat': '反覆登入的外部來源',
        'f.rv_groups': '{n} 組',
        'f.applied': '已套用的變更',
        'f.proposed': '事件分析提案',
        'f.vs': '前 24 小時',
        'notify.test': '測試通知',
        'notify.test_text': '這是 jt-waf-mgr 的測試通知，收到表示這個管道設定正確。',
        'open': '前往檢視',
        'f.change': '變更', 'f.kind': '類型', 'f.direction': '方向', 'f.rule': '規則', 'f.by': '提出者',
        'f.until': '到期', 'f.until_resumed': '直到手動恢復', 'f.reason': '理由', 'f.user': '帳號', 'f.src_ip': '來源', 'f.failures': '失敗次數', 'f.minutes': '鎖定分鐘',
        'f.purpose': '用途', 'f.files': '檔案', 'f.cause': '來源判斷', 'f.problem': '問題', 'f.step': '失敗步驟',
        'f.version': '版本', 'f.run': '分析', 'f.proposals': '提案', 'f.error': '錯誤', 'f.file': '檔案',
        'f.key': '設定', 'f.target': '對象', 'f.alert': '警示', 'f.severity': '嚴重度', 'f.path': '路徑',
        'f.host': '站台', 'f.count': '次數', 'f.since': '開始', 'f.node': '節點', 'f.channel': '管道',
        'f.items': '項目', 'f.state': '狀態',
        'f.outcome': '結果', 'f.last': '最近一次', 'a.more_sources': '另有 {n} 個來源', 'a.times': '{n} 次',
        'a.blocked_now': 'IP 已封鎖中', 'a.more_sites': '另 {n} 個', 'a.all_blocked': '全部封鎖', 'a.none_blocked': '沒有封鎖',
        'a.some_blocked': '部分封鎖', 'a.counts': '封鎖 {b}，放行且網站回了內容 (2xx) {p}，放行但沒有送出內容 {o}',
        'dir.tighten': '加強', 'dir.loosen': '放寬', 'dir.neutral': '不變',
        'k.attack_in_progress': '攻擊進行中', 'k.attack_passed': '攻擊可能沒被封鎖', 'k.false_positive': '誤判影響使用者',
        'k.integrity': '完整性問題', 'k.config_outside': '設定被外部修改', 'k.apply_failed': '套用失敗',
        'k.backup_failed': '備份失敗', 'k.auth_attack': '驗證遭到攻擊', 'k.other': '其他',
    },
    'en': {
        'alert.created': 'New alert to follow up: {kind}',
        'alert.reminder': '{open} alerts are still open',
        'integrity.audit_chain_failed': 'Audit trail hash chain check failed',
        'integrity.audit_chain_failed_recovered': 'Audit trail hash chain check is fine again',
        'integrity.program_failed': 'Program files do not match the signed manifest',
        'integrity.program_failed_recovered': 'Program file check is fine again',
        'config.changed_outside': 'nginx / ModSecurity configuration changed outside jt-waf-mgr',
        'change.apply_blocked_drift': 'Apply stopped: managed rule files were changed outside',
        'auth.step_up_locked': 'Too many wrong one-time codes: verification paused',
        'account.locked': 'Account locked after too many failed sign-ins',
        'totp.disabled': 'Two-factor authentication turned off for an account',
        'change.awaiting_approval': 'Change #{change_id} passed its checks and awaits approval',
        'change.check_failed': 'Change #{change_id} did not pass its checks',
        'change.applied': 'Change #{change_id} applied (version {version})',
        'change.auto_nginx': 'nginx security update approved by itself and being applied: change #{change_id}',
        'change.apply_failed': 'Change #{change_id} failed to apply',
        'change.rejected': 'Change #{change_id} rejected',
        'change.rollback_requested': 'Rollback requested (change #{change_id})',
        'analyst.proposals': 'Event analysis proposed {n} changes',
        'analyst.failed': 'Event analysis failed',
        'backup.failed': 'Database backup failed',
        'system.version_changed': 'jt-waf-mgr version changed: {previous} → {current}',
        'waf.paused': 'WAF paused (detects only, refuses nothing): {what}',
        'waf.resumed': 'WAF resumed: {what}',
        'waf.still_paused': 'Reminder: the WAF is still paused (detects only, refuses nothing): {what}',
        'waf.pause_apply_failed': 'A WAF pause or resume was not applied: {what}',
        'change.result_error': 'The apply result of change #{change_id} was not recorded: the files may be written; check the versions page',
        'user.created': 'Account created',
        'token.created': 'API token created',
        'settings.changed': 'Setting changed',
        'report.daily': 'Daily report ({day})',
        'f.events': 'Events',
        'f.blocked': 'Blocked',
        'f.logged': 'Logged only',
        'f.sources': 'External sources',
        'f.top_hosts': 'Busiest sites',
        'f.top_rules': 'Most matched rules',
        'f.open_alerts': 'Open alerts',
        'report.review': 'WAF review ({window})',
        'rv.ok': 'No sign of anyone blocked by mistake.',
        'rv.attention': '{n} thing(s) to look at.',
        'intel.new_threats': 'Threat intelligence: {n} new vulnerabilities',
        'intel.failed': 'Threat intelligence search failed',
        'f.threat': 'Vulnerability',
        'f.threats_total': 'New vulnerabilities',
        'k.exploited_vulnerability': 'exploited vulnerability',
        'th.exploited': 'exploited',
        'th.affects': 'affects the version here',
        'th.maybe': 'may affect this site',
        'r.aff_yes': 'affects the version here',
        'r.aff_maybe': 'may affect this site',
        'r.ver_unknown': ' (the version here is not known)',
        'r.intel_urgent': '{cve} in {sw} is exploited in the wild and {affects}{vu}: update the software soon, or decide on a precaution rule.',
        'r.intel_check': '{cve} in {sw} is exploited in the wild, but only under certain conditions{vu}; whether this site meets them could not be confirmed: check whether it applies.',
        'r.intel_elsewhere': '{cve} is exploited in the wild, but NVD lists only {products}, not {product}: probably attributed to the wrong product; check it and set it aside.',
        'r.intel_built_on': '{cve} is exploited in the wild; the flaw is in {tech}, which {product} is built on, and the {tech} version on its host is not known here: check that {tech} there is updated and that the running {tech} processes were restarted or the container image rebuilt; the command-line version alone does not tell. {patch}',
        'r.intel_tech_hit': '{cve} is exploited in the wild; the flaw is in {tech}, which {product} is built on, and the back-end host says the running {tech} is {versions}, inside the affected range: update {tech} on that host and restart the running {tech} processes. {patch}',
        'r.llm_truncated': 'The model\'s answer went past the output limit and was still cut short at the largest limit: use a model that thinks less, or turn thinking off for JSON answers on the LLM server.',
        'r.intel_patched': 'A virtual patch (rule {rule}) already refuses the attack.',
        'r.crs_update': 'OWASP CRS {v} is downloaded and verified (installed: {installed}); compare it in the sandbox and approve it on the CRS page.',
        'r.blocks_full': 'The IP block list is full ({max}); new blocks are refused.',
        'r.blocks_apply_failed': 'The IP block list could not be written: {summary}',
        'r.countries_apply_failed': 'The country lists could not be written: {summary}',
        'r.traffic_spike': '{n} requests in the hour from {at}, {factor} times the usual {usual} an hour.',
        'r.traffic_errors': '{s5xx} of {n} requests in the hour from {at} were answered 5xx ({percent}%).',
        'r.intel_search_empty': '{n} of {of} threat intelligence searches gave no web page: the search service ({service}) is not searching, and the run looked only at the pages it may read directly. Check the search service.',
        'r.intel_release': '{product} has announced a security release for {at}{ids}: {title}. Applications here built on it: {products}. It is searched for again once it is out.{mit}',
        'r.intel_release_mit': ' Interim advice: {m}',
        'r.intel_distro': '{cve} in {sw} is exploited in the wild, but this is a distribution\'s package: fixes are often backported without changing the upstream version, and no change log on this host confirms it; check the distribution\'s security advisory.',
        'r.nginx_security': 'nginx {v} has {n} security issue(s) in features this configuration uses ({cves}). WAF rules cannot refuse these: update nginx.{ready}',
        'r.nginx_ready': ' The update to {v} is ready (the ModSecurity module was verified with it).',
        'r.backend_security': 'The back-end host of {sites} runs nginx {v}, which nginx.org lists with {n} security issue(s) ({cves}). that host is not updated from here: update nginx there; a distribution package may already carry the fixes (see its advisories).',
        'r.intel_patch': '{cve} in {sw} is exploited in the wild and {affects}{vu}, but the precaution rule is not in force: update the software, or decide on a rule.',
        'r.intel_remove': '{product} is now {now} (it was {was} when the precaution rule for {cve} was written): check that the update fixes it, then remove rule {rule_id}.',
        'f.conditions': 'Conditions',
        'f.rv_events': 'Events',
        'f.rv_counts': '{events} (blocked {blocked}, logged {logged})',
        'f.rv_suspects': 'Possibly blocked by mistake',
        'f.rv_score_only': 'Blocked by the score alone',
        'f.rv_internal_new': 'New internal hits',
        'f.rv_not_refused': 'Outside attacks not refused',
        'f.rv_done': 'Done automatically',
        'f.rv_done_v': '{applied} change(s) applied, {blocks} IP(s) blocked, {proposals} analysis proposal(s)',
        'f.rv_waiting': 'Waiting for a person',
        'f.rv_waiting_v': 'alerts {alerts}, changes to approve {approvals}',
        'f.rv_focus': 'Focus site {host}',
        'f.rv_focus_v': 'events {events} (blocked {blocked}), outside attacks not refused {open}, login paths {login}, requests {requests}, 429 {s429}',
        'f.rv_focus_rest': 'Other focus sites',
        'f.rv_focus_rest_v': '{n}, nothing to look at',
        'f.rv_not_through': 'Outside attacks that got nothing',
        'f.rv_not_through_v': 'answered 4xx {a}, only redirected {b}',
        'f.rv_repeat': 'Outside sources logging in again and again',
        'f.rv_groups': '{n} group(s)',
        'f.applied': 'Changes applied',
        'f.proposed': 'Analysis proposals',
        'f.vs': 'previous 24 h',
        'notify.test': 'Test notification',
        'notify.test_text': 'This is a test notification from jt-waf-mgr: this channel is set up correctly.',
        'open': 'Open',
        'f.change': 'Change', 'f.kind': 'Kind', 'f.direction': 'Direction', 'f.rule': 'Rule', 'f.by': 'Proposed by',
        'f.until': 'Until', 'f.until_resumed': 'until resumed', 'f.reason': 'Reason', 'f.user': 'Account', 'f.src_ip': 'Source', 'f.failures': 'Failures',
        'f.minutes': 'Locked minutes', 'f.purpose': 'Purpose', 'f.files': 'Files', 'f.cause': 'Cause',
        'f.problem': 'Problem', 'f.step': 'Failed step', 'f.version': 'Version', 'f.run': 'Run',
        'f.proposals': 'Proposals', 'f.error': 'Error', 'f.file': 'File', 'f.key': 'Setting', 'f.target': 'Target',
        'f.alert': 'Alert', 'f.severity': 'Severity', 'f.path': 'Path', 'f.host': 'Site', 'f.count': 'Count',
        'f.since': 'Since', 'f.node': 'Node', 'f.channel': 'Channel', 'f.items': 'Items', 'f.state': 'State',
        'f.outcome': 'Outcome', 'f.last': 'Last seen', 'a.more_sources': '{n} more sources', 'a.times': '{n} times',
        'a.blocked_now': 'IP blocked now', 'a.more_sites': '{n} more', 'a.all_blocked': 'all blocked', 'a.none_blocked': 'not blocked',
        'a.some_blocked': 'partly blocked', 'a.counts': 'blocked {b}, let through and answered with content (2xx) {p}, let through with nothing served {o}',
        'dir.tighten': 'tightening', 'dir.loosen': 'loosening', 'dir.neutral': 'neutral',
        'k.attack_in_progress': 'attack in progress', 'k.attack_passed': 'attack may have passed',
        'k.false_positive': 'false positive affecting users', 'k.integrity': 'integrity problem',
        'k.config_outside': 'configuration changed outside', 'k.apply_failed': 'apply failed',
        'k.backup_failed': 'backup failed', 'k.auth_attack': 'attack on sign-in', 'k.other': 'other',
    },
    'ja': {
        'alert.created': '新しい対応待ちアラート：{kind}',
        'alert.reminder': '対応待ちのアラートが {open} 件あります',
        'integrity.audit_chain_failed': '監査記録のハッシュチェーン検証に失敗しました',
        'integrity.audit_chain_failed_recovered': '監査記録のハッシュチェーン検証が正常に戻りました',
        'integrity.program_failed': 'プログラムファイルが署名済みリストと一致しません',
        'integrity.program_failed_recovered': 'プログラムファイルの検証が正常に戻りました',
        'config.changed_outside': 'nginx / ModSecurity の設定が jt-waf-mgr 以外で変更されました',
        'change.apply_blocked_drift': '適用を停止：管理対象のルールファイルが外部で変更されました',
        'auth.step_up_locked': 'ワンタイムコードの誤りが多すぎるため検証を停止しました',
        'account.locked': 'サインイン失敗が多すぎるためアカウントがロックされました',
        'totp.disabled': 'アカウントの二要素認証が無効になりました',
        'change.awaiting_approval': '変更 #{change_id} は検査に合格し、承認待ちです',
        'change.check_failed': '変更 #{change_id} は検査に合格しませんでした',
        'change.applied': '変更 #{change_id} を適用しました（バージョン {version}）',
        'change.auto_nginx': 'nginx のセキュリティ更新を自動承認し、適用を開始しました：変更 #{change_id}',
        'change.apply_failed': '変更 #{change_id} の適用に失敗しました',
        'change.rejected': '変更 #{change_id} は却下されました',
        'change.rollback_requested': 'ロールバックが要求されました（変更 #{change_id}）',
        'analyst.proposals': 'イベント分析が {n} 件の変更を提案しました',
        'analyst.failed': 'イベント分析に失敗しました',
        'backup.failed': 'データベースのバックアップに失敗しました',
        'system.version_changed': 'jt-waf-mgr のバージョン変更：{previous} → {current}',
        'waf.paused': 'WAF を一時停止しました (検知のみ、ブロックしません)：{what}',
        'waf.resumed': 'WAF を再開しました：{what}',
        'waf.still_paused': 'お知らせ：WAF はまだ一時停止中です (検知のみ、ブロックしません)：{what}',
        'waf.pause_apply_failed': 'WAF の一時停止または再開を適用できませんでした：{what}',
        'change.result_error': '変更 #{change_id} の適用結果を記録できませんでした：ファイルは書き込まれている可能性があります。バージョンページを確認してください',
        'user.created': 'アカウントを作成しました',
        'token.created': 'API トークンを作成しました',
        'settings.changed': '設定が変更されました',
        'report.daily': '日次レポート（{day}）',
        'f.events': 'イベント',
        'f.blocked': 'ブロック',
        'f.logged': '記録のみ',
        'f.sources': '外部の送信元',
        'f.top_hosts': 'イベントの多いサイト',
        'f.top_rules': '一致の多いルール',
        'f.open_alerts': '対応待ちアラート',
        'report.review': 'WAF 定期レビュー（{window}）',
        'rv.ok': '誤ブロックの兆候はありません。',
        'rv.attention': '確認が必要な項目が {n} 件あります。',
        'intel.new_threats': '脅威インテリジェンス：新しい脆弱性 {n} 件',
        'intel.failed': '脅威インテリジェンスの検索に失敗',
        'f.threat': '脆弱性',
        'f.threats_total': '新しい脆弱性',
        'k.exploited_vulnerability': '悪用されている脆弱性',
        'th.exploited': '悪用あり',
        'th.affects': '当サイトのバージョンに影響',
        'th.maybe': '影響の可能性',
        'r.aff_yes': '当サイトのバージョンに影響します',
        'r.aff_maybe': '当サイトに影響する可能性があります',
        'r.ver_unknown': ' (当サイトのバージョン不明)',
        'r.intel_urgent': '{sw} の {cve} は悪用されており、{affects}{vu}：早めにソフトウェアを更新するか、予防ルールを決めてください。',
        'r.intel_check': '{sw} の {cve} は悪用されていますが、特定の条件でのみ影響します{vu}。当サイトが該当するかは確認できませんでした：該当するか確認してください。',
        'r.intel_elsewhere': '{cve} は悪用されていますが、NVD に記載されているのは {products} だけで {product} はありません。製品の割り当て誤りの可能性があります：確認してから対象外にしてください。',
        'r.intel_built_on': '{cve} は悪用されています。脆弱性は {product} が使う {tech} にあり、そのホストの {tech} のバージョンは不明です：ホストの {tech} が更新済みで、実行中の {tech} プロセスが再起動済み (またはコンテナイメージが再ビルド済み) か確認してください。コマンドラインのバージョンだけでは判断できません。{patch}',
        'r.intel_tech_hit': '{cve} は悪用されています。脆弱性は {product} が使う {tech} にあり、バックエンドホストが報告した実行中の {tech} は {versions} で、影響範囲に入っています：そのホストの {tech} を更新し、実行中の {tech} プロセスを再起動してください。{patch}',
        'r.llm_truncated': 'モデルの回答が出力の上限を超え、最大の上限でも切れました。考える量の少ないモデルに替えるか、LLM サーバーで JSON 回答時の思考を無効にしてください。',
        'r.intel_patched': '仮想パッチ (ルール {rule}) がこの攻撃をすでに拒否しています。',
        'r.crs_update': 'OWASP CRS {v} をダウンロードして検証しました (インストール済み：{installed})。CRS ページのサンドボックスで比較し、承認してください。',
        'r.blocks_full': 'IP ブロックリストが上限 ({max} 件) に達しました。新しいブロックは拒否されます。',
        'r.blocks_apply_failed': 'IP ブロックリストを書き込めませんでした：{summary}',
        'r.countries_apply_failed': '国リストを書き込めませんでした：{summary}',
        'r.traffic_spike': '{at} からの 1 時間で {n} 件のリクエスト。通常の 1 時間あたり {usual} 件の {factor} 倍です。',
        'r.traffic_errors': '{at} からの 1 時間で {n} 件中 {s5xx} 件が 5xx でした ({percent}%)。',
        'r.intel_search_empty': '脅威インテリジェンスの検索 {of} 回のうち {n} 回で Web ページが 1 件も得られませんでした。検索サービス ({service}) が検索していないため、この実行では直接読めるサイトだけを確認しました。検索サービスを確認してください。',
        'r.intel_release': '{product} は {at} にセキュリティリリースを予告しています{ids}：{title}。これを使うこのサイトのアプリケーション：{products}。公開後にもう一度自動で検索します。{mit}',
        'r.intel_release_mit': '暫定対処：{m}',
        'r.intel_distro': '{sw} の {cve} は悪用されていますが、ディストリビューションのパッケージです。修正は元のバージョン番号のまま取り込まれることが多く、このホストでは確認できる変更履歴が見つかりませんでした：ディストリビューションのセキュリティ情報で確認してください。',
        'r.nginx_security': 'nginx {v} には、この設定で使っている機能に {n} 件のセキュリティ問題があります ({cves})。WAF ルールでは拒否できません。nginx を更新してください。{ready}',
        'r.nginx_ready': ' {v} への更新は準備済みです (ModSecurity モジュールを検証済み)。',
        'r.backend_security': '{sites} のバックエンドホストで動いている nginx {v} には、nginx.org の公告で {n} 件のセキュリティ問題があります ({cves})。そのホストはここからは更新しません：そのホストで nginx を更新してください。ディストリビューションのパッケージなら修正がバックポート済みの場合があります (公告を確認してください)。',
        'r.intel_patch': '{sw} の {cve} は悪用されており、{affects}{vu}が、予防ルールが有効になっていません：ソフトウェアを更新するか、ルールを決めてください。',
        'r.intel_remove': '{product} は {now} に更新されました ({cve} の予防ルール作成時は {was})：更新で修正されたことを確認してから、ルール {rule_id} を削除してください。',
        'f.conditions': '前提条件',
        'f.rv_events': 'イベント',
        'f.rv_counts': '{events}（ブロック {blocked}、記録のみ {logged}）',
        'f.rv_suspects': '誤ブロックの可能性',
        'f.rv_score_only': 'スコアのみでブロック',
        'f.rv_internal_new': '新しい内部の一致',
        'f.rv_not_refused': '拒否されなかった外部攻撃',
        'f.rv_done': '自動で処理',
        'f.rv_done_v': '変更の適用 {applied} 件、IP ブロック {blocks} 件、分析の提案 {proposals} 件',
        'f.rv_waiting': '人の対応待ち',
        'f.rv_waiting_v': 'アラート {alerts}、承認待ちの変更 {approvals}',
        'f.rv_focus': '重点サイト {host}',
        'f.rv_focus_v': 'イベント {events}（ブロック {blocked}）、拒否されなかった外部攻撃 {open}、ログインパス {login}、リクエスト {requests}、429 {s429}',
        'f.rv_focus_rest': 'ほかの重点サイト',
        'f.rv_focus_rest_v': '{n} 件、異常なし',
        'f.rv_not_through': '成功しなかった外部攻撃',
        'f.rv_not_through_v': '4xx 応答 {a} 件、リダイレクトのみ {b} 件',
        'f.rv_repeat': 'ログインを繰り返す外部の送信元',
        'f.rv_groups': '{n} グループ',
        'f.applied': '適用した変更',
        'f.proposed': 'イベント分析の提案',
        'f.vs': '直前 24 時間',
        'notify.test': 'テスト通知',
        'notify.test_text': 'jt-waf-mgr からのテスト通知です。このチャネルは正しく設定されています。',
        'open': '表示する',
        'f.change': '変更', 'f.kind': '種類', 'f.direction': '方向', 'f.rule': 'ルール', 'f.by': '提案者',
        'f.until': '終了', 'f.until_resumed': '手動で再開するまで', 'f.reason': '理由', 'f.user': 'アカウント', 'f.src_ip': '送信元', 'f.failures': '失敗回数',
        'f.minutes': 'ロック（分）', 'f.purpose': '用途', 'f.files': 'ファイル', 'f.cause': '原因判定',
        'f.problem': '問題', 'f.step': '失敗した手順', 'f.version': 'バージョン', 'f.run': '分析',
        'f.proposals': '提案', 'f.error': 'エラー', 'f.file': 'ファイル', 'f.key': '設定', 'f.target': '対象',
        'f.alert': 'アラート', 'f.severity': '重大度', 'f.path': 'パス', 'f.host': 'サイト', 'f.count': '回数',
        'f.since': '開始', 'f.node': 'ノード', 'f.channel': 'チャネル', 'f.items': '項目', 'f.state': '状態',
        'f.outcome': '結果', 'f.last': '最終', 'a.more_sources': 'ほか {n} 件の送信元', 'a.times': '{n} 回',
        'a.blocked_now': 'IP をブロック中', 'a.more_sites': 'ほか {n} 件', 'a.all_blocked': 'すべてブロック', 'a.none_blocked': 'ブロックなし',
        'a.some_blocked': '一部ブロック', 'a.counts': 'ブロック {b}、通過してサイトが内容を返した (2xx) {p}、通過したが内容は送信なし {o}',
        'dir.tighten': '強化', 'dir.loosen': '緩和', 'dir.neutral': '変化なし',
        'k.attack_in_progress': '攻撃が進行中', 'k.attack_passed': '攻撃が防がれていない可能性',
        'k.false_positive': '誤検知が利用者に影響', 'k.integrity': '完全性の問題', 'k.config_outside': '設定の外部変更',
        'k.apply_failed': '適用失敗', 'k.backup_failed': 'バックアップ失敗', 'k.auth_attack': '認証への攻撃',
        'k.other': 'その他',
    },
}


def _t(lang, key, **kw):
    s = TEXT.get(lang, TEXT['en']).get(key) or TEXT['en'].get(key) or key
    try:
        return s.format(**{k: v for k, v in kw.items()})
    except (KeyError, IndexError, ValueError):
        return s


# --- which events, which channels ----------------------------------------------------------------------------

def event_of(action, result, details):
    """An audit action -> the notification event, or None."""
    if action.startswith('notify.') or action.startswith('alert.') and action != 'alert.created':
        return None
    if action == 'config.changed':
        return 'config.changed_outside' if result == 'outside' else None
    if action == 'change.checked':
        return 'change.awaiting_approval' if details.get('state') == 'pending_approval' else 'change.check_failed'
    if action == 'analyst.run':
        if result != 'ok':
            return None if details.get('quiet') else 'analyst.failed'
        return 'analyst.proposals' if details.get('proposals') else None
    if action == 'alert.created':
        return 'alert.created' if details.get('notify', True) else None
    return action if action in EVENTS else None


def configured(n, ch):
    """The channel has what it needs to send (it may still be switched off)."""
    if ch == 'email':
        return bool(n['smtp_host'] and n['smtp_from'] and n['email_to'])
    if ch == 'telegram':
        return bool(n['telegram_token'] and n['telegram_chat_id'])
    if ch in ('teams', 'slack', 'discord'):
        return bool(n[ch + '_webhook'])
    if ch == 'zulip':
        return bool(n['zulip_site'] and n['zulip_bot_email'] and n['zulip_api_key'] and n['zulip_stream'])
    if ch == 'nextcloud':
        return bool(n['nextcloud_url'] and n['nextcloud_token'] and n['nextcloud_secret'])
    if ch == 'webhook':
        return bool(n['webhook_url'])
    return False


def active(n, ch):
    return bool(n['enabled'] and n.get(ch + '_enabled') and configured(n, ch))


def matrix(n):
    """{event: [channels]} with the defaults filled in (default: every channel for an event that is on)."""
    stored = n.get('matrix') or {}
    out = {}
    for ev, (_, _, on) in EVENTS.items():
        out[ev] = [c for c in CHANNELS if c in stored[ev]] if ev in stored else (list(CHANNELS) if on else [])
    return out


def routes(n, event):
    chosen = matrix(n).get(event, [])
    return [c for c in CHANNELS if c in chosen and active(n, c)]


def request_file(cfg):
    return os.path.join(os.path.dirname(os.path.abspath(cfg['paths']['db'])), REQUEST_FILE)


def _wake(cfg):
    try:
        fd = os.open(request_file(cfg), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, util.iso(time.time()).encode())
        finally:
            os.close(fd)
    except OSError:
        pass       # the one-minute timer sends it anyway


def _dedup_key(event, d):
    for k in ('change_id', 'alert_id', 'snapshot', 'run_id'):
        if d.get(k) is not None:
            return '%s:%s' % (event, d[k])
    if event in ('account.locked', 'auth.step_up_locked', 'totp.disabled'):
        return '%s:%s' % (event, d.get('_actor'))
    return ''


def enqueue(db, cfg, event, details, audit_id=None, severity=None, channels=None, test=False, by=None):
    """Queue one message per channel. Returns the new row ids."""
    n = cfg['notify']
    if channels is None:
        channels = routes(n, event)
    if not channels:
        return []
    sev = severity if severity in SEVERITIES else EVENTS.get(event, ('', 'info', False))[1]
    now = util.now()
    dd = '' if test else _dedup_key(event, details)
    ids = []
    for ch in channels:
        if dd and db.one('SELECT 1 FROM notifications WHERE dedup=? AND channel=? AND created_at>?',
                         (dd, ch, now - DEDUP_SECONDS)):
            continue
        ids.append(db.x('INSERT INTO notifications(created_at, event, severity, channel, audit_id, details, dedup, test, '
                        'requested_by, next_at) VALUES (?,?,?,?,?,?,?,?,?,?)',
                        (now, event, sev, ch, audit_id, json.dumps(details, ensure_ascii=False, default=str)[:20000], dd,
                         1 if test else 0, by, now)).lastrowid)
    if ids:
        _wake(cfg)
    return ids


SYSTEM_ALERTS = {
    # audit action (result) -> alert kind: these must be followed up by a person, not only read
    'integrity.audit_chain_failed': 'integrity', 'integrity.program_failed': 'integrity',
    'config.changed_outside': 'config_outside', 'change.apply_blocked_drift': 'config_outside',
    'change.apply_failed': 'apply_failed', 'backup.failed': 'backup_failed', 'auth.step_up_locked': 'auth_attack',
}
SYSTEM_ALERT_LINKS = {'integrity': '/admin/system', 'config_outside': '/config-changes', 'apply_failed': '/changes',
                      'backup_failed': '/admin/system', 'auth_attack': '/admin/audit'}


def on_audit(audit, rid, action, actor, src_ip, result, severity, details):
    """Called by Audit.log after every row: queue notifications, open alerts for what needs following up."""
    db, cfg = audit.db, audit.cfg
    ev = event_of(action, result, details)
    if not ev:
        return
    d = dict(details)
    d['_actor'], d['_src_ip'], d['_ts'] = actor, src_ip, util.now()
    kind = SYSTEM_ALERTS.get(ev)
    if kind:
        from . import alerts
        ref = d.get('change_id') or d.get('snapshot') or (d.get('_actor') if kind == 'auth_attack' else None) or ''
        dd = '%s:%s' % (ev, ref)
        link = SYSTEM_ALERT_LINKS.get(kind, '')
        if kind == 'config_outside' and d.get('snapshot'):
            link = '/config-changes/%s' % d['snapshot']
        elif kind == 'apply_failed' and d.get('change_id'):
            link = '/changes/%s' % d['change_id']
        aid = alerts.raise_alert(db, audit, 'system', kind, 'critical', dd or ev, {'event': ev, 'audit_id': rid,
                                 **{k: v for k, v in details.items() if k in ('change_id', 'snapshot', 'reason', 'file',
                                                                               'error', 'step', 'purpose', 'cause', 'path')}},
                                 link=link, notify=False)
        d['alert_id'] = aid
    sev = None
    if ev == 'system.version_changed' and severity == 'crit':
        sev = 'critical'
    elif ev == 'alert.created':
        sev = details.get('alert_severity')
    enqueue(db, cfg, ev, d, audit_id=rid, severity=sev)


# --- rendering ------------------------------------------------------------------------------------------------

class Msg:
    """title: from our own texts (numbers and ids only); facts: [(label, value)] with untrusted values;
    text: optional untrusted free text; link: absolute URL or None."""

    def __init__(self, title, severity, facts=(), text='', link=None, lang='en'):
        self.title, self.severity, self.facts, self.text, self.link, self.lang = title, severity, list(facts), text, link, lang

    def chat(self):
        """The same message for a chat service: no usable @ in any value."""
        return Msg(self.title, self.severity, [(a, _nomention(b)) for a, b in self.facts], _nomention(self.text),
                   self.link, self.lang)

    def shorter(self):
        """A bit shorter, for services with a message size limit: first the free text (the model's reason), then
        long values, then the last facts (the first ones say what and where)."""
        if len(self.text) > 80:
            return Msg(self.title, self.severity, self.facts, self.text[:len(self.text) // 2] + '…', self.link, self.lang)
        if any(len(b) > 100 for _, b in self.facts):
            f = [(a, b[:max(60, len(b) // 2)] + '…' if len(b) > 100 else b) for a, b in self.facts]
            return Msg(self.title, self.severity, f, self.text, self.link, self.lang)
        if self.facts:
            return Msg(self.title, self.severity, self.facts[:-1], self.text, self.link, self.lang)
        return Msg(self.title, self.severity, [], self.text[:len(self.text) // 2], self.link, self.lang)

    @property
    def open_label(self):
        return _t(self.lang, 'open')


def _v(x, n=300):
    """One line of untrusted text for a fact value."""
    if x is None:
        return ''
    if isinstance(x, (list, tuple)):
        x = ', '.join(str(i) for i in x[:20]) + (' …' if len(x) > 20 else '')
    s = re.sub(r'[\x00-\x1f\x7f  ​-‏‪-‮⁦-⁩]+', ' ', str(x)).strip()
    return s if len(s) <= n else s[:n] + '…'


def _int(x):
    try:
        return int(x)
    except (TypeError, ValueError):
        return None


def _link(cfg, path):
    base = (cfg['notify'].get('base_url') or '').rstrip('/')
    return base + path if base and path else None


ALERT_MSGS = ('intel_urgent', 'intel_check', 'intel_patch', 'intel_remove', 'intel_elsewhere', 'intel_built_on', 'intel_tech_hit', 'intel_distro', 'intel_release', 'intel_search_empty')


# system alerts worded in the notification language (0.5.43); alerts raised before that carry no "msg": the ones
# whose values are there are worded from them by kind
SYSTEM_MSGS = ('crs_update', 'blocks_full', 'blocks_apply_failed', 'countries_apply_failed', 'traffic_spike', 'traffic_errors')
SYSTEM_KINDS = {'crs_update': ('crs_update', 'version'), 'traffic_spike': ('traffic_spike', 'requests'),
                'traffic_errors': ('traffic_errors', 'requests')}      # kind: (message, a value it needs)


def system_text(lang, msg, d):
    hm = _v(str(d.get('hour') or '')[11:16], 8)
    if msg == 'crs_update':
        return _t(lang, 'r.crs_update', v=_v(d.get('version'), 20), installed=_v(d.get('installed'), 20) or '-')
    if msg == 'blocks_full':
        return _t(lang, 'r.blocks_full', max=_v(d.get('max'), 10))
    if msg in ('blocks_apply_failed', 'countries_apply_failed'):
        return _t(lang, 'r.' + msg, summary=_v(d.get('summary'), 300))
    if msg == 'traffic_spike':
        return _t(lang, 'r.traffic_spike', at=hm, n=_v(d.get('requests'), 12), usual=_v(round(float(d.get('usual') or 0)), 12),
                  factor=_v(d.get('factor'), 12))
    return _t(lang, 'r.traffic_errors', at=hm, n=_v(d.get('requests'), 12), s5xx=_v(d.get('s5xx'), 12),
              percent=_v(d.get('percent'), 8))


def alert_text(lang, d):
    """An alert's sentence in the notification language: alerts that carry a message key and its values are worded
    here (the stored "reason" is the English one, for the audit trail and the log servers)."""
    msg = d.get('msg')
    if msg == 'nginx_security':
        return _t(lang, 'r.nginx_security', v=_v(d.get('installed'), 40), n=len(d.get('issues') or []),
                  cves=_v(', '.join(str(c) for c in (d.get('cves') or [])[:20]), 400),
                  ready=_t(lang, 'r.nginx_ready', v=_v(d.get('candidate'), 40)) if d.get('ready') and d.get('candidate') else '')
    if msg == 'backend_security':
        return _t(lang, 'r.backend_security', v=_v(d.get('installed'), 40), n=len(d.get('issues') or []),
                  sites=_v(', '.join(str(h) for h in (d.get('sites') or [])[:5]), 300),
                  cves=_v(', '.join(str(c) for c in (d.get('cves') or [])[:20]), 400))
    if not msg and SYSTEM_KINDS.get(d.get('kind')) and d.get(SYSTEM_KINDS[d['kind']][1]) is not None:
        msg = SYSTEM_KINDS[d['kind']][0]
    if msg in SYSTEM_MSGS:
        return system_text(lang, msg, d)
    if msg not in ALERT_MSGS:
        return d.get('reason') or ''
    ver = str(d.get('sw_version') or '').strip()
    product = _v(d.get('product'), 80)
    kw = {'cve': _v(d.get('cve'), 40), 'product': product, 'sw': (product + ' ' + _v(ver, 40)) if ver else product,
          'vu': '' if ver else _t(lang, 'r.ver_unknown'),
          'affects': _t(lang, 'r.aff_yes' if d.get('affected') == 'yes' else 'r.aff_maybe'),
          'now': _v(d.get('sw_version'), 40), 'was': _v(d.get('sw_was'), 40), 'rule_id': _v(d.get('rule_id'), 20),
          'products': _v(d.get('products'), 200)}
    if msg == 'intel_remove':
        kw['vu'] = ''
    if msg in ('intel_built_on', 'intel_tech_hit'):
        kw.update(tech=_v(d.get('tech'), 60), versions=_v(', '.join(str(x) for x in (d.get('tech_hit') or [])[:5]), 120),
                  patch=_t(lang, 'r.intel_patched', rule=_v(d.get('patch_rule'), 10)) if d.get('patch_rule') else '')
    if msg == 'intel_search_empty':
        kw.update(n=_v(d.get('n'), 6), of=_v(d.get('of'), 6), service=_v(d.get('service'), 100))
    if msg == 'intel_release':
        ids = [str(x) for x in (d.get('ids') or [])][:10]
        kw.update(title=_v(d.get('title') or d.get('summary'), 200), at=_v(str(d.get('release_at') or '')[:16].replace('T', ' '), 40) or '-',
                  ids=(' (%s)' % _v(', '.join(ids), 200)) if ids else '',
                  mit=_t(lang, 'r.intel_release_mit', m=_v(d.get('mitigation'), 400)) if d.get('mitigation') else '')
    return _t(lang, 'r.' + msg, **kw)


def attack_sites(lang, d):
    sites = [x for x in d.get('sites') or [] if isinstance(x, (list, tuple)) and len(x) == 2][:5]
    more = (_int(d.get('site_n')) or 0) - len(sites)
    return ', '.join('%s (%s)' % (_v(h, 100), _t(lang, 'a.times', n=_int(n) or 0)) for h, n in sites) + \
        ((', ' + _t(lang, 'a.more_sites', n=more)) if more > 0 else '')


def attack_lines(lang, d):
    """An attack alert's sources, outcome and last time (0.5.55): where it comes from and whether it got through, at a
    glance."""
    out = []
    for s in (d.get('sources_top') or [])[:3]:
        if not isinstance(s, dict):
            continue
        bits = [_v(s.get('ip'), 64)]
        if s.get('cc'):
            bits.append(_v(s['cc'], 4))
        if s.get('asn') or s.get('org'):
            bits.append(_v(' '.join(x for x in (('AS%s' % _int(s['asn'])) if s.get('asn') else '', _v(s.get('org'), 80)) if x)))
        if s.get('lists'):
            bits.append(_v(', '.join(str(x) for x in s['lists'][:3]), 120))
        if s.get('blocked'):
            bits.append(_t(lang, 'a.blocked_now'))
        bits.append(_t(lang, 'a.times', n=_int(s.get('n')) or 0))
        out.append((_t(lang, 'f.src_ip'), ' · '.join(b for b in bits if b)))
    more = (_int(d.get('sources_n')) or 0) - len(out)
    if out and more > 0:
        out.append((_t(lang, 'f.src_ip'), _t(lang, 'a.more_sources', n=more)))
    o = d.get('outcomes') if isinstance(d.get('outcomes'), dict) else None
    if o:
        b, p, x = (_int(o.get(k)) or 0 for k in ('blocked', 'passed', 'other'))
        word = 'a.all_blocked' if b and not (p or x) else 'a.none_blocked' if not b else 'a.some_blocked'
        out.append((_t(lang, 'f.outcome'), '%s (%s)' % (_t(lang, word), _t(lang, 'a.counts', b=b, p=p, o=x))))
    if d.get('last_at'):
        out.append((_t(lang, 'f.last'), _v(str(d['last_at'])[:16].replace('T', ' '), 20)))
    return out


def render(db, cfg, event, d):
    lang = cfg['notify']['language']
    L = lambda k: _t(lang, k)       # noqa: E731
    sev = EVENTS.get(event, ('', 'info', False))[1]
    facts, text, path = [], '', None
    kw = {}
    cid = _int(d.get('change_id'))
    if event == TEST_EVENT:
        text = L('notify.test_text')
        facts.append((L('f.node'), cfg['node']['id']))
    elif event.startswith('change.') and cid:
        kw['change_id'] = cid
        kw['version'] = _int(d.get('version')) or '-'
        r = db.one('SELECT kind, op, direction, rule_id, proposed_by, reason, state FROM changes WHERE id=?', (cid,))
        if r:
            facts += [(L('f.kind'), '%s / %s' % (r['op'], r['kind'])),
                      (L('f.direction'), L('dir.' + r['direction']) if r['direction'] in ('tighten', 'loosen', 'neutral') else r['direction']),
                      (L('f.rule'), r['rule_id'] or '-'), (L('f.by'), r['proposed_by'])]
            text = (r['reason'] or '').split('\n', 1)[0]
        if d.get('step'):
            facts.append((L('f.step'), d['step']))
        if d.get('files'):
            facts.append((L('f.files'), d['files']))
        path = '/changes/%d' % cid
    elif event in ('account.locked', 'auth.step_up_locked', 'totp.disabled'):
        facts += [(L('f.user'), d.get('_actor')), (L('f.src_ip'), d.get('_src_ip') or '-')]
        if d.get('failures') is not None:
            facts.append((L('f.failures'), d['failures']))
        if d.get('minutes') is not None:
            facts.append((L('f.minutes'), d['minutes']))
        if d.get('purpose'):
            facts.append((L('f.purpose'), d['purpose']))
        path = '/admin/audit'
    elif event == 'config.changed_outside':
        for k in ('changed', 'added', 'removed'):
            if d.get(k):
                facts.append((L('f.files') + ' (%s)' % k, d[k]))
        snap = _int(d.get('snapshot'))
        path = '/config-changes/%d' % snap if snap else '/config-changes'
    elif event.startswith('integrity.'):
        if d.get('reason'):
            facts.append((L('f.problem'), d['reason']))
        for k in ('changed', 'missing', 'extra'):
            if d.get(k):
                facts.append((L('f.files') + ' (%s)' % k, d[k]))
        path = '/admin/system'
    elif event in ('analyst.proposals', 'analyst.failed'):
        run = _int(d.get('run_id'))
        props = d.get('proposals') or []
        kw['n'] = len(props)
        facts.append((L('f.run'), '#%s' % run))
        if props:
            facts.append((L('f.proposals'), ', '.join('#%s' % p for p in props[:20])))
        if d.get('error'):
            facts.append((L('f.error'), d['error']))
            if str(d['error']).startswith('output_truncated'):
                facts.append((L('f.problem'), L('r.llm_truncated')))
        path = '/analysis/%d' % run if run else '/analysis'
    elif event == 'backup.failed':
        facts += [(L('f.file'), d.get('file')), (L('f.error'), d.get('error'))]
        path = '/admin/system'
    elif event in ('waf.paused', 'waf.resumed', 'waf.still_paused', 'waf.pause_apply_failed'):
        what = d.get('host') if d.get('scope') == 'site' else d.get('what')
        kw['what'] = _v(what or ('*' if d.get('scope') == 'all' else '?'), 120)
        if d.get('until'):
            facts.append((L('f.until'), d['until']))
        elif event == 'waf.paused':
            facts.append((L('f.until'), L('f.until_resumed')))
        if d.get('reason'):
            facts.append((L('f.reason'), d['reason']))
        if d.get('error'):
            facts.append((L('f.error'), d['error']))
        if d.get('change_id'):
            facts.append((L('f.change'), '#%s' % d['change_id']))
        path = '/waf/pause'
    elif event == 'system.version_changed':
        kw.update(previous=_v(d.get('previous'), 40), current=_v(d.get('current'), 40))
        facts.append((L('f.node'), cfg['node']['id']))
        path = '/admin/system'
    elif event == 'alert.created':
        # 0.5.22: the alert's own details (the audit record carries a fixed few of them: an nginx advisory's version,
        # a release notice's title, a back-end's sites were blank in the message)
        aid = _int(d.get('alert_id'))
        row = db.one('SELECT details FROM alerts WHERE id=?', (aid,)) if aid and db is not None else None
        if row:
            try:
                full = json.loads(row['details'] or '{}')
            except ValueError:
                full = {}
            if isinstance(full, dict):
                d = dict(full, **d)
        kind = d.get('kind') or 'other'
        kw['kind'] = L('k.' + kind) if ('k.' + kind) in TEXT['en'] else kind
        sev = d.get('alert_severity') if d.get('alert_severity') in SEVERITIES else 'warning'
        facts.append((L('f.node'), cfg['node']['id']))      # which machine (0.5.55: several report to one channel)
        if not d.get('host') and d.get('sites'):
            d = dict(d, host=attack_sites(lang, d))
        for k, label in (('host', 'f.host'), ('path', 'f.path'), ('count', 'f.count')):
            if d.get(k):
                facts.append((L(label), d[k]))
        facts += attack_lines(lang, d)
        text = alert_text(lang, d)
        if d.get('msg') == 'intel_check' and d.get('conditions'):
            facts.append((L('f.conditions'), d['conditions']))
        elif d.get('msg') == 'intel_patch' and d.get('error'):
            facts.append((L('f.problem'), d['error']))
        path = d.get('link') or '/alerts'
    elif event == 'report.daily':
        kw['day'] = _v(d.get('day'), 20)
        def cnt(k):
            cur, prev = int(d.get(k) or 0), d.get('prev_' + k)
            return '%d（%s %s）' % (cur, L('f.vs'), prev) if prev is not None and lang == 'zh-TW' else \
                ('%d (%s %s)' % (cur, L('f.vs'), prev) if prev is not None else str(cur))
        facts += [(L('f.events'), cnt('events')), (L('f.blocked'), cnt('blocked')), (L('f.logged'), cnt('logged')),
                  (L('f.sources'), d.get('sources', 0))]
        if d.get('top_hosts'):
            facts.append((L('f.top_hosts'), ', '.join('%s %s' % (h, n) for h, n in d['top_hosts'][:3])))
        if d.get('top_rules'):
            facts.append((L('f.top_rules'), ', '.join('%s %s' % (r, n) for r, n in d['top_rules'][:3])))
        facts += [(L('f.open_alerts'), d.get('open_alerts', 0)), (L('f.applied'), d.get('applied', 0)),
                  (L('f.proposed'), d.get('proposed', 0))]
        if d.get('open_alerts'):
            sev = 'warning'
        path = '/'
    elif event in ('intel.new_threats', 'intel.failed'):
        kw['n'] = _int(d.get('count')) or len(d.get('threats') or [])
        for t in (d.get('threats') or [])[:8]:
            tags = [L('th.exploited')] if t.get('exploited') else []
            tags.append(L('th.affects') if t.get('affected') == 'yes' else (L('th.maybe') if t.get('affected') == 'unknown' else ''))
            facts.append((L('f.threat'), '%s · %s · %s %s' % (_v(t.get('id'), 40), _v(t.get('product'), 80), _v(t.get('severity'), 12),
                                                            ' '.join(x for x in tags if x))))
        if d.get('error'):
            facts.append((L('f.error'), d['error']))
        facts.append((L('f.run'), '#%s' % _int(d.get('run_id'))))
        if any(t.get('exploited') and t.get('affected') == 'yes' for t in d.get('threats') or []):
            sev = 'critical'
        path = '/intel'
    elif event == 'report.review':
        a, b = str(d.get('since') or ''), str(d.get('until') or '')
        kw['window'] = '%s–%s' % (a[5:16].replace('T', ' '), b[11:16]) if len(a) >= 16 and len(b) >= 16 else '-'
        attention = int(d.get('possible_false_blocks') or 0) + int(d.get('internal_new') or 0) + sum(
            1 for f in d.get('focus') or [] if f.get('outside_not_refused') or f.get('repeated_login') or f.get('s429'))
        text = _t(lang, 'rv.attention', n=attention) if attention else L('rv.ok')
        facts.append((L('f.rv_events'), _t(lang, 'f.rv_counts', events=_int(d.get('events')) or 0,
                                           blocked=_int(d.get('blocked')) or 0, logged=_int(d.get('logged')) or 0)))
        if d.get('suspects'):
            facts.append((L('f.rv_suspects'), '; '.join('%s %s %s ×%s' % (x.get('host'), x.get('method'), x.get('path'), x.get('n'))
                                                        for x in d['suspects'][:3])))
        facts.append((L('f.rv_score_only'), _t(lang, 'f.rv_groups', n=_int(d.get('score_only_groups')) or 0)))
        if d.get('internal_new'):
            facts.append((L('f.rv_internal_new'), _t(lang, 'f.rv_groups', n=_int(d.get('internal_new')))))
        if d.get('not_refused'):
            facts.append((L('f.rv_not_refused'), '; '.join('%s %s ×%s' % (x.get('host'), x.get('path'), x.get('n'))
                                                           for x in d['not_refused'][:3])))
        # the first focus site every time (the one that matters most), the others only when something needs a look
        focus = d.get('focus') or []
        shown = [f for i, f in enumerate(focus)
                 if i == 0 or f.get('outside_not_refused') or f.get('repeated_login') or f.get('s429')][:6]
        if d.get('outside_failed_probes') or d.get('outside_redirected'):
            facts.append((L('f.rv_not_through'), _t(lang, 'f.rv_not_through_v', a=_int(d.get('outside_failed_probes')) or 0,
                                                     b=_int(d.get('outside_redirected')) or 0)))
        for f in shown:
            facts.append((_t(lang, 'f.rv_focus', host=_v(f.get('host'), 80)), _t(
                lang, 'f.rv_focus_v', events=_int(f.get('events')) or 0, blocked=_int(f.get('blocked')) or 0,
                open=_int(f.get('outside_not_refused')) or 0, login=_int(f.get('login_events')) or 0,
                requests=_int(f.get('requests')) or 0, s429=_int(f.get('s429')) or 0)))
            if f.get('repeated_login'):
                facts.append((L('f.rv_repeat'), ', '.join('%s ×%s' % (ip, n) for ip, n in f['repeated_login'][:3])))
        if len(focus) > len(shown):
            facts.append((L('f.rv_focus_rest'), _t(lang, 'f.rv_focus_rest_v', n=len(focus) - len(shown))))
        facts.append((L('f.rv_done'), _t(lang, 'f.rv_done_v', applied=_int(d.get('applied')) or 0,
                                         blocks=_int(d.get('ip_blocks')) or 0, proposals=_int(d.get('proposals')) or 0)))
        facts.append((L('f.rv_waiting'), _t(lang, 'f.rv_waiting_v', alerts=_int(d.get('open_alerts')) or 0,
                                            approvals=_int(d.get('awaiting_approval')) or 0)))
        if attention:
            sev = 'warning'
        rid = _int(d.get('review_id'))
        path = '/reviews/%d' % rid if rid else '/reviews'
    elif event == 'alert.reminder':
        kw['open'] = _int(d.get('open')) or 0
        for it in (d.get('items') or [])[:5]:
            kind = it.get('kind') or 'other'
            facts.append(('#%s' % _int(it.get('id')), (L('k.' + kind) if ('k.' + kind) in TEXT['en'] else kind)
                          + (' · ' + it['summary'] if it.get('summary') else '')))
        path = '/alerts'
    elif event in ('user.created', 'token.created', 'settings.changed'):
        facts.append((L('f.by'), d.get('_actor')))
        for k in ('target', 'username', 'name', 'key'):
            if d.get(k):
                facts.append((L('f.key') if k == 'key' else L('f.target'), d[k]))
        path = '/admin/audit'
    if d.get('change_id') is not None and not cid:
        facts.append((L('f.change'), d['change_id']))
    title = _t(lang, event, **kw)
    return Msg(title, sev, [(a, _v(b)) for a, b in facts if b not in (None, '', [])], _v(text, 600), _link(cfg, path), lang)


# --- preview (settings page): every event rendered from made-up example data, never from real records ---------------

_SAMPLE_CHANGE = {'kind': 'confident_block', 'op': 'add', 'direction': 'tighten', 'rule_id': 10205,
                  'proposed_by': 'analyst', 'reason': 'Block probes for /.env on all sites', 'state': 'pending_approval'}
SAMPLES = {
    'alert.created': {'kind': 'attack_passed', 'alert_severity': 'critical', 'host': 'app.example.com', 'path': '/.env',
                      'count': 3, 'reason': 'probe answered 200', 'link': '/alerts',
                      'sources_top': [{'ip': '203.0.113.45', 'n': 3, 'cc': 'NL', 'asn': 64500, 'org': 'Example Hosting',
                                       'lists': ['CINS Army'], 'blocked': True}],
                      'sources_n': 1, 'outcomes': {'blocked': 0, 'passed': 3, 'other': 0}, 'last_at': '2026-01-02T03:04:05+08:00'},
    'alert.reminder': {'open': 4, 'items': [{'id': 7, 'kind': 'attack_passed', 'summary': 'app.example.com /.env'},
                                            {'id': 8, 'kind': 'false_positive', 'summary': 'shop.example.com /api/notes'},
                                            {'id': 9, 'kind': 'attack_in_progress',
                                             'summary': '/config.php, /.git/config, /.aws/credentials, /backup.sql'},
                                            {'id': 10, 'kind': 'exploited_vulnerability', 'summary': 'CVE-2026-0001 Example CMS 4.2'}]},
    'integrity.audit_chain_failed': {'reason': 'row 812: hash does not match'},
    'integrity.audit_chain_failed_recovered': {},
    'integrity.program_failed': {'reason': 'files differ from the signed manifest', 'changed': ['jtwafmgr/web/api.py']},
    'integrity.program_failed_recovered': {},
    'config.changed_outside': {'changed': ['/etc/nginx/vhost/app.example.com.conf'], 'snapshot': 12},
    'change.apply_blocked_drift': {'change_id': 9, 'version': 4},
    'auth.step_up_locked': {'_actor': 'alice', '_src_ip': '192.0.2.10', 'failures': 5, 'minutes': 15, 'purpose': 'approve'},
    'account.locked': {'_actor': 'alice', '_src_ip': '192.0.2.10', 'failures': 5, 'minutes': 15},
    'totp.disabled': {'_actor': 'alice', '_src_ip': '192.0.2.10'},
    'change.awaiting_approval': {'change_id': 9},
    'change.check_failed': {'change_id': 9, 'step': 'sandbox'},
    'change.applied': {'change_id': 9, 'version': 4, 'files': ['after-crs.conf']},
    'change.auto_nginx': {'change_id': 12, 'from': '1.30.6-1~bookworm', 'to': '1.30.7-1~bookworm'},
    'change.apply_failed': {'change_id': 9, 'version': 4, 'step': 'nginx -t'},
    'change.rejected': {'change_id': 9},
    'change.rollback_requested': {'change_id': 9, 'version': 4},
    'report.daily': {'day': '2026-01-01', 'events': 1240, 'prev_events': 1180, 'blocked': 310, 'prev_blocked': 295,
                     'logged': 930, 'prev_logged': 885, 'sources': 212, 'top_hosts': [['app.example.com', 640]],
                     'top_rules': [['930120', 120]], 'open_alerts': 1, 'applied': 2, 'proposed': 3},
    'report.review': {'since': '2026-01-01T09:00:00+00:00', 'until': '2026-01-01T12:00:00+00:00', 'events': 420, 'blocked': 96,
                      'logged': 324, 'possible_false_blocks': 1, 'score_only_groups': 4, 'internal_new': 0,
                      'suspects': [{'host': 'shop.example.com', 'method': 'POST', 'path': '/api/notes', 'n': 3}],
                      'not_refused': [{'host': 'app.example.com', 'path': '/cgi-bin/test.cgi', 'n': 2}],
                      'focus': [{'host': 'sso.example.com', 'events': 5, 'blocked': 2, 'outside_not_refused': 0, 'login_events': 1,
                                 'requests': 1800, 's429': 0, 'repeated_login': []}],
                      'applied': 1, 'ip_blocks': 2, 'proposals': 1, 'open_alerts': 0, 'awaiting_approval': 1, 'review_id': 12},
    'intel.new_threats': {'run_id': 3, 'count': 2, 'threats': [
        {'id': 'CVE-2026-0001', 'product': 'Example CMS', 'severity': 'critical', 'affected': 'yes', 'exploited': True},
        {'id': 'CVE-2026-0002', 'product': 'nginx', 'severity': 'medium', 'affected': 'unknown', 'exploited': False}]},
    'intel.failed': {'run_id': 4, 'error': 'unreachable'},
    'analyst.proposals': {'run_id': 14, 'proposals': [21, 22]},
    'analyst.failed': {'run_id': 15, 'error': 'unreachable: timed out'},
    'backup.failed': {'file': '/var/backups/jt-waf-mgr/jt-waf-mgr-20260101-030000.db', 'error': 'No space left on device'},
    'system.version_changed': {'previous': '0.4.8', 'current': '0.4.9'},
    'waf.paused': {'scope': 'site', 'host': 'app.example.com', 'until': '2026-11-17T21:00:00+08:00', 'reason': 'checking an upload error',
                   'change_id': 42},
    'waf.resumed': {'what': 'everything', 'change_id': 43},
    'waf.still_paused': {'what': 'app.example.com', 'reason': 'checking an upload error'},
    'change.result_error': {'change_id': 45, 'error': 'OperationalError'},
    'waf.pause_apply_failed': {'what': 'everything', 'error': 'health check: app.example.com 200 -> 502', 'change_id': 44},
    'user.created': {'_actor': 'admin', 'target': 'bob'},
    'token.created': {'_actor': 'admin', 'name': 'siem-reader'},
    'settings.changed': {'_actor': 'admin', 'key': 'notify.remind_hours'},
}


class _SampleDB:
    """Answers render()'s one question about a change with the example change."""
    def one(self, sql, args=()):
        return _SAMPLE_CHANGE if 'FROM changes' in sql else None


def preview(cfg, event, lang=None):
    """The message an event would send, from example data (lang: one of the three, default notify.language)."""
    if event not in EVENTS and event != TEST_EVENT:
        raise KeyError(event)
    c = {'node': cfg['node'], 'notify': dict(cfg['notify'], language=lang if lang in TEXT else cfg['notify']['language'])}
    m = render(_SampleDB(), c, event, dict(SAMPLES.get(event, {})))
    return {'event': event, 'severity': m.severity, 'title': m.title, 'text': m.text,
            'facts': [{'label': a, 'value': b} for a, b in m.facts], 'link': m.link, 'open_label': m.open_label,
            'emoji': EMOJI.get(m.severity, ''), 'plain': fmt_text(m),
            'language': c['notify']['language']}


def still_relevant(db, event, d):
    """False when the message no longer says anything true (an approval request for a change that is decided)."""
    if event == 'change.awaiting_approval' and _int(d.get('change_id')):
        r = db.one('SELECT state FROM changes WHERE id=?', (_int(d['change_id']),))
        return bool(r and r['state'] == 'pending_approval')
    if event in ('alert.created',) and _int(d.get('alert_id')):
        r = db.one('SELECT state FROM alerts WHERE id=?', (_int(d['alert_id']),))
        return bool(r and r['state'] == 'open')
    return True


# --- formats per channel ----------------------------------------------------------------------------------------

EMOJI = {'critical': '\U0001F6A8', 'warning': '⚠️', 'info': 'ℹ️', 'success': '✅'}
COLOR = {'critical': 0xD93025, 'warning': 0xE8A317, 'info': 0x1A73E8, 'success': 0x188038}
TEAMS_STYLE = {'critical': 'attention', 'warning': 'warning', 'info': 'accent', 'success': 'good'}


def _head(m):
    return '%s %s' % (EMOJI.get(m.severity, ''), m.title)


def _code(s):
    """Markdown code span (Zulip, Nextcloud, Slack, Discord): a backtick in the value cannot end it."""
    return '`' + s.replace('`', "'") + '`'


_FULLWIDTH = str.maketrans({'[': '［', ']': '］', '*': '＊', '_': '＿', '`': '｀', '<': '＜', '>': '＞', '@': '＠', '\\': '＼'})


def _md_escape(s):
    """Teams Adaptive Card text: markdown characters become their full-width look-alikes (backslash escapes are
    not honoured everywhere), so a value can never become a link, emphasis or a mention; a bare address is broken
    with a zero-width space so Teams does not turn it into a link either."""
    s = re.sub(r'(?i)(https?|ftp)://', lambda m: m.group(1) + ':\u200b//', s.translate(_FULLWIDTH))
    return re.sub(r'(?i)\bwww\.', 'www\u200b.', s)


def _nomention(s):
    """Chat services find mentions (@all, @**all**, @channel) in the raw text, even inside code: never let a value
    contain a usable @."""
    return s.replace('@', '＠')


def fmt_text(m):
    lines = [_head(m)]
    if m.text:
        lines.append(m.text)
    lines += ['%s: %s' % (a, b) for a, b in m.facts]
    if m.link:
        lines.append('%s: %s' % (m.open_label, m.link))
    return '\n'.join(lines)


def fmt_markdown(m):
    lines = ['**%s**' % _head(m)]
    if m.text:
        lines.append(_code(m.text))
    lines += ['- %s: %s' % (a, _code(b)) for a, b in m.facts]
    if m.link:
        lines += ['', '[%s](%s)' % (m.open_label, m.link)]
    return '\n'.join(lines)


def fmt_telegram(m):
    e = html.escape
    parts = ['<b>%s</b>' % e(_head(m))]
    if m.text:
        parts.append('<code>%s</code>' % e(m.text))
    parts += ['%s: <code>%s</code>' % (e(a), e(b)) for a, b in m.facts]
    if m.link:
        parts.append('<a href="%s">%s</a>' % (e(m.link, quote=True), e(m.open_label)))
    return '\n'.join(parts)


def fmt_slack(m):
    esc = lambda s: s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')   # noqa: E731
    lines = ['*%s*' % esc(_head(m))]
    if m.text:
        lines.append(_code(esc(m.text)))
    lines += ['*%s*: %s' % (esc(a), _code(esc(b))) for a, b in m.facts]
    blocks = [{'type': 'section', 'text': {'type': 'mrkdwn', 'text': '\n'.join(lines)}}]
    if m.link:
        blocks.append({'type': 'actions', 'elements': [{'type': 'button', 'url': m.link,
                                                        'text': {'type': 'plain_text', 'text': m.open_label}}]})
    return {'text': _head(m)[:150], 'blocks': blocks}


def fmt_discord(m):
    emb = {'title': _head(m)[:256], 'color': COLOR.get(m.severity, 0x5F6368),
           'fields': [{'name': a[:256], 'value': _code(b)[:1024], 'inline': len(b) < 40} for a, b in m.facts[:25]],
           'footer': {'text': 'jt-waf-mgr'}}
    if m.text:
        emb['description'] = _code(m.text)[:4000]
    if m.link:
        emb['url'] = m.link
    return {'username': 'jt-waf-mgr', 'embeds': [emb], 'allowed_mentions': {'parse': []}}


def fmt_teams(m):
    body = [{'type': 'Container', 'style': TEAMS_STYLE.get(m.severity, 'emphasis'), 'bleed': True,
             'items': [{'type': 'TextBlock', 'text': _md_escape(_head(m)), 'weight': 'Bolder', 'size': 'Medium',
                        'wrap': True}]}]
    if m.text:
        body.append({'type': 'TextBlock', 'text': _md_escape(m.text), 'wrap': True})
    if m.facts:
        body.append({'type': 'FactSet', 'facts': [{'title': _md_escape(a), 'value': _md_escape(b)} for a, b in m.facts]})
    card = {'$schema': 'http://adaptivecards.io/schemas/adaptive-card.json', 'type': 'AdaptiveCard',
            'version': '1.4', 'body': body, 'msteams': {'width': 'Full'}}
    if m.link:
        card['actions'] = [{'type': 'Action.OpenUrl', 'title': m.open_label, 'url': m.link}]
    return {'type': 'message', 'attachments': [{'contentType': 'application/vnd.microsoft.card.adaptive',
                                                 'contentUrl': None, 'content': card}]}


def fmt_email_html(m):
    e = html.escape
    color = '#%06x' % COLOR.get(m.severity, 0x5F6368)
    rows = ''.join('<tr><td style="padding:2px 12px 2px 0;color:#555">%s</td><td><code>%s</code></td></tr>' % (e(a), e(b))
                   for a, b in m.facts)
    text = '<p><code>%s</code></p>' % e(m.text) if m.text else ''
    link = '<p><a href="%s">%s</a></p>' % (e(m.link, quote=True), e(m.open_label)) if m.link else ''
    return ('<!doctype html><html><body style="font-family:sans-serif">'
            '<h3 style="border-left:4px solid %s;padding-left:8px">%s</h3>%s<table>%s</table>%s'
            '<p style="color:#888;font-size:12px">jt-waf-mgr</p></body></html>') % (color, e(m.title), text, rows, link)


# --- sending ----------------------------------------------------------------------------------------------------

class SendError(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None          # a redirect is an error: never follow to a target that was not configured


_OPENER = None


def _opener():
    global _OPENER
    if _OPENER is None:
        _OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(),
                                              urllib.request.HTTPSHandler(context=util.tls_context()))
    return _OPENER


def _error_detail(body):
    """A short, safe reason from an error response (JSON APIs say why); never the whole page."""
    try:
        j = json.loads(body[:4000].decode('utf-8', 'replace'))
    except ValueError:
        s = body[:200].decode('utf-8', 'replace')
        return _v(s, 120) if s and '<' not in s else ''
    if isinstance(j, dict):
        for k in ('description', 'msg', 'message', 'error'):
            if isinstance(j.get(k), str):
                return _v(j[k], 160)
    return ''


ALLOW_LOCAL = False      # tests send to fake endpoints on 127.0.0.1


def _check_target(url):
    """Never this host's own loopback or a link-local address (cloud metadata services live there)."""
    import ipaddress
    import socket
    host = urllib.parse.urlsplit(url).hostname or ''
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError):
        raise SendError('cannot resolve the host name')
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split('%')[0])
        if getattr(ip, 'ipv4_mapped', None):
            ip = ip.ipv4_mapped           # ::ffff:127.0.0.1 is 127.0.0.1
        if (ip.is_loopback and not ALLOW_LOCAL) or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            raise SendError('refusing a loopback / link-local address')


def http_post(url, body, headers):
    _check_target(url)
    req = urllib.request.Request(url, data=body, method='POST', headers=dict(headers, **{'User-Agent': 'jt-waf-mgr/' + __version__}))
    try:
        with _opener().open(req, timeout=TIMEOUT) as r:
            r.read(65536)
            return r.status
    except urllib.error.HTTPError as e:
        try:
            detail = _error_detail(e.read(4000))
        except Exception:
            detail = ''
        finally:
            e.close()
        raise SendError('HTTP %d%s' % (e.code, (': ' + detail) if detail else ''))
    except urllib.error.URLError as e:
        raise SendError('connection failed: %s' % _v(getattr(e, 'reason', e), 160))
    except (OSError, ValueError) as e:
        raise SendError('%s: %s' % (type(e).__name__, _v(e, 160)))


def _json_post(url, obj, headers=None):
    return http_post(url, json.dumps(obj, ensure_ascii=False).encode('utf-8'),
                     dict({'Content-Type': 'application/json'}, **(headers or {})))


def send_email(n, m):
    msg = email.message.EmailMessage()
    msg['Subject'] = _v('[jt-waf-mgr] ' + m.title, 200)
    msg['From'] = n['smtp_from']
    msg['To'] = ', '.join(n['email_to'])
    msg['Date'] = email.utils.formatdate(localtime=True)
    msg['Message-ID'] = email.utils.make_msgid(domain=n['smtp_from'].rsplit('@', 1)[-1])
    msg.set_content(fmt_text(m))
    msg.add_alternative(fmt_email_html(m), subtype='html')
    if n['smtp_username'] and n['smtp_tls'] == 'none':
        raise SendError('refusing to send the SMTP password without TLS (choose STARTTLS or TLS)')
    ctx = util.tls_context()
    try:
        if n['smtp_tls'] == 'tls':
            s = smtplib.SMTP_SSL(n['smtp_host'], n['smtp_port'], timeout=TIMEOUT, context=ctx)
        else:
            s = smtplib.SMTP(n['smtp_host'], n['smtp_port'], timeout=TIMEOUT)
        with s:
            if n['smtp_tls'] == 'starttls':
                s.starttls(context=ctx)
            if n['smtp_username']:
                s.login(n['smtp_username'], n['smtp_password'])
            s.send_message(msg)
    except smtplib.SMTPException as e:
        raise SendError('SMTP: %s' % _v(e, 160))
    except (OSError, ssl.SSLError) as e:
        raise SendError('connection failed: %s' % _v(e, 160))


def _fit(m, fmt, size, limit):
    """Drop facts until the formatted message fits (never cut inside an escape or a code span)."""
    out = fmt(m)
    for _ in range(200):
        if size(out) <= limit:
            break
        m = m.shorter()
        out = fmt(m)
    return out


def send_telegram(n, m):
    _json_post('%s/bot%s/sendMessage' % (TELEGRAM_API, n['telegram_token']),
               {'chat_id': n['telegram_chat_id'], 'text': _fit(m.chat(), fmt_telegram, len, 4000), 'parse_mode': 'HTML',
                'disable_web_page_preview': True})


def send_zulip(n, m):
    auth = base64.b64encode(('%s:%s' % (n['zulip_bot_email'], n['zulip_api_key'])).encode()).decode()
    body = urllib.parse.urlencode({'type': 'stream', 'to': n['zulip_stream'], 'topic': n['zulip_topic'] or 'jt-waf-mgr',
                                   'content': _fit(m.chat(), fmt_markdown, len, 9000)}).encode()
    http_post(n['zulip_site'].rstrip('/') + '/api/v1/messages', body,
              {'Content-Type': 'application/x-www-form-urlencoded', 'Authorization': 'Basic ' + auth})


def send_nextcloud(n, m):
    message = _fit(m.chat(), fmt_markdown, len, 30000)
    rnd = secrets.token_hex(32)
    sig = hmac.new(n['nextcloud_secret'].encode(), (rnd + message).encode(), hashlib.sha256).hexdigest()
    _json_post('%s/ocs/v2.php/apps/spreed/api/v1/bot/%s/message' % (n['nextcloud_url'].rstrip('/'), n['nextcloud_token']),
               {'message': message}, {'OCS-APIRequest': 'true', 'Accept': 'application/json',
                                      'X-Nextcloud-Talk-Bot-Random': rnd, 'X-Nextcloud-Talk-Bot-Signature': sig})


def webhook_body(cfg, event, m, row):
    return {'app': 'jt-waf-mgr', 'version': __version__, 'node': cfg['node']['id'], 'event': event,
            'severity': m.severity, 'title': m.title, 'text': m.text, 'facts': [{'label': a, 'value': b} for a, b in m.facts],
            'link': m.link, 'id': row['id'], 'audit_id': row['audit_id'], 'test': bool(row['test']),
            'ts': util.iso(row['created_at'])}


def send_webhook(n, m, cfg, event, row):
    body = json.dumps(webhook_body(cfg, event, m, row), ensure_ascii=False).encode('utf-8')
    ts = str(int(time.time()))
    h = {'Content-Type': 'application/json', 'X-Jt-Waf-Mgr-Event': event, 'X-Jt-Waf-Mgr-Timestamp': ts}
    if n['webhook_secret']:
        h['X-Jt-Waf-Mgr-Signature'] = 'sha256=' + hmac.new(n['webhook_secret'].encode(), ts.encode() + b'.' + body,
                                                           hashlib.sha256).hexdigest()
    if n['webhook_token']:
        h['Authorization'] = 'Bearer ' + n['webhook_token']
    http_post(n['webhook_url'], body, h)


def send(cfg, ch, event, m, row):
    n = cfg['notify']
    if ch == 'email':
        send_email(n, m)
    elif ch == 'telegram':
        send_telegram(n, m)
    elif ch == 'teams':
        _json_post(n['teams_webhook'], fmt_teams(m))
    elif ch == 'slack':
        _json_post(n['slack_webhook'], _fit(m.chat(), fmt_slack, lambda o: len(o['blocks'][0]['text']['text']), 2900))
    elif ch == 'discord':
        _json_post(n['discord_webhook'], fmt_discord(m.chat()))
    elif ch == 'zulip':
        send_zulip(n, m)
    elif ch == 'nextcloud':
        send_nextcloud(n, m)
    elif ch == 'webhook':
        send_webhook(n, m, cfg, event, row)
    else:
        raise SendError('unknown channel')


SECRET_KEYS = ('smtp_password', 'telegram_token', 'teams_webhook', 'slack_webhook', 'discord_webhook', 'zulip_api_key',
               'nextcloud_secret', 'webhook_url', 'webhook_secret', 'webhook_token')


def scrub(cfg, s):
    for k in SECRET_KEYS:
        v = cfg['notify'].get(k)
        if v and len(v) >= 6:
            s = s.replace(v, '[secret]')
            for part in re.split(r'[/?&=:]', v):
                if len(part) >= 16:
                    s = s.replace(part, '[secret]')
    return s


def process(app, row, broken=None):
    """Send one queued message. Returns the new status."""
    cfg, db = app.cfg, app.db
    n, ch, now = cfg['notify'], row['channel'], util.now()
    try:
        d = json.loads(row['details'] or '{}')
    except ValueError:
        d = {}

    def done(status, error):
        db.x('UPDATE notifications SET status=?, error=? WHERE id=?', (status, error, row['id']))
        return status
    if not configured(n, ch):
        return done('failed', 'not_configured')
    if not row['test'] and not active(n, ch):
        return done('skipped', 'channel_off')
    if not row['test'] and not still_relevant(db, row['event'], d):
        return done('skipped', 'obsolete')
    if not row['test']:
        sent = db.one("SELECT COUNT(*) FROM notifications WHERE channel=? AND status='sent' AND sent_at>?",
                      (ch, now - 3600))[0]
        if sent >= n['max_per_hour'] * (3 if row['severity'] == 'critical' else 1):
            return done('suppressed', 'max_per_hour')
    try:
        m = render(db, cfg, row['event'], d)
        send(cfg, ch, row['event'], m, row)
    except SendError as e:
        attempts = row['attempts'] + 1
        err = scrub(cfg, str(e))
        if broken is not None and err.startswith(('connection failed', 'cannot resolve', 'TimeoutError', 'timeout')):
            broken.add(ch)
        if attempts <= len(BACKOFF) and not row['test']:
            db.x("UPDATE notifications SET status='pending', attempts=?, next_at=?, error=? WHERE id=?",
                 (attempts, now + BACKOFF[attempts - 1], util.clip(err, 300), row['id']))
            return 'retry'
        db.x("UPDATE notifications SET status='failed', attempts=?, error=? WHERE id=?", (attempts, util.clip(err, 300), row['id']))
        app.audit.log('notify.failed', 'system', 'system', None, 'failed', notification=row['id'], channel=ch,
                      event=row['event'], error=util.clip(err, 200), test=bool(row['test']))
        return 'failed'
    db.x("UPDATE notifications SET status='sent', attempts=attempts+1, sent_at=?, error=NULL WHERE id=?", (now, row['id']))
    return 'sent'


def remind(app):
    """One reminder listing the open alerts, every notify.remind_hours (counted from the newest reminder)."""
    cfg, db = app.cfg, app.db
    hours = cfg['notify']['remind_hours']
    if not hours:
        return 0
    now = util.now()
    rows = db.q("SELECT id, kind, severity, details, created_at, reminded_at FROM alerts WHERE state='open' ORDER BY id")
    due = [r for r in rows if now - (r['reminded_at'] or r['created_at']) >= hours * 3600]
    if not due:
        return 0
    from .alerts import summary
    items = [{'id': r['id'], 'kind': r['kind'], 'summary': summary(r)} for r in rows[:5]]
    enqueue(db, cfg, 'alert.reminder', {'open': len(rows), 'items': items}, severity='critical' if any(
        r['severity'] == 'critical' for r in rows) else 'warning')
    db.x("UPDATE alerts SET reminded_at=? WHERE state='open'", (now,))
    return len(rows)


def daily_report(app, now=None):
    """Once a day at notify.report_hour: what happened in the last 24 hours. Returns the details, or None."""
    cfg, db = app.cfg, app.db
    hour = cfg['notify'].get('report_hour', -1)
    if hour is None or hour < 0:
        return None
    now = now or util.now()
    lt = time.localtime(now)
    day = time.strftime('%Y-%m-%d', lt)
    if lt.tm_hour < hour or db.get_meta('notify.report_day') == day:
        return None
    db.set_meta('notify.report_day', day)        # first: one report a day even if sending fails later
    since, prev = now - 86400, now - 2 * 86400

    def counts(a, b):
        r = db.one("SELECT COUNT(*) n, SUM(outcome='blocked') b, SUM(outcome='logged') l FROM events WHERE ts>=? AND ts<?", (a, b))
        return r['n'] or 0, r['b'] or 0, r['l'] or 0
    n, b, lg = counts(since, now)
    pn, pb, pl = counts(prev, since)
    d = {'day': day, 'events': n, 'blocked': b, 'logged': lg, 'prev_events': pn, 'prev_blocked': pb, 'prev_logged': pl,
         'sources': db.one("SELECT COUNT(DISTINCT src_ip) FROM events WHERE ts>=? AND origin='external'", (since,))[0],
         # the time index first (the day's rows), then group: never a scan of the whole history
         'top_hosts': [[r['host'], r['c']] for r in db.q('SELECT host, COUNT(*) c FROM events INDEXED BY events_ts WHERE ts>=? '
                                                          'GROUP BY host ORDER BY c DESC LIMIT 3', (since,))],
         'top_rules': [[r['rule_id'], r['c']] for r in db.q(
             'SELECT er.rule_id, COUNT(*) c FROM events e INDEXED BY events_ts JOIN event_rules er ON er.event_id=e.id '
             'WHERE e.ts>=? AND er.rule_id NOT IN (%s) GROUP BY er.rule_id ORDER BY c DESC LIMIT 3'
             % ','.join(str(int(x)) for x in sorted(util.SCORING_RULES)), (since,))],
         'open_alerts': db.one("SELECT COUNT(*) FROM alerts WHERE state='open'")[0],
         'applied': db.one("SELECT COUNT(*) FROM audit WHERE action='change.applied' AND ts>=?", (since,))[0],
         'proposed': db.one("SELECT COUNT(*) FROM changes WHERE proposed_by='analyst' AND created_at>=?", (since,))[0]}
    enqueue(db, cfg, 'report.daily', d, severity='warning' if d['open_alerts'] else 'info')
    return d


def run(app, log=print, limit=200):
    """jt-waf-mgr-notify.service: send what is due, remind open alerts, forget old rows."""
    cfg, db = app.cfg, app.db
    try:
        os.unlink(request_file(cfg))     # first: the path unit starts the job again while it exists
    except OSError:
        pass
    now = util.now()
    db.x("UPDATE notifications SET status='pending' WHERE status='sending' AND next_at<?", (now - 600,))
    try:
        remind(app)
    except Exception as e:      # a reminder problem must not stop the sending
        log('notify: reminder failed: %s' % type(e).__name__)
    counts = {}
    broken = set()
    for _ in range(3):          # rows queued while sending (a failure audit, a reminder) go out in the same run
        rows = db.q("SELECT * FROM notifications WHERE status='pending' AND next_at<=? ORDER BY id LIMIT ?", (util.now(), limit))
        if not rows:
            break
        for r in rows:
            if r['channel'] in broken:
                # this channel did not answer a moment ago: try its other messages next time
                db.x("UPDATE notifications SET next_at=? WHERE id=? AND status='pending'", (util.now() + 60, r['id']))
                counts['deferred'] = counts.get('deferred', 0) + 1
                continue
            if db.x("UPDATE notifications SET status='sending', next_at=? WHERE id=? AND status='pending'",
                    (util.now(), r['id'])).rowcount != 1:
                continue
            st = process(app, r, broken)
            counts[st] = counts.get(st, 0) + 1
    try:      # the periodic WAF review (stored even when notifications are off; sent below with the report)
        from . import review
        review.run_due(app)
        review.purge(app)
    except Exception as e:
        log('notify: review failed: %s: %s' % (type(e).__name__, util.clip(str(e), 200)))
    try:      # after what was due went out: the counting never delays an urgent message
        if cfg['notify']['enabled'] and daily_report(app):
            for r in db.q("SELECT * FROM notifications WHERE status='pending' AND event='report.daily' AND next_at<=?", (util.now(),)):
                if db.x("UPDATE notifications SET status='sending' WHERE id=? AND status='pending'", (r['id'],)).rowcount == 1:
                    st = process(app, r, broken)
                    counts[st] = counts.get(st, 0) + 1
    except Exception as e:
        log('notify: daily report failed: %s' % type(e).__name__)
    db.x('DELETE FROM notifications WHERE created_at<?', (now - KEEP_DAYS * 86400,))
    db.set_meta('notify.last_run', util.iso(now))
    if counts:
        log('notify: %s' % ', '.join('%s %d' % kv for kv in sorted(counts.items())))
    return counts


# --- reading (API) ---------------------------------------------------------------------------------------------

def delivery(r):
    try:
        d = json.loads(r['details'] or '{}')
    except ValueError:
        d = {}
    keep = {k: d[k] for k in ('change_id', 'run_id', 'alert_id', 'snapshot', 'kind') if k in d}
    return {'id': r['id'], 'created_at': util.iso(r['created_at']), 'event': r['event'], 'severity': r['severity'],
            'channel': r['channel'], 'status': r['status'], 'attempts': r['attempts'], 'error': r['error'],
            'sent_at': util.iso(r['sent_at']) if r['sent_at'] else None, 'test': bool(r['test']),
            'requested_by': r['requested_by'], 'ref': keep}


def status(app):
    n, db = app.cfg['notify'], app.db
    since = util.now() - 86400
    counts = {}
    for r in db.q('SELECT channel, status, COUNT(*) AS c FROM notifications WHERE created_at>? GROUP BY channel, status', (since,)):
        counts.setdefault(r['channel'], {})[r['status']] = r['c']
    return {'enabled': bool(n['enabled']), 'last_run': db.get_meta('notify.last_run'),
            'pending': db.one("SELECT COUNT(*) FROM notifications WHERE status IN ('pending', 'sending')")[0],
            'channels': [{'channel': c, 'enabled': bool(n.get(c + '_enabled')), 'configured': configured(n, c),
                          'active': active(n, c), 'last_24h': counts.get(c, {})} for c in CHANNELS],
            'events': [{'event': e, 'category': cat, 'severity': sev, 'default': on} for e, (cat, sev, on) in EVENTS.items()],
            'matrix': matrix(n), 'channel_list': list(CHANNELS)}


def today():
    return datetime.date.today().isoformat()
