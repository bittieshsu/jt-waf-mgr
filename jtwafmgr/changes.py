"""The change workflow (SPEC 6).

  checking -> pending_approval -> approved -> applying -> applied
      |              |                            \\-> apply_failed (rolled back automatically)
      \\-> failed     \\-> rejected                 applied -> rolled_back (a later version restored)
  any state before "applying" -> cancelled

Checks run in a background worker: static (the rule renders and the whole file passes the
expert-mode checks), evidence (access log / event history), sandbox (a throwaway nginx with the
production configuration plus the change). Loosening always needs a person's approval; API tokens
can propose but never approve. Applying is done by the separate root program (apply.py): this
side only writes a request into the spool directory and reads the result back.
"""
import base64
import collections
import datetime
import hashlib
import ipaddress
import json
import re
import os
import threading
import time
import traceback

from . import reasons, rulegen, util
from . import managed
from .managed import Managed, sha256

# the written reason an approval with a one-time code takes (0.5.7: 10 was too many to type)
NOTE_MIN = 4
FINAL = ('applied', 'rejected', 'cancelled', 'failed', 'apply_failed', 'rolled_back')
OPS = ('add', 'modify', 'disable', 'enable', 'delete')
DEFAULT_SETTINGS = {
    'approval.single_admin_mode': False,        # proposer may approve own change (audited, OTP for loosening)
    'apply.auto_tighten': False,                # tightening that passed every check applies without approval
    'apply.auto_tighten_daily_limit': 10,
    'apply.auto_tighten_analyst': False,        # the event analysis' confident blocks too (same conditions)
    'apply.auto_tighten_intel': True,           # threat intelligence's virtual patches (external only, the sandbox passed; the
                                                # access logs' evidence clean where they can show it -- a body parameter's name
                                                # cannot be: the sandbox alone, 0.5.10; exploited and affecting us: no daily limit)
    'sandbox.required': True,
    'health.urls': [],                          # ["https://app.example.com/", ...] checked before/after apply
    'apply.wait_old_workers_seconds': 120,
}


class ChangeError(Exception):
    def __init__(self, code, status=400, **details):
        super().__init__(code)
        self.code, self.status, self.details = code, status, details


class Workflow:
    def __init__(self, app):
        self.app = app
        self.db = app.db
        self.cfg = app.cfg
        self.managed = Managed(app.db, app.cfg, app.site)
        self._wake = threading.Event()
        self._stop = threading.Event()
        self.sandbox = None     # set by app (sandbox.Sandbox) when available
        self.evidence = None    # set by app (evidence.Evidence)

    # --- settings -------------------------------------------------------------------------
    def _score_id(self):
        return (self.cfg['waf'].get('score_rule_ids') or [None])[0]

    def setting(self, key):
        return self.managed.setting(key, DEFAULT_SETTINGS.get(key))

    def settings(self):
        return {k: self.setting(k) for k in DEFAULT_SETTINGS}

    def set_setting(self, key, value, actor):
        self.check_setting(key, value)
        self.managed.set_setting(key, value, actor)

    def check_setting(self, key, value):
        """Raises ChangeError when the value cannot be stored (the import checks every value before it writes any)."""
        if key not in DEFAULT_SETTINGS:
            raise ChangeError('unknown_setting')
        d = DEFAULT_SETTINGS[key]
        if isinstance(d, bool) and not isinstance(value, bool):
            raise ChangeError('invalid_value')
        if isinstance(d, int) and not isinstance(d, bool) and (not isinstance(value, int) or isinstance(value, bool)
                                                               or not 0 <= value <= 10000):
            raise ChangeError('invalid_value')
        if key == 'health.urls':
            if not isinstance(value, list) or len(value) > 100:
                raise ChangeError('invalid_value')
            for u in value:
                if not isinstance(u, str) or not __import__('re').fullmatch(r'https?://[a-z0-9.-]+(?::\d{1,5})?/\S{0,500}', u):
                    raise ChangeError('invalid_value', url=str(u)[:100])

    # --- reading --------------------------------------------------------------------------
    def get(self, cid):
        r = self.db.one('SELECT * FROM changes WHERE id=?', (cid,))
        if not r:
            raise ChangeError('not_found', 404)
        return r

    def _proposed_ip(self, cid):
        """Where the proposal came from: the source address in its audit row (an API caller's machine, a person's)."""
        try:
            row = self.db.one("SELECT src_ip FROM audit WHERE action IN ('change.proposed', 'change.bundle_proposed') "
                              "AND json_extract(details, '$.change_id')=? ORDER BY id LIMIT 1", (cid,))
        except Exception:       # noqa: BLE001 -- an old SQLite without JSON: just not shown
            return None
        return row['src_ip'] if row else None

    def public(self, r, full=False):
        d = {'id': r['id'], 'op': r['op'], 'kind': r['kind'], 'item_id': r['item_id'], 'rule_id': r['rule_id'],
             'direction': r['direction'], 'state': r['state'], 'reason': r['reason'], 'proposed_by': r['proposed_by'],
             'proposed_via': r['proposed_via'], 'created_at': util.iso(r['created_at']),
             'updated_at': util.iso(r['updated_at']), 'spec': json.loads(r['spec']),
             'summary': summarize(r['kind'], json.loads(r['spec']), r['op']), 'error': r['error'],
             'applied_version': r['applied_version'], 'proposed_owner': r['proposed_owner'],
             'proposed_ip': self._proposed_ip(r['id']),
             'reason_parts': reasons.parse(r['reason'])}     # the system's own sentences, for the page to translate
        if full:
            checks = json.loads(r['checks'] or '{}')
            d.update({'rule_text': r['rule_text'], 'checks': checks, 'tests': json.loads(r['tests'] or '[]'),
                      'evidence_override': r['evidence_override'], 'base_version': r['base_version'],
                      'log': [{'ts': util.iso(x['ts']), 'actor': x['actor'], 'action': x['action'], 'note': x['note']}
                              for x in self.db.q('SELECT * FROM change_log WHERE change_id=? ORDER BY id', (r['id'],))],
                      'diff': checks.get('diff')})
        return d

    def list(self, state=None, limit=100, before_id=None):
        sql, args = 'SELECT * FROM changes WHERE 1=1', []
        if state == 'open':
            sql += ' AND state NOT IN (%s)' % ','.join('?' * len(FINAL))
            args += list(FINAL)
        elif state:
            sql += ' AND state=?'
            args.append(state)
        if before_id:
            sql += ' AND id<?'
            args.append(before_id)
        rows = self.db.q(sql + ' ORDER BY id DESC LIMIT ?', args + [limit + 1])
        return [self.public(r) for r in rows[:limit]], (str(rows[limit - 1]['id']) if len(rows) > limit else None)

    def log(self, cid, actor, action, note=''):
        self.db.x('INSERT INTO change_log(change_id, ts, actor, action, note) VALUES (?,?,?,?,?)',
                  (cid, util.now(), actor, action, note[:2000]))

    def _state(self, cid, state, error=None, **cols):
        sets = ['state=?', 'updated_at=?', 'error=?'] + ['%s=?' % k for k in cols]
        self.db.x('UPDATE changes SET %s WHERE id=?' % ', '.join(sets),
                  [state, util.now(), error] + list(cols.values()) + [cid])

    # --- proposing ------------------------------------------------------------------------
    def _build_op(self, op, kind, spec, item_id, via, role, taken=None):
        """Validate one rule operation and build its rule text. Returns a dict (nothing saved).
        taken: rule ids already handed out (by earlier operations of the same bundle)."""
        if op not in OPS:
            raise ChangeError('invalid_op')
        spec = spec if isinstance(spec, dict) else {}
        taken = set(taken or ())
        item = None
        if op != 'add':
            item = self.managed.item(item_id) if item_id else None
            if not item or item['deleted'] or item['kind'] == 'comment':
                raise ChangeError('item_not_found', 404)
            kind = item['kind']
            if op in ('disable',) and not item['enabled'] or op == 'enable' and item['enabled']:
                raise ChangeError('no_effect')
        if kind not in rulegen.KINDS:
            raise ChangeError('invalid_kind')
        if kind == 'pause':
            # the pause rules are the pause switch's alone (pause.py: an administrator, a one-time code, an audit
            # record and a notification); never through the ordinary change requests
            raise ChangeError('pause_reserved', 403)
        if kind == 'raw' and (via != 'user' or role != 'admin') and op in ('add', 'modify'):
            raise ChangeError('raw_admin_only', 403)
        rule_id = item['rule_id'] if item else None
        text = item['text'] if item else ''
        if op == 'enable':
            # written again by this version (a rule switched off before a fix of the rule generator must not come back
            # as it was): the change shows and checks the text that will be applied
            text = (self._enable_text(kind, item_id) or {}).get('text') or text
        if kind == 'crowdsec' and op in ('add', 'modify'):
            spec = self._hub_spec(spec, json.loads(item['spec']) if item else None)
        if kind == 'confident_block' and op == 'add' and isinstance(spec, dict) and spec.get('target') in rulegen.BODY_TARGETS:
            # phase 2 (a parameter name, 0.5.8), like the hub's rules: before the rule adding the critical score
            spec = dict(spec)
            spec.pop('before_rule_id', None)
            score = (self.cfg['waf'].get('score_rule_ids') or [None])[0]
            if score and any(it['rule_id'] == score and it['placement'] == 'before' for it in self.managed.items()):
                spec['before_rule_id'] = score
        if op in ('add', 'modify'):
            if op == 'add' and kind == 'crowdsec':
                try:
                    rule_id = self.managed.next_rule_ids(kind, spec['_count'], extra=taken)
                except ValueError:
                    raise ChangeError('id_range_full', 409)
            elif op == 'modify' and kind == 'crowdsec' and spec['_count'] > int(json.loads(item['spec']).get('rule_count') or 1):
                more = set(range(rule_id, rule_id + spec['_count'])) - set(managed.id_run(rule_id, item['spec']))
                # the item's own runs (its earlier changes, which may have been longer) are not someone else's
                if more & (self.managed.occupied_ids(exclude_start=rule_id) | taken) or \
                        rule_id + spec['_count'] - 1 > self.cfg['waf']['hub_range'][1]:
                    raise ChangeError('hub_more_rules', 409, rule_id=rule_id)
            if op == 'add':
                if kind == 'crowdsec':
                    pass
                elif kind == 'raw':
                    ids = rulegen.check_raw_text(spec.get('text') or '', cfg=self.cfg)
                    rule_id = ids[0] if ids else None
                    if rule_id is not None and (rule_id in self.managed.occupied_ids() or rule_id in taken):
                        raise ChangeError('rule_id_in_use', 409, rule_id=rule_id)
                else:
                    try:
                        rule_id = self.managed.next_rule_id(kind, extra=taken)
                    except ValueError:
                        raise ChangeError('id_range_full', 409)
            spec.pop('_count', None)
            try:
                spec, text, _ = rulegen.build(kind, spec, rule_id, self.cfg)
            except rulegen.SpecError as e:
                raise ChangeError('invalid_spec', 422, field=e.field, reason=e.code, **e.details)
            if kind == 'country':
                self._country_ready(spec)
            if op == 'add' and spec.get('before_rule_id') in rulegen.pause_ids(self.cfg):
                raise ChangeError('invalid_spec', 422, field='before_rule_id', reason='pause_reserved')
            if op == 'add' and spec.get('before_rule_id'):
                pl = spec.get('placement', 'before')
                if not any(it['rule_id'] == spec['before_rule_id'] and it['placement'] == pl
                           for it in self.managed.items()) and spec['before_rule_id'] not in taken:
                    raise ChangeError('invalid_spec', 422, field='before_rule_id', reason='anchor_not_found',
                                      rule_id=spec['before_rule_id'])
        else:
            spec = json.loads(item['spec'])
        d = rulegen.direction(op, kind, text)
        if op == 'modify' and kind == 'crowdsec':
            # 0.5.57: the same CrowdSec rule (the same file) for more sites only is tightening, not a changed rule
            d = hub_modify_direction(json.loads(item['spec']), spec)
        if op == 'modify' and kind == 'country':
            try:
                d = rulegen.country_modify_direction(json.loads(item['spec']), spec, item['text'], text)
            except (ValueError, TypeError):
                d = 'loosen'
        return {'op': op, 'kind': kind, 'item_id': item_id if op != 'add' else None, 'rule_id': rule_id, 'spec': spec,
                'text': text, 'direction': d}

    def _hub_spec(self, spec, old=None):
        """A CrowdSec rule as proposed: the person names the rule, its sites and sources; the rule file, its hash and
        commit, the licence and the hub's own test requests come from the synced index (never from the request)."""
        from . import hub, miniyaml
        name = spec.get('name') if spec.get('name') is not None else (old or {}).get('name')
        if old is not None and name != old.get('name'):
            raise ChangeError('invalid_spec', 422, field='name', reason='name_changed')
        idx = hub.read_index(self.cfg) or {}
        r = next((x for x in idx.get('rules') or [] if x.get('name') == name), None)
        if r is None:
            raise ChangeError('hub_rule_not_found', 404)
        if not r.get('ok'):
            raise ChangeError('hub_not_convertible', 409, reason=r.get('reason'))
        if not r.get('tests'):
            # the sandbox must see the hub's own attack requests refused (the converted rule does what the hub's does)
            raise ChangeError('hub_no_tests', 409, reason=r.get('tests_reason'))
        raw = r.get('yaml') or ''
        if hashlib.sha256(raw.encode('utf-8')).hexdigest() != r.get('sha256'):
            raise ChangeError('hub_rule_unreadable', 409)
        try:
            n = len(hub._alternatives(miniyaml.loads(raw.encode('utf-8')))[0])
        except (miniyaml.YamlError, hub.Unsupported):
            raise ChangeError('hub_not_convertible', 409)
        if old is None and any(it['kind'] == 'crowdsec' and json.loads(it['spec'] or '{}').get('name') == name
                               for it in self.managed.items()):
            raise ChangeError('hub_rule_in_use', 409)      # one item per rule: change its sites with an update
        if old is None:
            # a change adding the same rule still on its way (0.4.98: the threat intelligence's own change for two sites
            # and a person's for all sites were both applied, the rule twice)
            pending = self._open_hub_adds().get(name)
            if pending is not None:
                raise ChangeError('hub_rule_pending', 409, change_id=pending)
        all_sites = bool(spec['all_sites']) if 'all_sites' in spec else bool((old or {}).get('all_sites'))
        hosts = spec.get('hosts') if spec.get('hosts') is not None else (old or {}).get('hosts')
        if all_sites:
            hosts = []
        source = spec.get('source') or (old or {}).get('source') or 'external'
        commit = idx.get('commit') if isinstance(idx.get('commit'), str) else None
        out = {'name': name, 'yaml': raw, 'sha256': r['sha256'], 'commit': commit, 'hosts': hosts, 'all_sites': all_sites,
               'source': source,
               'note': spec.get('note') if spec.get('note') is not None else (old or {}).get('note', ''),
               'license': idx.get('license') or '', 'tests': r['tests'], 'fp_warning': bool(r.get('fp_warning')),
               '_count': n}
        score = (self.cfg['waf'].get('score_rule_ids') or [None])[0]
        if score and any(it['rule_id'] == score and it['placement'] == 'before' for it in self.managed.items()):
            # phase 2, like the hub's rules: before the rule that adds the critical score for a confident match
            out['before_rule_id'] = score
        return out

    def _with_hub_tests(self, built, tests):
        """The hub's own attack requests for each CrowdSec rule of the change: sent to its first site from outside, each
        must be refused by one of the rule's own ids; the ordinary requests of the hub's tests must not match any of them
        (whatever else the site's rules do with them). A rule for all sites: sent to a name no site has."""
        from . import hub
        added = []
        for b in built:
            if b['kind'] != 'crowdsec' or b['op'] not in ('add', 'modify', 'enable'):
                continue
            sp = b['spec']
            host = hub.TEST_HOST if sp.get('all_sites') else sp['hosts'][0].replace('*', 'www')
            ids = list(managed.id_run(b['rule_id'], sp))
            for t in sp.get('tests') or []:
                c = {'host': host, 'method': t['method'], 'path': t['path'].replace(hub.TEST_HOST, host),
                     'headers': {k: v.replace(hub.TEST_HOST, host) for k, v in (t.get('headers') or {}).items()},
                     'source': 'external', 'upstream': sp['name']}
                if t.get('expect') == 'pass':
                    c.update(expect='any', absent_rules=ids)
                else:
                    c.update(expect=403, present_any_rules=ids)
                if t.get('body_b64'):
                    raw = base64.b64decode(t['body_b64']).replace(hub.TEST_HOST.encode(), host.encode())
                    c['body_b64'] = base64.b64encode(raw).decode('ascii')
                elif t.get('body') is not None:
                    c['body'] = t['body'].replace(hub.TEST_HOST, host)
                added.append(c)
        if not added:
            return tests
        if len(tests) + len(added) > 60:
            raise ChangeError('invalid_tests', reason='at most 60 tests (each CrowdSec rule brings the hub\'s own)')
        _check_tests(added, internal=True)
        return tests + added

    def _start(self, reason, tests):
        reason = (reason or '').strip()
        if not reason or len(reason) > 2000:
            raise ChangeError('reason_required')
        if not self.managed.adopted():
            raise ChangeError('not_adopted', 409)
        tests = tests or []
        _check_tests(tests)
        return reason, tests

    def _country_ready(self, spec):
        """A country rule needs the feature on and staged lists for each of its countries (the root program builds
        its list file from them before the rule is applied)."""
        if not self.cfg['countries']['enabled']:
            raise ChangeError('countries_off', 409)
        from .countries import read_manifest
        man = read_manifest(self.cfg['countries']['dir'])
        if not man:
            raise ChangeError('countries_no_data', 409)
        missing = [c for c in spec['countries'] if c not in man['countries']]
        if missing:
            raise ChangeError('invalid_spec', 422, field='countries', reason='unknown_country', countries=missing[:10])

    def _country_tests(self, spec):
        """Sandbox tests of a country rule: a request from an address of a country that passes (200) and from one
        that is refused (403), plus the same site from inside (always passes)."""
        from .countries import Lookup
        if spec.get('host', {}).get('mode') != 'exact':
            return []
        host = spec['host']['value'].replace('*', 'www')
        listed = spec['countries']
        other = next((c for c in ('US', 'DE', 'BR', 'CN', 'RU', 'IN', 'FR', 'GB', 'JP', 'TW') if c not in listed), None)
        lk = Lookup(self.cfg['countries']['dir'], listed[:1] + ([other] if other else []))
        out = []
        a, b = lk.sample(listed[0]), lk.sample(other) if other else None
        inside, outside = (200, 403) if spec['mode'] == 'allow' else (403, 200)
        if a:
            out.append({'host': host, 'path': '/', 'method': 'GET', 'source': 'external', 'src_ip': a, 'expect': inside})
        if b:
            out.append({'host': host, 'path': '/', 'method': 'GET', 'source': 'external', 'src_ip': b, 'expect': outside})
        out.append({'host': host, 'path': '/', 'method': 'GET', 'source': 'internal', 'expect': 200})
        return out

    def _with_country_tests(self, built, tests):
        for b in built:
            if b['kind'] == 'country' and b['op'] in ('add', 'modify', 'enable'):
                tests = tests + self._country_tests(b['spec'])
        if len(tests) > 50:
            raise ChangeError('invalid_tests', reason='at most 50 tests (country rules add 3 each)')
        return tests

    def propose(self, op, kind, spec, reason, actor, via='user', item_id=None, tests=None, role=None, owner=None):
        if op not in OPS:
            raise ChangeError('invalid_op')
        reason, tests = self._start(reason, tests)
        b = self._build_op(op, kind, spec, item_id, via, role)
        tests = self._with_hub_tests([b], self._with_country_tests([b], tests))
        return self._insert(b['op'], b['kind'], b['item_id'], b['rule_id'], b['spec'], b['direction'], reason, actor, via,
                            b['text'], tests, owner)

    def _insert(self, op, kind, item_id, rule_id, spec, direction, reason, actor, via, text, tests, owner):
        t = util.now()
        with self.db.tx() as c:
            cur = c.execute('INSERT INTO changes(op, kind, item_id, rule_id, spec, direction, state, reason, proposed_by, '
                            'proposed_via, created_at, updated_at, rule_text, tests, proposed_owner) '
                            'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                            (op, kind, item_id, rule_id, json.dumps(spec), direction, 'checking', reason, actor, via, t, t,
                             text, json.dumps(tests), owner or (actor if via == 'user' else None)))
            cid = cur.lastrowid
        self.log(cid, actor, 'proposed', reason)
        self.app.audit.log('change.proposed', actor, 'token' if via == 'api' else 'user', None, 'ok', change_id=cid,
                           direction=direction, kind=kind, op=op, rule_id=rule_id)
        self._wake.set()
        return cid

    # --- several operations as one change ------------------------------------------------------
    BUNDLE_MAX = 100
    BUNDLE_MAX_BLOCKS = 20       # confident blocks per bundle (each one is checked against the logs and in the sandbox)

    def propose_bundle(self, ops, reason, actor, via='user', tests=None, role=None, owner=None):
        """Several rule operations as ONE change: checked (static, evidence for each, sandbox for the
        result), approved and applied together -- one version, one reload, one rollback.
        ops: [{'op', 'kind'?, 'spec'?, 'item_id'?}]. Tightening only when every operation tightens."""
        reason, tests = self._start(reason, tests)
        if not isinstance(ops, list) or not 1 <= len(ops) <= self.BUNDLE_MAX:
            raise ChangeError('invalid_bundle', 422, limit=self.BUNDLE_MAX)
        built, taken, items, names = [], set(), set(), set()
        for i, o in enumerate(ops):
            if not isinstance(o, dict):
                raise ChangeError('invalid_bundle', 422, index=i)
            iid = o.get('item_id')
            if iid is not None and (not isinstance(iid, int) or isinstance(iid, bool)):
                raise ChangeError('invalid_bundle', 422, index=i, reason='item_id')
            try:
                b = self._build_op(str(o.get('op') or 'add'), str(o.get('kind') or ''), o.get('spec'), o.get('item_id'),
                                   via, role, taken)
            except ChangeError as e:
                e.details = dict(e.details or {}, index=i)
                raise
            if b['kind'] == 'crowdsec' and b['op'] == 'add':
                if b['spec']['name'] in names:
                    raise ChangeError('invalid_bundle', 422, index=i, reason='hub_rule_twice')
                names.add(b['spec']['name'])
            if b['item_id'] is not None:
                if b['item_id'] in items:
                    raise ChangeError('invalid_bundle', 422, index=i, reason='item_twice')
                items.add(b['item_id'])
            if b['op'] in ('add', 'modify') and b['rule_id'] is not None:
                # a CrowdSec rule's whole run, also the ids a modified one grows into
                taken.update(managed.id_run(b['rule_id'], b['spec']) if b['kind'] == 'crowdsec' else (b['rule_id'],))
            built.append(b)
        if sum(1 for b in built if b['kind'] == 'confident_block' and b['op'] in ('add', 'modify', 'enable')) > self.BUNDLE_MAX_BLOCKS:
            raise ChangeError('invalid_bundle', 422, reason='too_many_blocks', limit=self.BUNDLE_MAX_BLOCKS)
        direction = 'tighten' if all(b['direction'] == 'tighten' for b in built) else 'loosen'
        tests = self._with_hub_tests(built, self._with_country_tests(built, tests))
        text = '\n\n'.join('# %s %s %s\n%s' % (b['op'], b['kind'], b['rule_id'] or '', b['text'] or '')
                            for b in built)[:200000]
        spec = {'ops': [{k: b[k] for k in ('op', 'kind', 'item_id', 'rule_id', 'spec', 'direction')} for b in built]}
        return self._insert('bundle', 'bundle', None, None, spec, direction, reason, actor, via, text, tests, owner)

    # --- rules written by an older rule generator --------------------------------------------
    REGEN_KINDS = ('exclusion', 'confident_block', 'redaction', 'plugin', 'country', 'crowdsec')
    REGEN_TESTS_PER_ITEM = 2

    def _open_hub_adds(self):
        """CrowdSec rule name -> the open change that adds it (a single operation or a bundle's)."""
        out = {}
        for r in self.db.q("SELECT id, op, kind, spec FROM changes WHERE (kind='crowdsec' OR op='bundle') AND state NOT IN (%s) "
                           "ORDER BY id" % ','.join('?' * len(FINAL)), FINAL):
            try:
                spec = json.loads(r['spec'])
                ops = spec.get('ops', []) if r['op'] == 'bundle' else [{'op': r['op'], 'kind': r['kind'], 'spec': spec}]
                for b in ops:
                    if b.get('op') == 'add' and b.get('kind') == 'crowdsec' and isinstance((b.get('spec') or {}).get('name'), str):
                        out.setdefault(b['spec']['name'], r['id'])
            except (ValueError, AttributeError, TypeError):
                continue
        return out

    def _open_items(self):
        """item id -> the open change that touches it (a single operation or a bundle's)."""
        out = {}
        for r in self.db.q('SELECT id, op, item_id, spec FROM changes WHERE state NOT IN (%s)' % ','.join('?' * len(FINAL)),
                           FINAL):
            if r['item_id'] is not None:
                out.setdefault(r['item_id'], r['id'])
            if r['op'] == 'bundle':
                try:
                    for b in json.loads(r['spec']).get('ops', []):
                        if b.get('item_id') is not None:
                            out.setdefault(b['item_id'], r['id'])
                except (ValueError, AttributeError, TypeError):
                    continue
        return out

    def outdated(self):
        """The enabled managed rules that this version would write differently from the same settings (a fix of the rule
        generator reaches a rule only when it is written again, 0.4.93: path rules and an encoded "?"):
        [{'item_id', 'rule_id', 'kind', 'ok', 'reason'?, 'open_change'?}]. A CrowdSec rule only while the synced hub
        file is the one it was written from (otherwise its update is on the CrowdSec page). Rules entered as text are
        in raw_path_rules()."""
        out, opened = [], self._open_items()
        hub_sha = None
        for it in self.managed.items():
            if it['kind'] not in self.REGEN_KINDS or it['rule_id'] is None or not it['enabled']:
                continue
            row = {'item_id': it['id'], 'rule_id': it['rule_id'], 'kind': it['kind'], 'ok': True}
            try:
                spec = json.loads(it['spec'] or '{}')
                _, text, _ = rulegen.build(it['kind'], spec, it['rule_id'], self.cfg)
            except (rulegen.SpecError, ValueError, TypeError) as e:
                row.update(ok=False, reason=getattr(e, 'code', None) or 'invalid_spec')
                out.append(row)
                continue
            if text.strip() == (it['text'] or '').strip():
                continue
            if it['kind'] == 'crowdsec':
                if hub_sha is None:
                    from . import hub
                    hub_sha = {r.get('name'): r.get('sha256') for r in (hub.read_index(self.cfg) or {}).get('rules') or []}
                if hub_sha.get(spec.get('name')) != spec.get('sha256'):
                    row.update(ok=False, reason='hub_changed')
            if it['id'] in opened:
                row['open_change'] = opened[it['id']]
            out.append(row)
        return out

    def raw_path_rules(self):
        """Enabled rules entered as text (adopted ones among them) that look at REQUEST_FILENAME the old way (not the
        raw path as well): they cannot be written again; a confident block on the raw request target covers what an
        encoded "?" hides from them (rulegen.PATH_GUARD_REGEX)."""
        return [it['rule_id'] for it in self.managed.items()
                if it['kind'] == 'raw' and it['enabled'] and it['rule_id'] is not None
                and re.search(r'\bREQUEST_FILENAME\b', it['text'] or '') and 'TX:1' not in (it['text'] or '')]

    def _item_tests(self, it, spec):
        """Test requests for a rule written again: the ones its own change brought (a confident block: only those it
        refuses itself -- another rule's test would fail the whole bundle). A CrowdSec rule brings the hub's own."""
        from .sandbox import _test_hits
        if it['kind'] == 'crowdsec':
            return []
        r = self.db.one('SELECT tests FROM changes WHERE id=?', (it['change_id'],)) if it.get('change_id') else None
        try:
            tests = [t for t in json.loads(r['tests'] or '[]') if isinstance(t, dict)] if r else []
        except ValueError:
            tests = []
        tests = [{k: v for k, v in t.items() if k not in ('present_any_rules', 'absent_rules', 'upstream', 'body_b64')}
                 for t in tests if t.get('expect') in (200, 403)]
        if it['kind'] == 'confident_block':
            tests = [t for t in tests if t.get('expect') == 403 and t.get('source', 'external') == 'external'
                     and _test_hits(spec, t)]
        return tests[:self.REGEN_TESTS_PER_ITEM]

    REGEN_ACTOR = 'rulegen'

    def propose_regenerate(self, owner, item_ids=None):
        """The outdated rules written again from their own settings, as bundles (at most BUNDLE_MAX_BLOCKS confident
        blocks and 50 tests each), proposed by the program on behalf of `owner` (the person who asked, or a token's
        creator): that person counts as the proposer and cannot approve it alone. Every bundle is checked as any
        change is and needs a person's approval."""
        rows = [x for x in self.outdated() if x['ok'] and not x.get('open_change')
                and (item_ids is None or x['item_id'] in item_ids)]
        if not rows:
            raise ChangeError('nothing_to_regenerate', 409)
        groups, cur, tests, blocks, missing = [], [], [], 0, []
        for x in rows:
            it = self.managed.item(x['item_id'])
            spec = json.loads(it['spec'] or '{}')
            ts = self._item_tests(it, spec)
            if it['kind'] == 'confident_block' and not ts:
                missing.append(it['rule_id'])        # no test it refuses itself: proposed on its own by a person
                continue
            nb = 1 if it['kind'] == 'confident_block' else 0
            if cur and (blocks + nb > self.BUNDLE_MAX_BLOCKS or len(tests) + len(ts) > 50 or len(cur) >= self.BUNDLE_MAX):
                groups.append((cur, tests))
                cur, tests, blocks = [], [], 0
            cur.append({'op': 'modify', 'item_id': it['id'], 'spec': spec, '_rule_id': it['rule_id']})
            tests += [t for t in ts if t not in tests]
            blocks += nb
        if cur:
            groups.append((cur, tests))
        if not groups:
            raise ChangeError('nothing_to_regenerate', 409, without_tests=missing)
        from . import __version__
        ids = []
        for ops, ts in groups:
            rids = ', '.join(str(o.pop('_rule_id')) for o in ops)
            reason = util.clip(reasons.text('regen', version=__version__, owner=owner, rules=rids), 2000)
            ids.append(self.propose_bundle(ops, reason, self.REGEN_ACTOR, via='api', tests=ts, owner=owner))
        return {'changes': ids, 'without_tests': missing}

    # --- rules file upload: a batch of ordinary proposals, never a direct write ---------------
    MAX_UPLOAD_ITEMS = 500

    def import_diff(self, placement, text):
        """Compare an uploaded rules file with the managed rules of one placement, rule by rule (by id).
        Nothing is saved. Rows: new | changed | same | missing | invalid | conflict."""
        if placement not in ('before', 'after'):
            raise ChangeError('invalid_placement')
        if not isinstance(text, str) or not text.strip() or len(text) > 1024 * 1024 or '\x00' in text:
            raise ChangeError('invalid_file')
        if not self.managed.adopted():
            raise ChangeError('not_adopted', 409)
        from .managed import split_items
        parts = [it for it in split_items(text) if it['text']]
        if len(parts) > self.MAX_UPLOAD_ITEMS:
            raise ChangeError('too_many_rules', 422, limit=self.MAX_UPLOAD_ITEMS)
        current = {it['rule_id']: it for it in self.managed.items() if it['placement'] == placement and it['rule_id']}
        rows, seen = [], set()
        norm = lambda t: '\n'.join(l.rstrip() for l in (t or '').strip().splitlines())   # noqa: E731
        for it in parts:
            row = {'rule_id': it['rule_id'], 'text': it['text'], 'current_text': None, 'item_id': None, 'kind': None,
                   'status': None, 'error': None}
            try:
                rulegen.check_raw_text(it['text'], cfg=self.cfg)
            except rulegen.SpecError as e:
                row.update(status='invalid', error='%s%s' % (e.code, (': ' + str(e.details.get('what'))) if e.details.get('what') else ''))
                rows.append(row)
                continue
            if it['rule_id'] is None:
                row.update(status='invalid', error='no_rule_id')
            elif it['rule_id'] in seen:
                row.update(status='invalid', error='duplicate_rule_id')
            elif it['rule_id'] in current:
                cur = current[it['rule_id']]
                row.update(current_text=cur['text'], item_id=cur['id'], kind=cur['kind'])
                if norm(cur['text']) == norm(it['text']):
                    row['status'] = 'same'
                elif cur['kind'] != 'raw':
                    row.update(status='conflict', error='template_rule')   # edit template rules with the form
                else:
                    row['status'] = 'changed'
            elif it['rule_id'] in self.managed.occupied_ids():
                row.update(status='conflict', error='rule_id_in_other_file')
            else:
                row['status'] = 'new'
            if it['rule_id'] is not None:
                seen.add(it['rule_id'])
            rows.append(row)
        for rid, cur in current.items():
            if rid not in seen and cur['kind'] != 'comment':
                rows.append({'rule_id': rid, 'text': None, 'current_text': cur['text'], 'item_id': cur['id'],
                             'kind': cur['kind'], 'status': 'missing', 'error': None})
        return rows

    def import_propose(self, placement, text, reason, user, delete_missing=False, as_one=False):
        """One ordinary change per difference, each checked, sandboxed and approved on its own -- or, with
        as_one, all differences as one change (one approval, one apply). New rules keep their place in the
        uploaded file: each goes right before the next rule of the file that already exists."""
        rows = self.import_diff(placement, text)
        reason = (reason or '').strip()
        if not reason:
            raise ChangeError('reason_required')
        if as_one:
            ops, existing_after = [], {}
            nxt = None
            for r in reversed(rows):                    # the next existing rule (file order) of each new rule
                if r['status'] == 'new':
                    existing_after[id(r)] = nxt
                elif r['status'] in ('same', 'changed') and r['rule_id']:
                    nxt = r['rule_id']
            for r in rows:
                if r['status'] == 'new':
                    sp = {'text': r['text'], 'placement': placement}
                    if existing_after.get(id(r)):
                        sp['before_rule_id'] = existing_after[id(r)]
                    ops.append({'op': 'add', 'kind': 'raw', 'spec': sp})
                elif r['status'] == 'changed':
                    ops.append({'op': 'modify', 'kind': 'raw', 'item_id': r['item_id'],
                                'spec': {'text': r['text'], 'placement': placement}})
                elif r['status'] == 'missing' and delete_missing:
                    ops.append({'op': 'delete', 'kind': r['kind'], 'item_id': r['item_id']})
            if not ops:
                raise ChangeError('nothing_to_import', 409)
            cid = self.propose_bundle(ops, reason, user['username'], role=user['role'])
            self.app.audit.log('managed.import_proposed', user['username'], 'user', None, 'ok', placement=placement,
                               changes=[cid], operations=len(ops), as_one=True)
            return {'changes': [{'rule_id': None, 'status': 'bundle', 'change_id': cid, 'operations': len(ops)}],
                    'skipped': []}
        made, skipped = [], []
        for r in rows:
            try:
                if r['status'] == 'new':
                    cid = self.propose('add', 'raw', {'text': r['text'], 'placement': placement}, reason, user['username'],
                                       role=user['role'])
                elif r['status'] == 'changed':
                    cid = self.propose('modify', 'raw', {'text': r['text'], 'placement': placement}, reason,
                                       user['username'], item_id=r['item_id'], role=user['role'])
                elif r['status'] == 'missing' and delete_missing:
                    cid = self.propose('delete', r['kind'], {}, reason, user['username'], item_id=r['item_id'],
                                       role=user['role'])
                else:
                    continue
                made.append({'rule_id': r['rule_id'], 'status': r['status'], 'change_id': cid})
            except ChangeError as e:
                skipped.append({'rule_id': r['rule_id'], 'status': r['status'], 'error': e.code})
        self.app.audit.log('managed.import_proposed', user['username'], 'user', None, 'ok', placement=placement,
                           changes=[m['change_id'] for m in made], skipped=len(skipped))
        return {'changes': made, 'skipped': skipped}

    # --- switching rules on and off, several at once ------------------------------------------
    TOGGLE_MAX = 300
    REMOVE_CHUNK = 20          # rule ids per exclusion / removal line

    @staticmethod
    def _removed_ids(it):
        """The rule ids a managed item removes (exclusion 'remove_rule', or SecRuleRemoveById / ctl in raw text)."""
        try:
            spec = json.loads(it['spec'] or '{}')
        except ValueError:
            spec = {}
        out = set()
        if it['kind'] == 'exclusion' and spec.get('action') == 'remove_rule':
            out |= {i for i in spec.get('rule_ids') or [] if isinstance(i, int)}
        if it['kind'] == 'raw':
            text = it.get('text') or ''
            for line in re.findall(r'SecRuleRemoveById\s+([\d,\s-]+)', text) + re.findall(r'ruleRemoveById=([\d,-]+)', text):
                for part in re.split(r'[\s,]+', line.strip()):
                    if part.isdigit():
                        out.add(int(part))
                    elif re.fullmatch(r'\d+-\d+', part):
                        lo, hi = map(int, part.split('-'))
                        if hi - lo <= 100000:
                            out |= set(range(lo, hi + 1))
        return out

    def toggle_plan(self, action, rule_ids, scope=None):
        """What switching these rules on or off takes, as bundle operations (nothing is created):
        managed site rules are disabled / enabled; CRS rules are disabled by exclusions for the chosen sites
        (scope {'mode': 'hosts', 'hosts': [...]}) or by a removal for every request ({'mode': 'all'}, an expert rule:
        admin only), and enabled again by switching off the managed items that remove them. Rules that cannot be
        switched here are listed in 'skipped' with the reason."""
        if action not in ('disable', 'enable'):
            raise ChangeError('invalid_action', 422)
        if not isinstance(rule_ids, list) or not rule_ids or len(rule_ids) > self.TOGGLE_MAX or \
                not all(isinstance(i, int) and not isinstance(i, bool) for i in rule_ids):
            raise ChangeError('invalid_rule_ids', 422, limit=self.TOGGLE_MAX)
        if not self.managed.adopted():
            raise ChangeError('not_adopted', 409)
        _, m = self.app.site.load()
        states = m.rule_states()
        loaded = {r.id: r for r in m.rules if r.id is not None}
        items = [it for it in self.managed.items() if it['kind'] != 'comment']
        by_rule = {it['rule_id']: it for it in items if it['rule_id']}
        system = set(self.cfg['waf']['threshold_rule_ids']) | set(self.cfg['waf']['score_rule_ids']) | \
            set(self.cfg['waf']['fallback_rule_ids']) | util.SCORING_RULES
        ops, skipped, crs_off, crs_on = [], [], [], set()
        for rid in dict.fromkeys(rule_ids):
            it = by_rule.get(rid)
            if it is not None:                                  # a managed site rule
                if bool(it['enabled']) == (action == 'enable'):
                    skipped.append({'id': rid, 'reason': 'already'})
                else:
                    ops.append({'op': action, 'item_id': it['id']})
                continue
            r = loaded.get(rid)
            if r is None:
                skipped.append({'id': rid, 'reason': 'not_loaded'})
            elif m.source_of(r) != 'crs':
                skipped.append({'id': rid, 'reason': 'not_managed'})
            elif rid in system:
                skipped.append({'id': rid, 'reason': 'system_rule'})
            else:
                st = (states.get(rid) or {}).get('state', 'on')
                if action == 'disable':
                    if st == 'off':
                        skipped.append({'id': rid, 'reason': 'already'})
                    else:
                        crs_off.append(rid)
                elif st == 'on':
                    skipped.append({'id': rid, 'reason': 'already'})
                elif st == 'inactive':
                    skipped.append({'id': rid, 'reason': 'paranoia_level'})
                else:
                    crs_on.add(rid)
        if crs_off:
            scope = scope if isinstance(scope, dict) else {}
            chunks = [crs_off[i:i + self.REMOVE_CHUNK] for i in range(0, len(crs_off), self.REMOVE_CHUNK)]
            if scope.get('mode') == 'all':
                for c in chunks:
                    ops.append({'op': 'add', 'kind': 'raw', 'spec': {
                        'text': '# switched off for every request\nSecRuleRemoveById %s' % ' '.join(map(str, c)),
                        'placement': 'after'}})
            elif scope.get('mode') == 'hosts':
                hosts = scope.get('hosts')
                if not isinstance(hosts, list) or not 1 <= len(hosts) <= 20 or not all(isinstance(h, str) for h in hosts):
                    raise ChangeError('invalid_scope', 422)
                for h in dict.fromkeys(x.strip().lower() for x in hosts):
                    for c in chunks:
                        ops.append({'op': 'add', 'kind': 'exclusion', 'spec': {
                            'host': {'mode': 'exact', 'value': h}, 'path': {'mode': 'any'},
                            'action': 'remove_rule', 'rule_ids': c}})
            else:
                raise ChangeError('scope_required', 422)
        if crs_on:
            done = set()
            for it in items:
                if not it['enabled']:
                    continue
                rem = self._removed_ids(it) & (crs_on | set(loaded))
                hit = rem & crs_on
                if not hit:
                    continue
                if rem <= crs_on:                    # the item removes only rules being switched on: switch it off
                    ops.append({'op': 'disable', 'item_id': it['id']})
                    done |= hit
                else:
                    for rid in sorted(hit - done):
                        skipped.append({'id': rid, 'reason': 'shared_item', 'item_rule_id': it['rule_id']})
                    done |= hit
            for rid in sorted(crs_on - done):
                skipped.append({'id': rid, 'reason': 'removed_outside'})   # not by a managed rule (crs-setup, plugin...)
        if len(ops) > self.BUNDLE_MAX:
            raise ChangeError('invalid_bundle', 422, limit=self.BUNDLE_MAX)
        return {'ops': ops, 'skipped': skipped[:self.TOGGLE_MAX]}

    def propose_toggle(self, action, rule_ids, scope, reason, actor, via='user', role=None, owner=None, strict=False):
        """toggle_plan as ONE change. strict (a whole category of CRS rules switched off): only an admin may approve,
        with a fresh one-time code and a written reason."""
        plan = self.toggle_plan(action, rule_ids, scope)
        if not plan['ops']:
            raise ChangeError('nothing_to_change', 409, skipped=plan['skipped'][:50])
        cid = self.propose_bundle(plan['ops'], reason, actor, via, role=role, owner=owner)
        if strict:
            r = self.get(cid)
            spec = json.loads(r['spec'])
            spec['strict'] = True
            self.db.x('UPDATE changes SET spec=? WHERE id=?', (json.dumps(spec), cid))
        return cid, plan

    # --- OWASP CRS versions --------------------------------------------------------------------------------------
    def propose_crs(self, mode, version, reason, actor, role=None):
        """Switch the CRS in use to a staged release (install) or to a version on the host (rollback), as a change:
        compared in the sandbox, approved by a person (never automatic), switched by the root program."""
        from . import crsupdate
        if role not in ('approver', 'admin'):
            raise ChangeError('forbidden', 403)
        if mode not in ('install', 'rollback', 'first_install') or not crsupdate.vtuple(str(version or '')):
            raise ChangeError('invalid_crs_request', 422)
        reason = (reason or '').strip()
        if len(reason) > 2000:              # 0.5.32: optional (the user: no minimum); the approval keeps its own note
            raise ChangeError('reason_too_long')
        open_ = self.db.one("SELECT id FROM changes WHERE op='crs' AND state NOT IN (%s)" % ','.join('?' * len(FINAL)), FINAL)
        if open_:
            raise ChangeError('crs_change_pending', 409, change_id=open_[0])
        loc = crsupdate.location(self.app.site)
        if mode == 'first_install':
            # no CRS yet: crs-<version> + a crs link next to the main ModSecurity file, its Includes after modsecurity.conf
            if loc:
                raise ChangeError('crs_in_use', 409)
            _, m = self.app.site.load()
            if not m.main_files:
                raise ChangeError('crs_not_found', 409)
            main = m.main_files[0]
            from .apply import Applier
            with open(main, encoding='utf-8', errors='replace') as fh:
                incs = Applier.includes(main, fh.read())
            anchor = next((p for p in sorted(incs, key=incs.get) if os.path.basename(p) == 'modsecurity.conf'), None)
            crs_path = os.path.join(os.path.dirname(main), 'crs')
            if os.path.lexists(crs_path):
                raise ChangeError('crs_path_exists', 409)
            spec = {'mode': mode, 'to': version, 'from': None, 'crs_path': crs_path, 'main_conf': main, 'anchor': anchor}
        else:
            if not loc or not loc['version']:
                raise ChangeError('crs_not_found', 409)
            if version == loc['version']:
                raise ChangeError('crs_in_use', 409)
            spec = {'mode': mode, 'to': version, 'from': loc['version'], 'crs_path': loc['path']}
        if mode in ('install', 'first_install'):
            staged = crsupdate.read_status(self.cfg).get('staged') or {}
            if staged.get('version') != version or not os.path.isdir(staged.get('path') or ''):
                raise ChangeError('crs_not_staged', 409)
            got = hashlib.sha256(json.dumps(crsupdate.manifest(staged['path']), sort_keys=True).encode()).hexdigest()
            if got != staged.get('manifest_sha256'):
                raise ChangeError('crs_stage_changed', 409)
            spec['staged'] = {k: staged[k] for k in ('path', 'tarball', 'tarball_sha256', 'manifest_sha256')}
            spec['staged']['tarball_path'] = os.path.join(os.path.dirname(staged['path']), staged['tarball'])
        elif version not in loc['versions']:
            raise ChangeError('crs_not_on_host', 409)
        t = util.now()
        with self.db.tx() as c:
            cid = c.execute('INSERT INTO changes(op, kind, spec, direction, state, reason, proposed_by, created_at, updated_at) '
                            "VALUES ('crs', 'system', ?, 'loosen', 'checking', ?, ?, ?, ?)",
                            (json.dumps(spec), reason, actor, t, t)).lastrowid
        self.log(cid, actor, 'proposed', 'CRS %s -> %s (%s)' % (spec['from'] or 'none', version, mode))
        self.app.audit.log('change.proposed', actor, 'user', None, 'ok', change_id=cid, op='crs', mode=mode,
                           crs_from=spec['from'], crs_to=version)
        self._wake.set()
        return cid

    # --- nginx update (nginxup.py checks it, nginxswap.py does it as root) -------------------------------------------
    def nginx_way_back(self):
        """The applied nginx change a rollback would undo: the newest applied one (an update, finished update, module
        switch or rollback), when nothing else changed nginx since (the root program checks the files itself)."""
        from . import nginxup
        r = self.db.one("SELECT * FROM changes WHERE op='nginx' AND state='applied' ORDER BY id DESC LIMIT 1")
        if not r:
            return None
        spec = json.loads(r['spec'] or '{}')
        st = nginxup.read_status(self.cfg)
        now = st.get('installed')
        # what it installed (target) and what was there before (installed); the same for a rollback, read backwards
        back, to = spec.get('target'), spec.get('installed')
        return {'change_id': r['id'], 'mode': spec.get('mode'), 'installed_by_it': back, 'back_to': to,
                'applied_at': util.iso(r['updated_at']), 'current': now, 'matches': not now or now == back}

    def propose_nginx_rollback(self, reason, actor, role=None):
        """Back to the nginx package and module before the newest applied nginx change (0.5.1): the root program kept
        them. An admin approves it with a one-time code like any nginx change."""
        if role != 'admin':
            raise ChangeError('forbidden', 403)
        reason = (reason or '').strip()
        if not reason or len(reason) > 2000:
            raise ChangeError('reason_required')
        open_ = self.db.one("SELECT id FROM changes WHERE op='nginx' AND state NOT IN (%s)" % ','.join('?' * len(FINAL)), FINAL)
        if open_:
            raise ChangeError('nginx_change_pending', 409, change_id=open_[0])
        wb = self.nginx_way_back()
        if not wb:
            raise ChangeError('nothing_to_roll_back', 409)
        if not wb['matches']:
            raise ChangeError('nginx_changed_since', 409, installed=wb['current'], expected=wb['installed_by_it'])
        old = json.loads(self.get(wb['change_id'])['spec'])
        spec = {'mode': 'rollback', 'from_change': wb['change_id'], 'package': old.get('package'),
                'installed': wb['installed_by_it'], 'target': wb['back_to']}
        return self._insert_nginx(spec, reason, actor)

    def propose_nginx_module(self, sha256, reason, actor, role=None):
        """Another trusted ModSecurity module for the installed nginx (0.5.1): a module built against another
        libmodsecurity, or the one before. Root has its own copy (trusted with nginx-module-trust)."""
        from . import nginxup
        from .nginxswap import trusted_modules
        if role != 'admin':
            raise ChangeError('forbidden', 403)
        reason = (reason or '').strip()
        if not reason or len(reason) > 2000:
            raise ChangeError('reason_required')
        sha256 = str(sha256 or '').strip().lower()
        if not re.fullmatch(r'[0-9a-f]{64}', sha256):
            raise ChangeError('invalid_request', 422)
        if sha256 not in trusted_modules():
            raise ChangeError('module_not_trusted', 409)
        open_ = self.db.one("SELECT id FROM changes WHERE op='nginx' AND state NOT IN (%s)" % ','.join('?' * len(FINAL)), FINAL)
        if open_:
            raise ChangeError('nginx_change_pending', 409, change_id=open_[0])
        st = nginxup.read_status(self.cfg)
        inst = st.get('installed')
        if not inst:
            raise ChangeError('nginx_not_ready', 409, state=st.get('state'))
        spec = {'mode': 'module', 'package': st.get('package') or 'nginx', 'installed': inst, 'target': inst,
                'module_sha256': sha256}
        return self._insert_nginx(spec, reason, actor)

    def _insert_nginx_row(self, spec, reason, actor, t):
        """One open nginx change at a time, checked in the same statement as the insert (0.5.25: the job's own proposal
        and a person's rollback could both pass a check made before)."""
        with self.db.tx() as c:
            cur = c.execute('INSERT INTO changes(op, kind, spec, direction, state, reason, proposed_by, created_at, updated_at) '
                            "SELECT 'nginx', 'system', ?, 'neutral', 'checking', ?, ?, ?, ? WHERE NOT EXISTS "
                            "(SELECT 1 FROM changes WHERE op='nginx' AND state NOT IN (%s))" % ','.join('?' * len(FINAL)),
                            (json.dumps(spec), reason, actor, t, t) + tuple(FINAL))
            if cur.rowcount != 1:
                open_ = c.execute("SELECT id FROM changes WHERE op='nginx' AND state NOT IN (%s)" % ','.join('?' * len(FINAL)),
                                  FINAL).fetchone()
                raise ChangeError('nginx_change_pending', 409, change_id=open_[0] if open_ else None)
            return cur.lastrowid

    def _insert_nginx(self, spec, reason, actor):
        t = util.now()
        cid = self._insert_nginx_row(spec, reason, actor, t)
        self.log(cid, actor, 'proposed', summarize('system', spec, 'nginx'))
        self.app.audit.log('change.proposed', actor, 'user', None, 'ok', change_id=cid, op='nginx', mode=spec['mode'],
                           nginx_from=spec.get('installed'), nginx_to=spec.get('target'))
        self._wake.set()
        return cid

    def propose_nginx(self, reason, actor, role=None, auto=False):
        """Update nginx (or finish an update someone installed) with the module the nginxup job verified for exactly
        that package: approved by an admin (never automatic), done by the root program without stopping nginx."""
        from . import nginxup
        if role != 'admin':
            raise ChangeError('forbidden', 403)
        reason = (reason or '').strip()
        if not reason or len(reason) > 2000:
            raise ChangeError('reason_required')
        open_ = self.db.one("SELECT id FROM changes WHERE op='nginx' AND state NOT IN (%s)" % ','.join('?' * len(FINAL)), FINAL)
        if open_:
            raise ChangeError('nginx_change_pending', 409, change_id=open_[0])
        st = nginxup.read_status(self.cfg)
        if st.get('state') != 'ready' or not st.get('target'):
            raise ChangeError('nginx_not_ready', 409, state=st.get('state'))
        spec = {k: st.get(k) for k in ('mode', 'package', 'target', 'installed', 'module_sha256', 'package_sha256')}
        spec['module_path'] = os.path.join(nginxup.module_dir(self.cfg, st['target']), nginxup.MODULE_NAME)
        if auto and actor == 'nginxup':
            spec['auto'] = True         # only the job's own call: nginxup.auto_update may then apply it by itself
        t = util.now()
        cid = self._insert_nginx_row(spec, reason, actor, t)
        self.log(cid, actor, 'proposed', summarize('system', spec, 'nginx'))
        self.app.audit.log('change.proposed', actor, 'user', None, 'ok', change_id=cid, op='nginx', mode=spec['mode'],
                           nginx_from=spec['installed'], nginx_to=spec['target'])
        self._wake.set()
        return cid

    def _nginx_checks(self, cid, r):
        """The verification is the nginxup job's: still ready for the same package and the same module file."""
        from . import nginxup
        spec = json.loads(r['spec'])
        st = nginxup.read_status(self.cfg)
        checks = {'started_at': util.iso(util.now())}
        if spec.get('mode') in ('rollback', 'module'):
            # the root program checks the kept files (or root's copy of the module) and the running nginx itself; here
            # only that nginx is still the one the change was proposed for
            same = st.get('installed') == spec.get('installed') or not st.get('installed')
            checks['static'] = {'ok': same, 'detail': 'checked again by the root program before anything changes'}
            checks['finished_at'] = util.iso(util.now())
            if not same:
                self._finish_checks(cid, checks, 'failed', 'nginx changed since the change was proposed; propose it again')
                return
            self._finish_checks(cid, checks, 'pending_approval', None)
            return
        same = st.get('state') == 'ready' and all(st.get(k) == spec.get(k) for k in ('mode', 'package', 'target', 'module_sha256', 'package_sha256'))
        try:
            same = same and nginxup.sha256_file(spec['module_path']) == spec['module_sha256']
        except OSError:
            same = False
        checks['static'] = {'ok': same, 'verified_at': st.get('verified_at'), 'detail': st.get('detail') or st.get('error')}
        checks['finished_at'] = util.iso(util.now())
        if not same:
            self._finish_checks(cid, checks, 'failed', 'the verified module or package changed since; check again and propose again')
            return
        self._finish_checks(cid, checks, 'pending_approval', None)
        from .nginxup import rolled_back_from
        if r['proposed_by'] == 'nginxup' and spec.get('auto') is True and self.cfg['nginxup'].get('auto_update') \
                and not rolled_back_from(self.db, spec.get('target')):
            # 0.5.1: "apply nginx security updates by themselves" (off by default, an administrator switches it on with
            # a one-time code): the update the job verified for an advisory in use goes ahead without a person; the
            # same root steps (health checks, put back on failure), a notification either way
            self.log(cid, 'system', 'auto_approved', 'nginx security update applied by itself (nginxup.auto_update)')
            self.app.audit.log('change.approved', 'system', 'system', None, 'ok', change_id=cid, auto=True, op='nginx')
            self._queue_apply(cid, 'system')
            try:
                from . import notify
                notify.enqueue(self.db, self.cfg, 'change.auto_nginx', {'change_id': cid, 'from': spec.get('installed'),
                                                                        'to': spec.get('target')}, severity='warning')
            except Exception:       # noqa: BLE001 -- the update goes ahead; the change page says it
                pass

    def _send_nginx(self, cid, r):
        spec = json.loads(r['spec'])
        req = {'request_id': 'nginx-c%d' % cid, 'action': 'nginx_update', 'change_id': cid,
               'mode': spec['mode'], 'package': spec['package'], 'health_urls': self.setting('health.urls')}
        if spec['mode'] == 'rollback':
            req['from_change'] = spec['from_change']        # root finds the way back in what it kept itself
        else:
            req.update(version=spec['target'], module_sha256=spec['module_sha256'])
        self._write_request(req)
        self._state(cid, 'applying')
        self.log(cid, 'system', 'apply_requested', summarize('system', spec, 'nginx'))

    def _handle_nginx_result(self, res, r):
        cid = r['id']
        ok = res.get('result') == 'ok'
        summary = str(res.get('summary', ''))[:1000]
        spec = json.loads(r['spec'])
        if ok and spec.get('mode') in ('update', 'finish'):
            # the module question is settled: earlier alerts close (before any new one below is raised); a rollback
            # brings the old nginx back, so its alerts come back with the next check
            self.db.x("UPDATE alerts SET state='handled', handled_by='system', handled_at=?, note=? WHERE kind IN ('nginx_module', 'nginx_security') "
                      "AND state='open'", (util.now(), 'nginx updated with a verified module (change #%d)' % cid))
        for flag, why in (('half', 'update_half_done'), ('not_held', 'hold_lost')):
            if res.get(flag):
                # the previous package could not go back (the new program and its module stay), or the hold mark is
                # gone: a person has to look now
                from . import alerts
                alerts.raise_alert(self.db, self.app.audit, 'system', 'nginx_module', 'critical', 'nginx_module:%s:%d' % (why, cid),
                                   {'reason': why, 'installed': spec.get('installed'), 'candidate': spec.get('target'),
                                    'package': spec.get('package'), 'change_id': cid, 'error': summary[:500]})
        self._state(cid, 'applied' if ok else 'apply_failed', None if ok else summary)
        self.log(cid, 'system', 'applied' if ok else 'apply_failed', summary)
        if ok:
            from . import nginxup
            nginxup.request_check(self.cfg)        # the new state of things
        self.app.audit.log('change.applied' if ok else 'change.apply_failed', 'system', 'system', None,
                           'ok' if ok else 'failed', severity=None if ok else 'crit', change_id=cid, op='nginx',
                           summary=summary[:300])

    def request_nginx_hold(self, actor):
        """Hold the nginx package (apt-mark hold, by the root program): a system update then leaves nginx alone."""
        from . import nginxmod
        up = nginxmod.update_risk(self.cfg['paths']['nginx_bin'], [])
        if not up.get('nginx_package'):
            raise ChangeError('nginx_not_packaged', 409)
        rid = 'hold-%d' % int(util.now() * 1000)
        self._write_request({'request_id': rid, 'action': 'nginx_hold', 'package': up['nginx_package']})
        return rid

    # --- HTTP/2 or HTTP/3 off for a while (protooff.py, 0.4.98) -----------------------------------------------------
    def propose_proto(self, feature, mode, reason, actor, role=None, auto=False):
        """Switch HTTP/2 or HTTP/3 off while nginx has a flaw in it (rules cannot refuse those), or back on as it was.
        A person (approver or admin) proposes it, or the nginx update job for an nginx security advisory in a feature
        in use (nginxsec.py; applied by itself when nginxup.auto_mitigate is on). The root program writes it."""
        from . import protooff
        if actor not in ('nginxup',) and role not in ('approver', 'admin'):
            raise ChangeError('forbidden', 403)
        reason = (reason or '').strip()
        if not reason or len(reason) > 2000:
            raise ChangeError('reason_required')
        if feature not in protooff.FEATURES or mode not in protooff.MODES:
            raise ChangeError('invalid_request', 422)
        ids = self.proto_off_changes(feature) if mode == 'on' else None
        try:
            p = protooff.plan(self.cfg, feature, mode, from_changes=ids)
        except protooff.PlanError as e:
            raise ChangeError(e.code, 422, **(e.details or {}))
        open_ = self.db.one("SELECT id FROM changes WHERE op='proto' AND state NOT IN (%s)" % ','.join('?' * len(FINAL)), FINAL)
        if open_:
            raise ChangeError('proto_change_pending', 409, change_id=open_[0])
        spec = {'feature': feature, 'mode': mode, 'edits': p['edits'], 'from_changes': ids,
                'auto': bool(auto and actor == 'nginxup')}
        # off: less of nginx answers (a protocol), nothing more is let through; on: back as the person had it
        direction = 'tighten' if mode == 'off' else 'neutral'
        cid = self._insert('proto', 'system', None, None, spec, direction, reason, actor, 'user', protooff.preview(p), [],
                           None if actor == 'nginxup' else actor)
        # the preview with this change's own number in the marks (it read "change #0" until the number was known)
        self.db.x('UPDATE changes SET rule_text=? WHERE id=?', (protooff.preview(p, cid), cid))
        return cid

    def proto_off_changes(self, feature):
        """The applied changes that switched the feature off: only their marked lines are ever put back."""
        return [x[0] for x in self.db.q("SELECT id FROM changes WHERE op='proto' AND state='applied' AND "
                                        "json_extract(spec, '$.mode')='off' AND json_extract(spec, '$.feature')=? ORDER BY id",
                                        (feature,))][-200:]

    def _proto_checks(self, cid, r):
        from . import protooff
        spec = json.loads(r['spec'])
        checks = {'started_at': util.iso(util.now())}
        try:
            p = protooff.plan(self.cfg, spec['feature'], spec['mode'], from_changes=spec.get('from_changes'))
        except protooff.PlanError as e:
            checks['static'] = {'ok': False, 'error': e.code}
            self._finish_checks(cid, checks, 'failed', '%s %s: %s' % (spec['feature'], spec['mode'], e.code))
            return
        key = lambda es: sorted((e['file'], e['line'], e['sha256'], e['old'], e['new']) for e in es)   # noqa: E731
        if key(p['edits']) != key(spec['edits']):
            checks['static'] = {'ok': False, 'error': 'changed_since_proposal'}
            self._finish_checks(cid, checks, 'failed', 'the nginx configuration changed since the proposal; propose again')
            return
        checks['static'] = {'ok': True, 'lines': len(p['edits'])}
        checks['finished_at'] = util.iso(util.now())
        self._finish_checks(cid, checks, 'pending_approval', None)
        # (spec.auto is set only by the nginx update job's own call, never from the API; "nginxup" is a reserved name)
        if r['proposed_by'] == 'nginxup' and spec.get('auto') is True and self.cfg['nginxup'].get('auto_mitigate'):
            # an nginx security advisory, major, in a feature in use: the feature goes off at once (health checks and
            # the way back as for any change); switching it back on after the update is the same
            self.log(cid, 'system', 'auto_approved', 'nginx security advisory: %s %s until nginx is updated' % (
                spec['feature'], spec['mode']) if spec['mode'] == 'off' else 'nginx updated: %s back on as it was' % spec['feature'])
            self.app.audit.log('change.approved', 'system', 'system', None, 'ok', change_id=cid, auto=True, op='proto')
            self._queue_apply(cid, 'system')

    def _send_proto(self, cid, r):
        from . import protooff
        spec = json.loads(r['spec'])
        req = {'request_id': 'proto-c%d' % cid, 'action': 'proto', 'change_id': cid, 'feature': spec['feature'],
               'mode': spec['mode'], 'edits': protooff.with_change({'feature': spec['feature'], 'mode': spec['mode'],
                                                                    'edits': spec['edits']}, cid),
               'from_changes': spec.get('from_changes'),
               'health_urls': self.setting('health.urls'), 'wait_old_workers': self.setting('apply.wait_old_workers_seconds')}
        self._write_request(req)
        self._state(cid, 'applying')
        self.log(cid, 'system', 'apply_requested', '%s %s' % (spec['feature'], spec['mode']))

    # --- ModSecurity on / off for one site (sitewaf.py) -------------------------------------------------------------
    def propose_site_waf(self, mode, host, reason, actor, role=None, kind='waf'):
        """Switch ModSecurity on (tightening) or off (loosening) for one site: one marked include line in each of its
        server blocks. Checked (the plan, and for "on" the site's recent requests in the sandbox), approved by a
        person (never automatic), written by the root program.
        kind 'page': the page blocked visitors see, for one site or all ('*') -- neither tighter nor looser."""
        from . import sitewaf
        if role not in ('approver', 'admin'):
            raise ChangeError('forbidden', 403)
        if kind not in sitewaf.KINDS:
            raise ChangeError('invalid_request')
        reason = (reason or '').strip()
        if not reason or len(reason) > 2000:
            raise ChangeError('reason_required')
        try:
            p = sitewaf.plan(self.cfg, host, mode, kind=kind)
        except sitewaf.PlanError as e:
            raise ChangeError(e.code, 422, **(e.details or {}))
        # one open change per site and kind; a change for every site waits for all of them
        open_ = self.db.one("SELECT id FROM changes WHERE op='site_waf' AND state NOT IN (%s) AND "
                            "COALESCE(json_extract(spec, '$.kind'), 'waf')=? AND (json_extract(spec, '$.host')=? OR ? IN (?, json_extract(spec, '$.host')))"
                            % ','.join('?' * len(FINAL)), FINAL + (kind, p['host'], sitewaf.ALL, p['host']))
        if open_:
            raise ChangeError('site_change_pending', 409, change_id=open_[0])
        spec = {'mode': mode, 'host': p['host'], 'kind': kind, 'blocks': p['blocks'], 'snippet': p['snippet'],
                'snippet_text': p['snippet_text']}
        if kind == 'page':
            spec['skipped'] = p.get('skipped') or []
        direction = 'neutral' if kind == 'page' else 'tighten' if mode == 'enable' else 'loosen'
        cid = self._insert('site_waf', 'site_page' if kind == 'page' else 'site_waf', None, None, spec, direction,
                           reason, actor, 'user', sitewaf.preview(p), [], actor)
        self.db.x('UPDATE changes SET rule_text=? WHERE id=?', (sitewaf.preview(p, cid), cid))
        return cid

    def _site_checks(self, cid, r):
        from . import sitewaf
        spec = json.loads(r['spec'])
        checks = {'started_at': util.iso(util.now())}
        kind = spec.get('kind') or 'waf'
        try:
            p = sitewaf.plan(self.cfg, spec['host'], spec['mode'], kind=kind)
        except sitewaf.PlanError as e:
            checks['static'] = {'ok': False, 'error': e.code}
            self._finish_checks(cid, checks, 'failed', 'site %s: %s' % (spec['host'], e.code))
            return
        same = sorted((b['file'], b['line'], b['sha256']) for b in p['blocks']) == \
            sorted((b['file'], b['line'], b['sha256']) for b in spec['blocks'])
        if not same or p['snippet'] != spec['snippet']:
            checks['static'] = {'ok': False, 'error': 'changed_since_proposal'}
            self._finish_checks(cid, checks, 'failed', 'the server blocks changed since the proposal; propose again')
            return
        checks['static'] = {'ok': True, 'blocks': len(p['blocks'])}
        if spec['mode'] == 'enable' and kind == 'waf':      # the page changes no decision: nginx -t at apply is its test
            reqs = self.evidence.site_requests(spec['host']) if self.evidence else []
            if self.sandbox is not None and self.sandbox.available():
                try:
                    sb = self.sandbox.run_site_waf(reqs)
                except Exception as e:      # noqa: BLE001
                    traceback.print_exc()
                    sb = {'ok': False, 'error': 'sandbox_error: %s' % type(e).__name__}
            else:
                sb = {'ok': not self.setting('sandbox.required'), 'skipped': 'sandbox not available on this host'}
            sb['note'] = '' if reqs else 'no recent requests for this site in the access logs'
            checks['sandbox'] = sb
            if not sb.get('ok') and not (r['evidence_override'] and sb.get('refused')):
                checks['finished_at'] = util.iso(util.now())
                self._finish_checks(cid, checks, 'failed', '%s of the site\'s recent requests would be refused' % sb.get('refused')
                                    if sb.get('refused') else 'sandbox test failed')
                return
        checks['finished_at'] = util.iso(util.now())
        self._finish_checks(cid, checks, 'pending_approval', None)

    def _send_site(self, cid, r):
        spec = json.loads(r['spec'])
        kind = spec.get('kind') or 'waf'
        req = {'request_id': 'site-c%d' % cid, 'action': 'site_waf', 'change_id': cid, 'mode': spec['mode'], 'kind': kind,
               'host': spec['host'], 'blocks': spec['blocks'], 'snippet': spec['snippet'], 'snippet_text': spec.get('snippet_text'),
               'health_urls': self.setting('health.urls'), 'wait_old_workers': self.setting('apply.wait_old_workers_seconds')}
        self._write_request(req)
        self._state(cid, 'applying')
        self.log(cid, 'system', 'apply_requested', '%s %s for %s' % ('ModSecurity' if kind == 'waf' else 'Blocked page',
                                                                    'on' if spec['mode'] == 'enable' else 'off', spec['host']))

    def _handle_site_result(self, res, r, op='site_waf'):
        cid = r['id']
        ok = res.get('result') == 'ok'
        summary = str(res.get('summary', ''))[:1000]
        if ok:
            # what the root program wrote, file by file: the outside-change check counts a file as ours only while it
            # still has exactly these contents
            files = {str(k)[:500]: str(v)[:64] for k, v in list((res.get('files') or {}).items())[:400]
                     if isinstance(v, str) and re.fullmatch(r'[0-9a-f]{64}', v)}
            checks = json.loads(r['checks'] or '{}')
            checks['applied_files'] = files
            checks['snippet_created'] = bool(res.get('snippet_created'))
            self.db.x('UPDATE changes SET checks=? WHERE id=?', (json.dumps(checks, ensure_ascii=False), cid))
        self._state(cid, 'applied' if ok else 'apply_failed', None if ok else summary)
        self.log(cid, 'system', 'applied' if ok else 'apply_failed', summary)
        self.app.audit.log('change.applied' if ok else 'change.apply_failed', 'system', 'system', None,
                           'ok' if ok else 'failed', severity=None if ok else 'crit', change_id=cid, op=op,
                           summary=summary[:300])

    def _crs_checks(self, cid, r):
        """Static: the staged files are still the verified ones. Sandbox: the same requests through both versions."""
        from . import crsupdate
        spec = json.loads(r['spec'])
        checks = {'started_at': util.iso(util.now())}
        new_dir = spec['staged']['path'] if spec['mode'] != 'rollback' else os.path.join(os.path.dirname(spec['crs_path']),
                                                                                         'crs-%s' % spec['to'])
        if spec['mode'] != 'rollback':
            got = hashlib.sha256(json.dumps(crsupdate.manifest(new_dir), sort_keys=True).encode()).hexdigest() \
                if os.path.isdir(new_dir) else None
            if got != spec['staged']['manifest_sha256']:
                checks['static'] = {'ok': False, 'error': 'crs_stage_changed'}
                self._finish_checks(cid, checks, 'failed', 'the staged CRS files changed')
                return
        elif crsupdate.vstr(crsupdate.installed_version(new_dir)) != spec['to']:
            checks['static'] = {'ok': False, 'error': 'crs_not_on_host'}
            self._finish_checks(cid, checks, 'failed', 'crs-%s is not on the host' % spec['to'])
            return
        checks['static'] = {'ok': True}
        if self.sandbox is not None and self.sandbox.available():
            try:
                if spec['mode'] == 'first_install':
                    sb = self.sandbox.run_crs_first(spec['main_conf'], spec['anchor'], new_dir, self._crs_requests())
                else:
                    sb = self.sandbox.run_crs_compare(spec['crs_path'], new_dir, self._crs_requests())
            except Exception as e:      # noqa: BLE001
                traceback.print_exc()
                sb = {'ok': False, 'error': 'sandbox_error: %s' % type(e).__name__}
        else:
            sb = {'ok': not self.setting('sandbox.required'), 'skipped': 'sandbox not available on this host'}
        checks['sandbox'] = sb
        checks['finished_at'] = util.iso(util.now())
        if not sb.get('ok'):
            self._finish_checks(cid, checks, 'failed', 'sandbox test failed')
            return
        self._finish_checks(cid, checks, 'pending_approval', None)

    def _send_crs(self, cid, r):
        spec = json.loads(r['spec'])
        req = {'request_id': 'crs-c%d' % cid, 'action': 'crs_switch', 'change_id': cid, 'mode': spec['mode'],
               'to': spec['to'], 'crs_path': spec['crs_path'], 'health_urls': self.setting('health.urls'),
               'wait_old_workers': self.setting('apply.wait_old_workers_seconds')}
        if spec['mode'] != 'rollback':
            req.update(tarball=spec['staged']['tarball_path'], tarball_sha256=spec['staged']['tarball_sha256'],
                       manifest_sha256=spec['staged']['manifest_sha256'])
        if spec['mode'] == 'first_install':
            req.update(main_conf=spec['main_conf'], anchor=spec['anchor'])
        self._write_request(req)
        self._state(cid, 'applying')
        self.log(cid, 'system', 'apply_requested', 'CRS %s -> %s' % (spec['from'] or 'none', spec['to']))

    def _handle_crs_result(self, res, r):
        cid = r['id']
        ok = res.get('result') == 'ok'
        summary = str(res.get('summary', ''))[:1000]
        if ok:
            self._state(cid, 'applied')
            self.log(cid, 'system', 'applied', summary)
            spec = json.loads(r['spec'])
            try:
                from . import alerts
                self.db.x("UPDATE alerts SET state='handled', handled_by='system', handled_at=?, note=? "
                          "WHERE kind='crs_update' AND state='open'", (util.now(), 'CRS %s in use (change #%d)' % (spec['to'], cid)))
            except Exception:       # noqa: BLE001
                pass
        else:
            self._state(cid, 'apply_failed', summary)
            self.log(cid, 'system', 'apply_failed', summary)
        self.app.audit.log('change.applied' if ok else 'change.apply_failed', 'system', 'system', None,
                           'ok' if ok else 'failed', severity=None if ok else 'crit', change_id=cid, op='crs',
                           summary=summary[:300])

    def propose_adoption(self, actor):
        if self.managed.adopted():
            raise ChangeError('already_adopted', 409)
        open_ = self.db.one("SELECT id FROM changes WHERE op='adopt' AND state NOT IN (%s)" % ','.join('?' * len(FINAL)), FINAL)
        if open_:
            raise ChangeError('adoption_pending', 409, change_id=open_[0])
        items, sources = self.managed.import_preview()
        plan = self.managed.adopt_plan()
        if not plan:            # neither site rule files nor a main file that loads the CRS rules
            raise ChangeError('nothing_to_import', 409)
        t = util.now()
        with self.db.tx() as c:
            cur = c.execute('INSERT INTO changes(op, kind, spec, direction, state, reason, proposed_by, created_at, updated_at) '
                            "VALUES ('adopt', 'system', ?, 'neutral', 'checking', ?, ?, ?, ?)",
                            (json.dumps({'sources': sources, 'items': len(items),
                                         'insert': {p: dict(w) for p, w in plan['insert'].items()}}),
                             'Adopt the existing site rule files as jt-waf-mgr managed files', actor, t, t))
            cid = cur.lastrowid
        self.log(cid, actor, 'proposed', 'adoption of %s' % (', '.join(s['path'] for s in sources.values())
                                                           or 'no site rule files (empty managed files next to the CRS rules)'))
        self.app.audit.log('change.proposed', actor, 'user', None, 'ok', change_id=cid, op='adopt')
        self._wake.set()
        return cid

    # --- the item list and files a change produces ----------------------------------------
    def _target_items(self, r):
        spec = json.loads(r['spec'])
        if r['op'] == 'adopt':
            items, _ = self.managed.import_preview()
            return items, None
        if r['op'] == 'bundle':
            items, touched = self.managed.items(include_deleted=True), []
            for b in spec['ops']:
                new = None
                if b['op'] in ('add', 'modify'):
                    _, text, placement = rulegen.build(b['kind'], b['spec'], b['rule_id'], self.cfg)
                    new = {'rule_id': b['rule_id'], 'kind': b['kind'], 'placement': placement, 'spec': b['spec'],
                           'text': text, 'comment': _comment(r), 'origin': 'created'}
                elif b['op'] == 'enable':
                    new = self._enable_text(b['kind'], b['item_id'])
                items, it = self.managed.with_op(b['op'], b['item_id'], new, items=items)
                touched.append(it)
            return items, touched
        new = None
        if r['op'] in ('add', 'modify'):
            _, text, placement = rulegen.build(r['kind'], spec, r['rule_id'], self.cfg)
            new = {'rule_id': r['rule_id'], 'kind': r['kind'], 'placement': placement, 'spec': spec, 'text': text,
                   'comment': _comment(r), 'origin': 'created'}
        elif r['op'] == 'enable':
            new = self._enable_text(r['kind'], r['item_id'])
        return self.managed.with_op(r['op'], r['item_id'], new)

    ENABLE_REBUILDS = ('exclusion', 'confident_block', 'redaction', 'plugin')

    def _enable_text(self, kind, item_id):
        """A generated rule switched on again is written by this version (it may have been switched off before a fix of
        the rule generator); None keeps the stored text (rules entered as text, or settings that no longer build)."""
        it = self.managed.item(item_id) if item_id else None
        if not it or kind not in self.ENABLE_REBUILDS:
            return None
        try:
            return {'text': rulegen.build(kind, json.loads(it['spec'] or '{}'), it['rule_id'], self.cfg)[1]}
        except (rulegen.SpecError, ValueError, TypeError):
            return None

    def build_files(self, r, version):
        items, touched = self._target_items(r)
        return items, Managed.render(items, version, score_rule=self._score_id()), touched

    # --- checks ---------------------------------------------------------------------------
    def _crs_requests(self):
        """The requests a CRS switch is compared with, each from an address the site's country rules let through
        (a request every country limit refuses would look the same under both CRS versions)."""
        reqs = self.equivalence_requests()
        return self.sandbox.country_sources(reqs, self.managed.items()) if self.sandbox is not None else reqs

    def run_checks(self, cid):
        r = self.get(cid)
        if r['state'] != 'checking':
            return
        if r['op'] == 'crs':
            return self._crs_checks(cid, r)
        if r['op'] == 'site_waf':
            return self._site_checks(cid, r)
        if r['op'] == 'proto':
            return self._proto_checks(cid, r)
        if r['op'] == 'nginx':
            return self._nginx_checks(cid, r)
        checks = {'started_at': util.iso(util.now())}
        cur = self.managed.current_version()
        base = cur['version'] if cur else 0
        try:
            items, files, _ = self.build_files(r, base + 1)
            # static: every rule of the resulting files passes the expert-mode checks, one rule at a time
            # (the per-rule limits apply to a rule, not to a whole file); a failure names the rule
            all_ids = []
            for it in items:
                if it.get('deleted') or not it.get('enabled', 1) or it.get('kind') == 'comment' or not (it.get('text') or '').strip():
                    continue
                # rule by rule, as the root program checks the file (a CrowdSec item holds one rule per "or" branch)
                for part in managed.split_items(it['text']):
                    if not part['text']:
                        continue
                    try:
                        all_ids += rulegen.check_raw_text(part['text'], cfg=self.cfg)
                    except rulegen.SpecError as e:
                        e.details = dict(e.details or {}, rule_id=it.get('rule_id'), placement=it.get('placement'),
                                         excerpt=(part['text'] or '')[:160])
                        raise
            for p, text in files.items():
                if len(text) > 4 * 1024 * 1024:
                    raise ChangeError('file_too_large', file=p)
            ids = all_ids
            dup = sorted(i for i, n in collections.Counter(ids).items() if n > 1)
            if dup:
                raise ChangeError('duplicate_rule_ids', ids=dup)
            # one item per CrowdSec rule: checked again on the result (two changes proposed before either was applied)
            # (only one this change adds: a rule already twice in force must not stop every other change, and its
            # removal is a person's decision)
            twice = sorted(n for n, k in _hub_names(items).items()
                           if n and k > 1 and k > _hub_names(self.managed.items(include_deleted=True)).get(n, 0))
            if twice:
                raise ChangeError('hub_rule_twice', name=twice[0])
            old = Managed.render(self.managed.items(include_deleted=True), base, score_rule=self._score_id()) if r['op'] != 'adopt' else {}
            checks['diff'] = _diff(old, files)
            checks['rules_sha256'] = _rules_hash(items)
            checks['static'] = {'ok': True}
        except (rulegen.SpecError, ChangeError, ValueError) as e:
            checks['static'] = {'ok': False, 'error': getattr(e, 'code', str(e)), 'details': getattr(e, 'details', {})}
            self._finish_checks(cid, checks, 'failed', 'static check failed')
            return
        if self._is_pause(r):
            # the troubleshooting switch (pause.py): the administrator who asked for it with a fresh one-time code is
            # the approval; no evidence or sandbox run (both would show what the switch is for: nothing refused)
            checks.update(evidence={'ok': True, 'skipped': 'WAF pause'}, sandbox={'ok': True, 'skipped': 'WAF pause'},
                          finished_at=util.iso(util.now()))
            self.db.x('UPDATE changes SET base_version=?, checks=? WHERE id=?', (base, json.dumps(checks, ensure_ascii=False), cid))
            self.log(cid, 'system', 'checks_passed', 'static check (WAF pause)')
            self.log(cid, r['proposed_by'], 'approved', 'WAF pause switch')
            self._queue_apply(cid, r['proposed_by'])
            return
        # evidence
        try:
            ev = self.evidence.check(r) if self.evidence else {'ok': True, 'skipped': 'not available'}
        except Exception as e:
            traceback.print_exc()
            ev = {'ok': False, 'error': 'evidence_error: %s' % type(e).__name__}
        checks['evidence'] = ev
        # sandbox
        if self.sandbox is not None and self.sandbox.available():
            try:
                if r['op'] == 'adopt':
                    sb = self.sandbox.run_equivalence(files, self.managed, self.equivalence_requests())
                else:
                    # while the WAF is paused, the sandbox still tests the rules as they work unpaused
                    sb_items = [it for it in items if it.get('kind') != 'pause']
                    sb_files = Managed.render(sb_items, base + 1, score_rule=self._score_id()) if len(sb_items) != len(items) else files
                    sb = self.sandbox.run_change(r, sb_files, json.loads(r['tests'] or '[]'), self.managed, self.samples(),
                                                 sb_items)
            except Exception as e:
                traceback.print_exc()
                sb = {'ok': False, 'error': 'sandbox_error: %s' % type(e).__name__}
        else:
            sb = {'ok': not self.setting('sandbox.required'), 'skipped': 'sandbox not available on this host'}
        checks['sandbox'] = sb
        checks['finished_at'] = util.iso(util.now())
        if not sb.get('ok'):
            self._finish_checks(cid, checks, 'failed', 'sandbox test failed')
            return
        if not ev.get('ok') and not r['evidence_override']:
            self._finish_checks(cid, checks, 'failed', 'evidence check did not pass; resubmit with a justification to override')
            return
        self.db.x('UPDATE changes SET base_version=? WHERE id=?', (base, cid))
        self._finish_checks(cid, checks, 'pending_approval', None)
        if not self._carry_approval(cid):
            self._maybe_auto_apply(cid)

    def _carry_approval(self, cid):
        """A tightening change a person approved went stale only because another change was applied first, and passed
        every check again with the same content: the approval stands (audited as carried); no second click. A
        loosening, a content change, a manual recheck or a rejection in between: a person approves again."""
        r = self.get(cid)
        if r['direction'] != 'tighten':
            return False
        rows = self.db.q("SELECT actor, action, note FROM change_log WHERE change_id=? ORDER BY id", (cid,))
        last = max((i for i, x in enumerate(rows) if x['action'] in ('approved', 'approval_carried')), default=None)
        if last is None:
            return False
        after = rows[last + 1:]
        if not any(x['action'] == 'stale' for x in after):
            return False
        if any(x['action'] in ('rejected', 'cancelled', 'recheck') or
               (x['action'] == 'stale' and x['note'].startswith('the rules to apply differ')) for x in after):
            return False
        who = rows[last]['actor']
        # the same rules the person approved (a setting such as the known scanners may have changed what the change
        # writes since), and a person who may still approve, not the proposer
        approved = next((x['note'] for x in rows[last + 1:] if x['action'] == 'approved_text' and x['actor'] == who), None)
        if approved is None and rows[last]['action'] == 'approval_carried':
            approved = next((x['note'] for x in reversed(rows[:last]) if x['action'] == 'approved_text' and x['actor'] == who), None)
        if approved != _own_lines_hash(r):
            return False
        u = self.app.auth.user_row(who)
        if not u or u['disabled'] or u['role'] not in ('approver', 'admin'):
            return False
        if (r['proposed_by'] == who and r['proposed_via'] == 'user') or (r['proposed_via'] == 'api' and r['proposed_owner'] == who):
            return False
        self.log(cid, who, 'approval_carried', 'approved before another change was applied; checked again, unchanged')
        self.app.audit.log('change.approved', who, 'system', None, 'ok', change_id=cid, carried=True)
        self._queue_apply(cid, who)
        return True

    def _finish_checks(self, cid, checks, state, error):
        self.db.x('UPDATE changes SET checks=? WHERE id=?', (json.dumps(checks, ensure_ascii=False), cid))
        self._state(cid, state, error)
        if state == 'failed':
            try:
                from . import intel
                intel.patch_failed(self.app, cid, error)
            except Exception:       # noqa: BLE001 -- the change's own state is what matters here
                pass
        self.log(cid, 'system', 'checks_' + ('passed' if state == 'pending_approval' else 'failed'), error or '')
        self.app.audit.log('change.checked', 'system', 'system', None, 'ok' if state == 'pending_approval' else 'error',
                           change_id=cid, state=state)

    def _maybe_auto_apply(self, cid):
        r = self.get(cid)
        by = r['proposed_by']
        on = self.setting({'analyst': 'apply.auto_tighten_analyst', 'intel': 'apply.auto_tighten_intel'}.get(by, 'apply.auto_tighten'))
        urgent = by == 'intel' and self._intel_urgent(cid)
        if r['direction'] != 'tighten' or not on or r['evidence_override']:
            return
        if r['kind'] == 'crowdsec' and r['op'] in ('add', 'modify'):
            return self._auto_crowdsec(cid, r, urgent)
        if r['op'] != 'add' or r['kind'] != 'confident_block':
            return
        spec = json.loads(r['spec'])
        if spec.get('target') not in rulegen.BLOCK_TARGETS:
            return
        if (spec.get('source') or 'external') != 'external':     # blocking internal sources always needs a person
            return
        ev = json.loads(r['checks']).get('evidence', {})
        # what the access logs cannot show (a parameter's name in the body, a header other than User-Agent / Host): a
        # threat intelligence virtual patch goes on the sandbox's word (its attack refused, the regression samples
        # through). 2026-11-20 the user: "fully automatic, no administrator approval" for these; 0.5.8 allowed it
        # only for a vulnerability exploited in the wild that affects us.
        unseen = ev.get('ok') and ev.get('skipped') and by == 'intel'
        if unseen:
            sb = json.loads(r['checks'] or '{}').get('sandbox') or {}
            if not sb.get('ok') or sb.get('skipped'):
                return          # no evidence and no sandbox run: a person (0.5.23)
        if not unseen and (not ev.get('ok') or ev.get('external_success', 1) or ev.get('internal_other', 1)):
            return
        if not urgent and not self._under_daily_limit(cid, by):
            return
        self.log(cid, 'system', 'auto_approved', 'tightening, all checks passed' + (
            '; virtual patch for a vulnerability exploited in the wild (no daily limit)' if urgent else ''))
        self.app.audit.log('change.approved', 'system', 'system', None, 'ok', change_id=cid, auto=True)
        self._queue_apply(cid, 'system')

    def _under_daily_limit(self, cid, by):
        """Today's automatic approvals of this kind of proposer (the threat intelligence, the event analysis, the
        others) are below apply.auto_tighten_daily_limit. 0.5.57: one count for all of them let the event analysis' blocks
        use up the day before a virtual patch came. Over it: noted once a day, the change waits for a person (or for
        tomorrow: pending changes of the threat intelligence are looked at again)."""
        group = by if by in ('intel', 'analyst') else None
        day = datetime.date.today().isoformat()
        who = "c.proposed_by=?" if group else "c.proposed_by NOT IN ('intel', 'analyst')"
        n = self.db.one("SELECT COUNT(*) FROM change_log l JOIN changes c ON c.id=l.change_id WHERE l.action='auto_approved' "
                        "AND date(l.ts, 'unixepoch', 'localtime')=? AND " + who, (day, group) if group else (day,))[0]
        if n < self.setting('apply.auto_tighten_daily_limit'):
            return True
        if not self.db.one("SELECT 1 FROM change_log WHERE change_id=? AND action='auto_apply_skipped' "
                           "AND date(ts, 'unixepoch', 'localtime')=?", (cid, day)):
            self.log(cid, 'system', 'auto_apply_skipped', 'daily limit reached')
        return False

    def _auto_crowdsec(self, cid, r, urgent):
        """A CrowdSec rule the threat intelligence proposed as the virtual patch of a serious vulnerability of confirmed
        software (exploited in the wild, or critical / high; our version affected or not known) goes in without a person:
        from outside only, on the product's sites (never every site at once), the hub's file not warning about ordinary
        requests, the hub's own attack requests refused by the rule and the sites' recent requests not. A rule that reads
        the request body (which the recent requests do not carry) only for one exploited in the wild. The same rule
        for more sites (op modify, the same file) likewise. 0.5.57: before, only an exploited one that affects a
        confirmed version, and a person approved the rest -- at night nobody does (the user, 2026-12-10)."""
        from . import hub
        spec = json.loads(r['spec'])
        if r['proposed_by'] != 'intel' or spec.get('source') != 'external' or spec.get('fp_warning') or \
                spec.get('all_sites'):
            return                  # (every site at once: always a person's decision)
        serious = urgent or self._intel_serious(cid)
        if not serious:
            return
        if not str(spec.get('name') or '').startswith('crowdsecurity/'):
            return
        if not urgent and not hub.url_header_only(spec.get('yaml') or ''):
            # like the confident blocks applied by themselves: only what the URL, the method or a named header shows (the
            # sites' recent requests checked in the sandbox carry no bodies, cookies or parameters of forms)
            return
        sb = json.loads(r['checks'] or '{}').get('sandbox') or {}
        if not sb.get('ok') or sb.get('skipped') or not any(
                x.get('origin') == 'upstream' and x.get('ok') for x in sb.get('results') or []):
            return
        if not urgent and not self._under_daily_limit(cid, 'intel'):
            return
        self.log(cid, 'system', 'auto_approved', 'tightening, all checks passed; virtual patch (CrowdSec rule, the hub\'s '
                                                 'own attack requests refused) for ' + (
                                                     'a vulnerability exploited in the wild' if urgent else
                                                     'a critical or high vulnerability'))
        self.app.audit.log('change.approved', 'system', 'system', None, 'ok', change_id=cid, auto=True)
        self._queue_apply(cid, 'system')

    def _intel_serious(self, cid):
        """A threat this change is the virtual patch of: open, our version affected or not known, critical or high."""
        from .intel import MAY_AFFECT
        return bool(self.db.one("SELECT 1 FROM intel_threats WHERE patch_change_id=? AND status='open' AND affected IN (%s) "
                                "AND severity IN ('critical', 'high')" % ','.join('?' * len(MAY_AFFECT)),
                                (cid,) + tuple(MAY_AFFECT)))

    def reconsider_intel(self):
        """The threat intelligence's tightening changes still waiting for a person: looked at again (0.5.57) -- the
        vulnerability may have become exploited in the wild since, or a new day lifted the daily limit."""
        if not self.setting('apply.auto_tighten_intel'):
            return
        for row in self.db.q("SELECT id FROM changes WHERE state='pending_approval' AND proposed_by='intel' "
                             "AND direction='tighten' ORDER BY id"):
            try:
                self._maybe_auto_apply(row[0])
            except Exception:       # noqa: BLE001 -- the change waits as it was
                traceback.print_exc()

    def _intel_urgent(self, cid):
        """A virtual patch for a vulnerability exploited in the wild that affects a confirmed version."""
        r = self.db.one("SELECT exploited, affected, status, details FROM intel_threats WHERE patch_change_id=?", (cid,))
        from .intel import is_urgent
        if not (r and r['status'] == 'open' and
                is_urgent(dict(json.loads(r['details'] or '{}'), exploited=r['exploited'], affected=r['affected']))):
            return False
        from .intel import URGENT_PER_DAY
        day = datetime.date.today().isoformat()
        n = self.db.one("SELECT COUNT(*) FROM change_log WHERE action='auto_approved' AND note LIKE '%exploited in the wild%' "
                        "AND date(ts, 'unixepoch', 'localtime')=?", (day,))[0]
        return n < URGENT_PER_DAY

    def samples(self, limit=400):
        rows = self.db.q('SELECT host, method, path FROM regression_samples ORDER BY pinned DESC, id DESC LIMIT ?', (limit,))
        return [dict(x) for x in rows]

    def equivalence_requests(self, limit=400):
        """Recent distinct requests from the event history (bodies are not logged) plus the samples."""
        rows = self.db.q('SELECT host, method, path, query, origin FROM events WHERE id IN (SELECT MAX(id) FROM events '
                         'GROUP BY host, method, path, origin) ORDER BY id DESC LIMIT ?', (limit,))
        out = [{'host': x['host'], 'method': x['method'] if x['method'] in ('GET', 'POST', 'HEAD', 'OPTIONS', 'PUT', 'DELETE',
                                                                             'PATCH') else 'GET',
                'path': (x['path'] or '/') + ('?' + x['query'] if x['query'] else ''), 'source': x['origin']}
               for x in rows if (x['path'] or '/').startswith('/')]
        out += [dict(s, source='external') for s in self.samples(100)]
        return out

    # --- decisions ------------------------------------------------------------------------
    def approval_needs(self, r, username):
        """What approving this change takes from this person besides the button: {'totp': bool, 'note_min': n}. The
        change page shows the one-time code field from this (0.4.100: it once missed the nginx update's)."""
        return {'totp': self._step_up_purpose(r, username) is not None,
                'note_min': NOTE_MIN if self._step_up_purpose(r, username) else 0}

    def _step_up_purpose(self, r, username):
        """The one fresh one-time code (and written reason) approving this change takes, or None: nginx itself, one's
        own loosening, a whole CRS category off, the language model's loosening. One code covers all of them."""
        if r['op'] == 'nginx':
            return 'change.approve_nginx'
        if r['direction'] == 'tighten':
            return None
        if self._own(r, username):
            return 'change.approve_own'
        if json.loads(r['spec'] or '{}').get('strict'):
            return 'change.approve_category_off'
        if r['proposed_by'] == 'analyst':
            return 'change.approve_analyst_loosen'
        return None

    @staticmethod
    def _own(r, username):
        # a change proposed through an API token belongs to the person who created that token
        return (r['proposed_by'] == username and r['proposed_via'] == 'user') or \
            (r['proposed_via'] == 'api' and r['proposed_owner'] == username)

    def approve(self, cid, user, totp=None, note=''):
        r = self.get(cid)
        if r['state'] != 'pending_approval':
            raise ChangeError('invalid_state', 409, state=r['state'])
        if r['op'] in ('adopt', 'nginx') and user['role'] != 'admin':
            raise ChangeError('forbidden', 403)
        own = self._own(r, user['username'])
        if own and not self.setting('approval.single_admin_mode'):
            raise ChangeError('own_change', 403)
        if r['direction'] != 'tighten' and json.loads(r['spec'] or '{}').get('strict') and user['role'] != 'admin':
            # a whole category of CRS rules switched off: an administrator
            raise ChangeError('admin_required', 403)
        purpose = self._step_up_purpose(r, user['username'])
        if purpose:
            # a written reason and a fresh one-time code (once, whatever the reasons for asking). The reason is checked
            # first: a code is used only once, and a refusal for a short note must not spend it (0.5.0)
            if len((note or '').strip()) < NOTE_MIN:
                raise ChangeError('note_required')
            from .auth import AuthError
            try:
                self.app.auth.step_up(user['username'], totp or '', purpose)
            except AuthError as e:
                raise ChangeError(e.code, e.status, **e.details)
        self.log(cid, user['username'], 'approved', note or '')
        # what was approved: the change's own rules (a carried approval needs exactly these again)
        self.log(cid, user['username'], 'approved_text', _own_lines_hash(r))
        self.app.audit.log('change.approved', user['username'], 'user', None, 'ok', change_id=cid,
                           direction=r['direction'], own=own)
        self._queue_apply(cid, user['username'])

    def reject(self, cid, user, note):
        r = self.get(cid)
        if r['state'] not in ('pending_approval',):
            raise ChangeError('invalid_state', 409, state=r['state'])
        if not (note or '').strip():
            raise ChangeError('note_required')
        self._state(cid, 'rejected')
        self.log(cid, user['username'], 'rejected', note)
        self.app.audit.log('change.rejected', user['username'], 'user', None, 'ok', change_id=cid)

    def cancel(self, cid, user):
        r = self.get(cid)
        if r['state'] in FINAL or r['state'] in ('applying', 'approved'):
            raise ChangeError('invalid_state', 409, state=r['state'])
        if r['proposed_by'] != user['username'] and user['role'] != 'admin':
            raise ChangeError('forbidden', 403)
        self._state(cid, 'cancelled')
        self.log(cid, user['username'], 'cancelled')
        self.app.audit.log('change.cancelled', user['username'], 'user', None, 'ok', change_id=cid)

    def recheck(self, cid, user, evidence_override=None):
        r = self.get(cid)
        if r['state'] not in ('failed', 'pending_approval'):
            raise ChangeError('invalid_state', 409, state=r['state'])
        if r['proposed_by'] != user['username'] and user['role'] != 'admin':
            raise ChangeError('forbidden', 403)
        ov = (evidence_override or '').strip() or None
        self.db.x('UPDATE changes SET evidence_override=? WHERE id=?', (ov, cid))
        self._state(cid, 'checking')
        self.log(cid, user['username'], 'recheck', ('evidence override: ' + ov) if ov else '')
        self.app.audit.log('change.recheck', user['username'], 'user', None, 'ok', change_id=cid,
                           evidence_override=ov)
        self._wake.set()

    # --- applying -------------------------------------------------------------------------
    def spool(self):
        d = self.cfg['managed']['spool']
        os.makedirs(d, mode=0o700, exist_ok=True)
        return d

    def _queue_apply(self, cid, actor):
        r = self.get(cid)
        cur = self.managed.current_version()
        base = cur['version'] if cur else 0
        if r['op'] not in ('adopt', 'crs', 'site_waf', 'nginx', 'proto') and (r['base_version'] or 0) != base:   # no rule files in these
            # another change was applied meanwhile: check again against the new base
            self._state(cid, 'checking')
            self.log(cid, 'system', 'stale', 'version %s applied since the checks; checking again' % base)
            self._wake.set()
            return
        if self.db.one("SELECT 1 FROM changes WHERE state IN ('approved','applying')"):
            # one apply at a time; the worker picks this up when the other finishes
            self._state(cid, 'approved')
            return
        self._state(cid, 'approved')
        self._send(cid)

    def _next_version(self):
        """Never reuse a number: a failed apply keeps its row in the history."""
        r = self.db.one('SELECT MAX(version) m FROM versions')
        return (r['m'] or 0) + 1

    def _expected_disk(self, cur, files):
        """What the managed files must look like right before an apply: exactly what jt-waf-mgr wrote last
        (the current version's hashes). An edit made any other way is drift and stops the apply."""
        hashes = json.loads(cur['hashes']) if cur else {}
        return {p: hashes.get(p) for p in files}

    def _send(self, cid):
        """Hand an approved change to the apply program -- once. The web service's worker and a person's approval in
        another process (the CLI) can both see it approved at the same moment: whoever moves it from approved to
        applying sends it; the other leaves it. (0.5.6: both sent one change in production; the second rendering, a second
        later in its header, replaced the version's recorded hashes, and the files on disk then looked edited outside.)"""
        # (0.5.24: and only while no other change is being applied -- two processes approving two changes at once could
        # both send, with one version number)
        if self.db.x("UPDATE changes SET state='applying', updated_at=? WHERE id=? AND state='approved' "
                     "AND NOT EXISTS (SELECT 1 FROM changes WHERE state='applying' AND id<>?)",
                     (util.now(), cid, cid)).rowcount != 1:
            return
        sent = getattr(self, '_requests_written', 0)
        try:
            self._send_claimed(cid)
        except Exception:
            # as before the claim: still approved, the worker tries again -- unless its request already went to the
            # apply program (0.5.24: a failure after that sent it a second time, with another version number); its
            # result then decides the change
            if getattr(self, '_requests_written', 0) == sent:
                self.db.x("UPDATE changes SET state='approved' WHERE id=? AND state='applying'", (cid,))
            raise

    def _send_claimed(self, cid):
        r = self.get(cid)
        if r['op'] == 'crs':
            return self._send_crs(cid, r)
        if r['op'] == 'site_waf':
            return self._send_site(cid, r)
        if r['op'] == 'proto':
            return self._send_proto(cid, r)
        if r['op'] == 'nginx':
            return self._send_nginx(cid, r)
        cur = self.managed.current_version()
        version = self._next_version()
        if r['op'] != 'adopt':
            disk = self.managed.disk_state()
            if disk['drift']:
                bad = [f['path'] for f in disk['files'].values() if f['drift']]
                self._state(cid, 'apply_failed', 'drift: managed files were changed outside jt-waf-mgr: ' + ', '.join(bad))
                self.log(cid, 'system', 'apply_blocked', 'drift: ' + ', '.join(bad))
                self.app.audit.log('change.apply_blocked_drift', 'system', 'system', None, 'failed', severity='crit',
                                   change_id=cid, files=bad)
                return
        items, files, _ = self.build_files(r, version)
        approved = json.loads(r['checks'] or '{}').get('rules_sha256')
        if r['op'] != 'adopt' and approved and approved != _rules_hash(items):
            # the rules would differ from what was checked and approved (e.g. the known scanners written into a
            # rule were changed in Settings meanwhile): check again, approve again
            self._state(cid, 'checking')
            self.log(cid, 'system', 'stale', 'the rules to apply differ from the checked ones; checking again')
            self._wake.set()
            return
        req = {'request_id': 'v%d-c%d' % (version, cid), 'action': 'apply', 'version': version, 'change_id': cid,
               'dir': self.managed.dir, 'files': files, 'sha256': {p: sha256(t) for p, t in files.items()},
               'expected_disk': ({p: None for p in files} if r['op'] == 'adopt' else self._expected_disk(cur, files)),
               'health_urls': self.setting('health.urls'), 'nginx_bin': self.cfg['paths']['nginx_bin'],
               'wait_old_workers': self.setting('apply.wait_old_workers_seconds')}
        if r['op'] == 'adopt':
            req['adopt'] = self.managed.adopt_plan()
            if not req['adopt']:         # the main file changed since the proposal
                self._state(cid, 'apply_failed', 'adoption: no main ModSecurity file that loads the CRS rules any more')
                self.log(cid, 'system', 'apply_blocked', 'nothing to adopt')
                return
        self._write_version(version, cid, 'adopt' if r['op'] == 'adopt' else 'change', files, items, 'pending')
        self._write_request(req)
        self._state(cid, 'applying')
        self.log(cid, 'system', 'apply_requested', 'version %d' % version)

    def _write_version(self, version, cid, kind, files, items, state):
        self.db.x('INSERT OR REPLACE INTO versions(version, created_at, change_id, kind, files, hashes, state, result) '
                  'VALUES (?,?,?,?,?,?,?,?)',
                  (version, util.now(), cid, kind, json.dumps({'files': files, 'items': _plain(items)}),
                   json.dumps({p: sha256(t) for p, t in files.items()}), state, '{}'))

    def _write_request(self, req):
        d = self.spool()
        tmp = os.path.join(d, '.%s.tmp' % req['request_id'])
        with open(tmp, 'w', encoding='utf-8') as fh:
            json.dump(req, fh, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, os.path.join(d, req['request_id'] + '.req'))
        self._requests_written = getattr(self, '_requests_written', 0) + 1

    def rollback(self, version, user, note, overwrite_drift=False):
        """Back to an earlier version. With overwrite_drift (approver, explicit) also the way to put jt-waf-mgr's
        files back after an outside edit, including re-writing the current version."""
        v = self.db.one("SELECT * FROM versions WHERE version=? AND state IN ('applied','superseded')", (version,))
        if not v:
            raise ChangeError('not_found', 404)
        if self.db.one("SELECT 1 FROM changes WHERE state IN ('approved','applying')"):
            raise ChangeError('apply_in_progress', 409)
        if not (note or '').strip():
            raise ChangeError('note_required')
        cur = self.managed.current_version()
        disk = self.managed.disk_state()
        if disk['drift'] and not overwrite_drift:
            raise ChangeError('drift', 409, files=[f['path'] for f in disk['files'].values() if f['drift']])
        if cur and cur['version'] == version and not (overwrite_drift and disk['drift']):
            raise ChangeError('already_current', 409)
        data = json.loads(v['files'])
        # the WAF pause is not part of what a rollback restores: the pause rules stay as they are now (a rollback must
        # neither end a pause behind the pause page's back nor bring an old one back without its one-time code)
        now_pause = _plain([it for it in self.managed.items(include_deleted=True) if it['kind'] == 'pause'])
        data['items'] = [it for it in data['items'] if it.get('kind') != 'pause'] + now_pause
        new_version = self._next_version()
        t = util.now()
        with self.db.tx() as c:
            cid = c.execute("INSERT INTO changes(op, kind, spec, direction, state, reason, proposed_by, created_at, updated_at, "
                            "base_version) VALUES ('rollback', 'system', ?, 'neutral', 'applying', ?, ?, ?, ?, ?)",
                            (json.dumps({'to_version': version}), note, user['username'], t, t,
                             cur['version'] if cur else 0)).lastrowid
        files = Managed.render(data['items'], new_version, score_rule=self._score_id())
        self._write_version(new_version, cid, 'rollback', files, data['items'], 'pending')
        if disk['drift']:
            # the approver chose to overwrite the outside edit: expect the disk as it is now, and record it
            expected = {p: disk['files'][p]['sha256'] for p in files}
            self.app.audit.log('change.drift_overwritten', user['username'], 'user', None, 'ok', severity='crit',
                               to_version=version, files=[f['path'] for f in disk['files'].values() if f['drift']])
        else:
            expected = self._expected_disk(cur, files)
        self._write_request({'request_id': 'v%d-c%d' % (new_version, cid), 'action': 'apply', 'version': new_version,
                             'change_id': cid, 'dir': self.managed.dir, 'files': files,
                             'sha256': {p: sha256(x) for p, x in files.items()},
                             'expected_disk': expected,
                             'health_urls': self.setting('health.urls'), 'nginx_bin': self.cfg['paths']['nginx_bin'],
                             'wait_old_workers': self.setting('apply.wait_old_workers_seconds')})
        self.log(cid, user['username'], 'rollback_requested', 'to version %d: %s' % (version, note))
        self.app.audit.log('change.rollback_requested', user['username'], 'user', None, 'ok', to_version=version)
        return cid

    def collect_results(self):
        d = self.cfg['managed']['spool']
        try:
            names = sorted(n for n in os.listdir(d) if n.endswith('.result'))
        except OSError:
            return
        for n in names:
            path = os.path.join(d, n)
            try:
                with open(path, encoding='utf-8') as fh:
                    res = json.load(fh)
            except (OSError, ValueError):
                continue
            try:
                self._handle_result(res)
            except Exception as e:      # noqa: BLE001 -- the change must not stay "applying" (it would hold every other)
                traceback.print_exc()
                try:
                    cid = int(res.get('change_id') or 0)
                    if cid and self.db.one("SELECT 1 FROM changes WHERE id=? AND state='applying'", (cid,)):
                        why = ('result not recorded (%s): the apply program may have written the files; check the '
                               'versions page and roll back with "overwrite" if the files differ' % type(e).__name__)
                        self._state(cid, 'apply_failed', why)
                        self.app.audit.log('change.result_error', 'system', 'system', None, 'error', severity='crit',
                                           change_id=cid, error=type(e).__name__)
                        r = self.get(cid)
                        if self._is_pause(r):
                            from . import pause
                            pause.applied(self.app, r, False, why)
                except Exception:   # noqa: BLE001
                    traceback.print_exc()
            finally:
                for suffix in ('.result', '.req'):
                    try:
                        os.unlink(os.path.join(d, n[:-len('.result')] + suffix))
                    except OSError:
                        pass

    def _handle_result(self, res):
        if res.get('action') == 'nginx_hold':
            ok = res.get('result') == 'ok'
            self.app.audit.log('nginx.held' if ok else 'nginx.hold_failed', 'system', 'system', None, 'ok' if ok else 'failed',
                               package=str(res.get('package') or '')[:60], summary=str(res.get('summary') or '')[:300])
            if ok:
                from . import nginxup
                nginxup.request_check(self.cfg)
            return
        if res.get('action') == 'blocks':
            if getattr(self.app, 'blocks', None) is not None:
                self.app.blocks.handle_result(res)
            return
        if res.get('action') == 'countries':
            if getattr(self.app, 'countries', None) is not None:
                self.app.countries.handle_result(res)
            return
        version, cid = res.get('version'), res.get('change_id')
        r = self.db.one('SELECT * FROM changes WHERE id=?', (cid,))
        if res.get('action') == 'crs_switch':
            if r and r['op'] == 'crs' and r['state'] == 'applying':
                self._handle_crs_result(res, r)
            return
        if res.get('action') == 'site_waf':
            if r and r['op'] == 'site_waf' and r['state'] == 'applying':
                self._handle_site_result(res, r)
            return
        if res.get('action') == 'proto':
            if r and r['op'] == 'proto' and r['state'] == 'applying':
                self._handle_site_result(res, r, op='proto')
            return
        if res.get('action') == 'nginx_update':
            if r and r['op'] == 'nginx' and r['state'] == 'applying':
                self._handle_nginx_result(res, r)
            return
        v = self.db.one('SELECT * FROM versions WHERE version=?', (version,))
        if not r or not v:
            return
        ok = res.get('result') == 'ok'
        summary = res.get('summary', '')[:1000]
        if ok:
            data = json.loads(v['files'])
            with self.db.tx() as c:
                c.execute("UPDATE versions SET state='superseded' WHERE state='applied'")
                c.execute("UPDATE versions SET state='applied', result=? WHERE version=?", (json.dumps(res), version))
                if r['op'] in ('adopt', 'rollback'):
                    # the item list becomes the version's; rows missing from it stay as tombstones,
                    # so that no rule id is ever handed out again
                    keep = {it['id'] for it in data['items'] if it.get('id')}
                    for row in c.execute('SELECT id FROM managed_rules').fetchall():
                        if row[0] not in keep:
                            c.execute('UPDATE managed_rules SET deleted=1 WHERE id=?', (row[0],))
                    self.managed.save_items(c, data['items'], r['proposed_by'], cid)
                else:
                    # the touched rows, and any row whose position moved (a file renumbered to make room)
                    pos = {x[0]: x[1] for x in c.execute('SELECT id, position FROM managed_rules').fetchall()}
                    touched = [it for it in data['items'] if _touched(it, r) or
                               (it.get('id') in pos and pos[it['id']] != it.get('position'))]
                    self.managed.save_items(c, touched, r['proposed_by'], cid)
                # the snapshot keeps the database ids, so that a later rollback updates rows instead of duplicating them
                rows = [dict(x) for x in c.execute("SELECT * FROM managed_rules ORDER BY CASE placement WHEN 'before' THEN 0 ELSE 1 END, position").fetchall()]
                data['items'] = _plain(rows)
                c.execute('UPDATE versions SET files=? WHERE version=?', (json.dumps(data), version))
                c.execute('UPDATE changes SET state=?, updated_at=?, applied_version=?, error=NULL WHERE id=?',
                          ('applied', util.now(), version, cid))
                if r['op'] == 'rollback':
                    to = json.loads(r['spec'])['to_version']
                    c.execute("UPDATE changes SET state='rolled_back', updated_at=? WHERE state='applied' AND "
                              'applied_version>? AND applied_version<? AND id<>?', (util.now(), to, version, cid))
            if r['op'] == 'adopt':
                self.managed.set_setting('managed.adopted_version', version, r['proposed_by'])
            if self._is_pause(r):
                from . import pause
                pause.applied(self.app, r, True)
            self.log(cid, 'apply', 'applied', summary)
            self.app.audit.log('change.applied', r['proposed_by'], 'user', None, 'ok', change_id=cid, version=version,
                               direction=r['direction'], kind=r['kind'], op=r['op'], rule_id=r['rule_id'])
            try:
                from .alerts import close_for_change
                close_for_change(self.db, self.app.audit, cid)
            except Exception:       # never let the alert bookkeeping break the apply result
                traceback.print_exc()
        else:
            self.db.x("UPDATE versions SET state='failed', result=? WHERE version=?", (json.dumps(res), version))
            self._state(cid, 'apply_failed', summary or res.get('result'))
            if self._is_pause(r):
                from . import pause
                pause.applied(self.app, r, False, summary or res.get('result'))
            self.log(cid, 'apply', 'apply_failed', summary)
            self.app.audit.log('change.apply_failed', r['proposed_by'], 'user', None, 'error', change_id=cid,
                               version=version, step=res.get('step'))
        self._wake.set()   # the worker sends the next approved change, if any

    # --- worker ---------------------------------------------------------------------------
    def run(self):
        last_expiry = last_reconsider = 0.0
        while not self._stop.is_set():
            try:
                self.collect_results()
                self._pause_first()
                if time.time() - last_expiry > 20:          # a WAF pause that has run out ends by itself
                    last_expiry = time.time()
                    try:
                        from . import pause
                        pause.expire(self.app)
                    except Exception:       # noqa: BLE001 -- tried again on the next round
                        traceback.print_exc()
                    from . import hub
                    hub.marker(self.cfg)        # the CrowdSec rules job downloads only while switched on
                if time.time() - last_reconsider > 600:
                    last_reconsider = time.time()
                    self.reconsider_intel()
                for row in self.db.q("SELECT id FROM changes WHERE state='checking' ORDER BY kind='pause' DESC, id"):
                    self._pause_first()
                    self.run_checks(row[0])
                    # an evidence check can take minutes: take an apply result in between, or the version applied
                    # meanwhile stays "pending" and the managed files look drifted until every check is done
                    self.collect_results()
                    if self._stop.is_set():
                        break
                if not self.db.one("SELECT 1 FROM changes WHERE state='applying'"):
                    nxt = self.db.one("SELECT id FROM changes WHERE state='approved' ORDER BY kind='pause' DESC, id LIMIT 1")
                    if nxt:
                        r = self.get(nxt[0])
                        cur = self.managed.current_version()
                        if r['op'] == 'adopt' or (r['base_version'] or 0) == (cur['version'] if cur else 0):
                            self._send(nxt[0])
                        else:
                            self._state(nxt[0], 'checking')
                            self.log(nxt[0], 'system', 'stale', 'checking again against the new version')
            except Exception:
                traceback.print_exc()
            self._wake.wait(2)
            self._wake.clear()

    def _is_pause(self, r):
        """A change pause.py made: only the two pause rules, nothing else."""
        if r['kind'] != 'pause' or r['op'] != 'bundle' or r['proposed_via'] != 'user':
            return False
        spec = json.loads(r['spec'] or '{}')
        ops = spec.get('ops') or []
        return bool(spec.get('pause') is True and ops and all(o.get('kind') == 'pause' and o.get('rule_id') in rulegen.pause_ids(self.cfg)
                                                               for o in ops))

    def _pause_first(self):
        """A WAF pause or resume does not wait behind other changes' evidence checks (minutes each)."""
        for row in self.db.q("SELECT id FROM changes WHERE state='checking' AND kind='pause' ORDER BY id"):
            self.run_checks(row[0])
            self.collect_results()

    def stop(self):
        self._stop.set()
        self._wake.set()


def hub_modify_direction(old, new):
    """A change to a CrowdSec rule: tightening when it is the same rule file (same hash) on at least the same sites
    (or every site now), its sources not narrowed; anything else (a newer file, sites taken away) is loosening."""
    try:
        if not old.get('sha256') or old.get('sha256') != new.get('sha256') or old.get('name') != new.get('name'):
            return 'loosen'
        if old.get('all_sites') and not new.get('all_sites'):
            return 'loosen'
        if not new.get('all_sites') and not set(old.get('hosts') or []) <= set(new.get('hosts') or []):
            return 'loosen'
        src_old, src_new = old.get('source') or 'external', new.get('source') or 'external'
        if src_old != src_new and src_new != 'all':
            return 'loosen'
        return 'tighten'
    except (AttributeError, TypeError):
        return 'loosen'


def _touched(it, r):
    if r['op'] == 'bundle':
        ops = json.loads(r['spec'])['ops']
        if it.get('id') is None:
            return it.get('rule_id') in {b['rule_id'] for b in ops if b['op'] == 'add'}
        return it.get('id') in {b['item_id'] for b in ops if b['op'] != 'add'}
    if r['op'] == 'add':
        return it.get('id') is None and it.get('rule_id') == r['rule_id']
    return it.get('id') == r['item_id']


def _rules_hash(items):
    """What the rules of a set of items say (order, text, on/off), without the comments and version header."""
    rows = sorted((it for it in items if not it.get('deleted') and it.get('kind') != 'comment'),
                  key=lambda it: (0 if it.get('placement') == 'before' else 1, it.get('position') or 0))
    return sha256('\n\x00'.join('%s|%s|%s' % (it.get('placement'), 1 if it.get('enabled', 1) else 0, (it.get('text') or '').strip())
                                  for it in rows))


def _plain(items):
    keys = ('id', 'rule_id', 'kind', 'placement', 'position', 'spec', 'text', 'comment', 'enabled', 'deleted', 'origin')
    out = []
    for it in items:
        d = {k: it.get(k) for k in keys}
        if isinstance(d['spec'], str):
            d['spec'] = json.loads(d['spec'])
        out.append(d)
    return out


def _spec_dict(it):
    """An item's settings, stored (text) or about to be written (a dict)."""
    spec = it.get('spec')
    if isinstance(spec, str):
        try:
            spec = json.loads(spec or '{}')
        except ValueError:
            return {}
    return spec if isinstance(spec, dict) else {}


def _hub_names(items):
    return collections.Counter(_spec_dict(it).get('name') for it in items
                               if it.get('kind') == 'crowdsec' and not it.get('deleted') and it.get('enabled', 1))


def _comment(r):
    # one line, and no backslash: a trailing one could join the rule's first line to the comment
    reason = ' '.join(r['reason'].replace('\\', '/').split())[:300]
    when = datetime.date.today().isoformat()
    return '# %s jt-waf-mgr change %d (%s): %s' % (when, r['id'], r['proposed_by'], reason.replace('\n', ' '))


def _own_lines_hash(r):
    """What a change itself adds to and removes from the rule files, as its last checks rendered it (the diff's +/-
    lines, not the surrounding context): the same rules give the same hash on any base version."""
    d = (json.loads(r['checks'] or '{}') if r['checks'] else {}).get('diff') or {}
    from .managed import SCORE_RULE
    # 0.5.37: the system rule written with the first rule that needs it is no part of any change's own content
    system = set((SCORE_RULE % 0).replace('id:0,', 'id:,').splitlines())
    lines = []
    for p in sorted(d):
        for line in d[p].splitlines():
            if line[:1] in '+-' and not line.startswith(('+++', '---')):
                if not line[1:].strip() or re.sub(r'id:\d+,', 'id:,', line[1:]) in system:
                    continue
                lines.append(p + line)
    return sha256('\n'.join(lines) + '|' + (r['rule_text'] or ''))


def _diff(old, new):
    import difflib
    out = {}
    for p in ('before', 'after'):
        a = (old.get(p) or '').splitlines()
        b = (new.get(p) or '').splitlines()
        # the header (version, time, hash) always differs: compare the rules only
        a = a[4:] if a[:1] and a[0].startswith('# Generated by jt-waf-mgr') else a
        b = b[4:] if b[:1] and b[0].startswith('# Generated by jt-waf-mgr') else b
        d = list(difflib.unified_diff(a, b, 'current/' + p, 'proposed/' + p, n=3, lineterm=''))
        if d:
            out[p] = '\n'.join(d[:4000])
    return out


def _check_tests(tests, internal=False):
    """internal: the tests a change brings itself (country rules, the CrowdSec hub's own requests) are checked too, with
    room for the hub's (more tests, more headers, a binary body); only those may name the rules that must refuse them."""
    if not isinstance(tests, list) or len(tests) > (60 if internal else 50):
        raise ChangeError('invalid_tests')
    for t in tests:
        if not isinstance(t, dict):
            raise ChangeError('invalid_tests')
        if not internal and ('present_any_rules' in t or 'upstream' in t or 'body_b64' in t or 'absent_rules' in t):
            raise ChangeError('invalid_tests', reason='present_any_rules, upstream and body_b64 are set by the system')
        if 'absent_rules' in t and (not isinstance(t['absent_rules'], list) or not all(
                isinstance(i, int) and not isinstance(i, bool) for i in t['absent_rules'])):
            raise ChangeError('invalid_tests', reason='absent_rules')
        if 'present_any_rules' in t and (not isinstance(t['present_any_rules'], list) or not all(
                isinstance(i, int) and not isinstance(i, bool) for i in t['present_any_rules'])):
            raise ChangeError('invalid_tests', reason='present_any_rules')
        if t.get('body_b64') is not None:
            try:
                if not isinstance(t['body_b64'], str) or len(base64.b64decode(t['body_b64'], validate=True)) > 65536:
                    raise ValueError
            except ValueError:
                raise ChangeError('invalid_tests', reason='body_b64')
            if t.get('body') is not None:
                raise ChangeError('invalid_tests', reason='body and body_b64')
        # 'any': a hub request the rule must let through, judged by its rules not matching (absent_rules), not a status
        if t.get('expect') not in ((200, 403, 'any') if internal and t.get('absent_rules') else (200, 403)) or \
                t.get('source') not in ('external', 'internal'):
            raise ChangeError('invalid_tests', reason='expect 200|403, source external|internal')
        if not isinstance(t.get('host'), str) or not isinstance(t.get('path'), str) or not t['path'].startswith('/'):
            raise ChangeError('invalid_tests', reason='host and path required')
        if len(t['path']) > 2048 or any(ord(ch) < 32 for ch in t['path'] + t['host']):
            raise ChangeError('invalid_tests', reason='path')
        hdr = t.get('headers') or {}
        if not isinstance(hdr, dict) or len(hdr) > (20 if internal else 10) or any(
                not isinstance(k, str) or not isinstance(v, str) or '\n' in k + v or '\r' in k + v for k, v in hdr.items()):
            raise ChangeError('invalid_tests', reason='headers')
        if t.get('src_ip') is not None:
            try:
                a = ipaddress.ip_address(t['src_ip'])
            except (ValueError, TypeError):
                raise ChangeError('invalid_tests', reason='src_ip')
            if t.get('source') != 'external' or not a.is_global:
                raise ChangeError('invalid_tests', reason='src_ip: a public address, with source external')
        if t.get('method', 'GET') not in TEST_METHODS:
            raise ChangeError('invalid_tests', reason='method')
        if len(t.get('body') or '') > 65536:
            raise ChangeError('invalid_tests', reason='body')



# 0.5.44: WebDAV's methods too (Nextcloud's protection set tests a MOVE's Destination header and PROPFIND listings)
TEST_METHODS = ('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS',
                'PROPFIND', 'PROPPATCH', 'MKCOL', 'COPY', 'MOVE', 'LOCK', 'UNLOCK', 'REPORT', 'SEARCH')

def summarize(kind, spec, op):
    if op == 'nginx':
        if spec.get('mode') == 'rollback':
            return 'nginx %s: back to %s and the module before change #%s' % (spec.get('installed'), spec.get('target') or 'the previous package', spec.get('from_change'))
        if spec.get('mode') == 'module':
            return 'nginx %s: switch to the ModSecurity module %s' % (spec.get('installed'), str(spec.get('module_sha256'))[:12])
        if spec.get('mode') == 'finish':
            return 'nginx %s: finish the update with a verified ModSecurity module' % spec.get('target')
        return 'nginx %s -> %s with a verified ModSecurity module' % (spec.get('installed'), spec.get('target'))
    if op == 'crs':
        if spec.get('mode') == 'first_install':
            return 'OWASP CRS %s: first installation' % spec.get('to')
        return 'OWASP CRS %s -> %s%s' % (spec.get('from'), spec.get('to'), ' (rollback)' if spec.get('mode') == 'rollback' else '')
    return _summarize(kind, spec, op)


def _summarize(kind, spec, op):
    def scope():
        parts = []
        h, p = spec.get('host') or {}, spec.get('path') or {}
        if h.get('mode') not in (None, 'any'):
            parts.append(h.get('value', ''))
        if p.get('mode') not in (None, 'any'):
            parts.append(('= ' if p['mode'] == 'exact' else '^ ' if p['mode'] == 'prefix' else '~ ') + p.get('value', ''))
        return ' '.join(parts)
    if op == 'adopt':
        return 'adopt %d existing items' % spec.get('items', 0)
    if op == 'rollback':
        return 'restore version %s' % spec.get('to_version')
    if op == 'bundle':
        ops = spec.get('ops') or []
        n = collections.Counter(b['op'] for b in ops)
        ids = ','.join(str(b['rule_id']) for b in ops if b.get('rule_id'))
        return ('%d operations (%s): %s' % (len(ops), ', '.join('%s %d' % kv for kv in sorted(n.items())), ids))[:200]
    if kind == 'confident_block':
        return '%s ~ %s' % (spec.get('target'), spec.get('regex', ''))[:200]
    if kind == 'exclusion':
        what = ','.join(str(i) for i in spec.get('rule_ids') or []) or spec.get('tag') or spec.get('action')
        tg = ','.join(spec.get('targets') or [])
        return ('%s %s %s %s' % (scope(), spec.get('action'), what, tg)).strip()[:200]
    if kind == 'redaction':
        return ('%s %s' % (scope(), ','.join(spec.get('fields') or []))).strip()[:200]
    if kind == 'plugin':
        return '%s %s' % (spec.get('plugin'), (spec.get('host') or {}).get('value', ''))
    if kind == 'crowdsec':
        return ('CrowdSec %s: %s' % (spec.get('name'), 'all sites' if spec.get('all_sites') else ' '.join(spec.get('hosts') or [])))[:200]
    return (spec.get('text') or '').split('\n', 1)[0][:200]
