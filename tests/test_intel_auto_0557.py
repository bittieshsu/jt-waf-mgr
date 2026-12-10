"""0.5.57: the threat intelligence protects without a person at night -- CrowdSec rules for serious (not only exploited)
vulnerabilities, the same rule on more sites, a daily limit of its own, pending patches looked at again, and the
hourly watch of CISA's catalog and the vendors' advisories. Synthetic data only."""
import json
import os
import time
import unittest

from jtwafmgr import changes, intel, kev, software
from tests import test_hub_changes as THC

W = THC.TestWorkflow


def threat(db, cve, exploited=0, severity='high', affected='unknown', product='Example App'):
    now = time.time()
    return db.x("INSERT INTO intel_threats(cve, product, first_seen, last_seen, affected, exploited, severity, details) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, '{}')", (cve, product, now, now, affected, exploited, severity)).lastrowid


class TestAutoCrowdsec(unittest.TestCase):
    setUp = W.setUp
    write_index = W.write_index
    fake_apply = W.fake_apply
    approve = W.approve
    adopt = W.adopt

    def hosts(self, names):
        orig = software.hosts_of
        software.hosts_of = lambda db, name: list(names)
        self.addCleanup(setattr, software, 'hosts_of', orig)

    def ready(self):
        self.wf.sandbox = THC.FakeSandbox()
        self.wf.set_setting('apply.auto_tighten_intel', True, 'boss')

    def test_high_not_exploited_applies_medium_waits(self):
        self.ready()
        self.hosts(['app.example.com'])
        threat(self.app.db, 'CVE-2099-0002', severity='high')
        [c] = intel.propose_hub_patches(self.app, 1, log=lambda *a: None)
        self.wf.run_checks(c)
        self.assertEqual(self.wf.get(c)['state'], 'applying')
        notes = [x['note'] for x in self.app.db.q("SELECT note FROM change_log WHERE change_id=? AND action='auto_approved'", (c,))]
        self.assertTrue(notes and 'critical or high' in notes[0])

    def test_medium_waits_for_a_person(self):
        self.ready()
        self.hosts(['app.example.com'])
        threat(self.app.db, 'CVE-2099-0002', severity='medium')
        [c] = intel.propose_hub_patches(self.app, 1, log=lambda *a: None)
        self.wf.run_checks(c)
        self.assertEqual(self.wf.get(c)['state'], 'pending_approval')

    def test_body_rule_only_when_exploited(self):
        # the Zimbra rule reads the request body: a high one waits, an exploited one goes in
        self.ready()
        files = {'appsec-rules/crowdsecurity/vpatch-zimbra.yaml': THC.ZIMBRA.replace(b'example/vpatch-zimbra-xss',
                                                                                     b'crowdsecurity/vpatch-zimbra-xss')}
        files.update(THC.tests_dir('zimbra', 'appsec-rules/crowdsecurity/vpatch-zimbra.yaml', THC.TEMPLATE_RAW))
        self.write_index(files)
        self.hosts(['mail.example.com'])
        tid = threat(self.app.db, 'CVE-2099-0001', severity='critical', affected='yes')
        [c] = intel.propose_hub_patches(self.app, 1, log=lambda *a: None)
        self.wf.run_checks(c)
        self.assertEqual(self.wf.get(c)['state'], 'pending_approval')
        # exploited later (CISA's catalog): the pending change is looked at again and applied, no person
        self.app.db.x('UPDATE intel_threats SET exploited=1 WHERE id=?', (tid,))
        self.wf.reconsider_intel()
        self.assertIn(self.wf.get(c)['state'], ('approved', 'applying'))

    def test_switched_off_nothing_applies(self):
        self.ready()
        self.wf.set_setting('apply.auto_tighten_intel', False, 'boss')
        self.hosts(['app.example.com'])
        threat(self.app.db, 'CVE-2099-0002', exploited=1, severity='critical', affected='yes')
        [c] = intel.propose_hub_patches(self.app, 1, log=lambda *a: None)
        self.wf.run_checks(c)
        self.wf.reconsider_intel()
        self.assertEqual(self.wf.get(c)['state'], 'pending_approval')

    def test_more_sites_for_the_same_rule_is_tightening_and_applies(self):
        self.ready()
        cid = self.wf.propose('add', 'crowdsec', {'name': 'crowdsecurity/vpatch-two-ways', 'hosts': ['app.example.com']}, 'x', 'op')
        self.wf.run_checks(cid)
        self.approve(cid)
        self.fake_apply()
        self.hosts(['app.example.com', 'b.example.com'])
        threat(self.app.db, 'CVE-2099-0002', severity='high')
        [c] = intel.propose_hub_patches(self.app, 1, log=lambda *a: None)
        r = self.wf.get(c)
        self.assertEqual((r['op'], r['direction']), ('modify', 'tighten'))
        self.wf.run_checks(c)
        self.assertEqual(self.wf.get(c)['state'], 'applying')

    def test_daily_limit_counted_apart(self):
        self.ready()
        self.wf.set_setting('apply.auto_tighten_daily_limit', 1, 'boss')
        # the event analysis used up its own count today
        other = self.app.db.x("INSERT INTO changes(op, kind, spec, reason, proposed_by, proposed_via, direction, state, created_at, "
                              "updated_at) VALUES ('add', 'confident_block', '{}', 'x', 'analyst', 'api', 'tighten', 'applied', ?, ?)",
                              (time.time(), time.time())).lastrowid
        self.wf.log(other, 'system', 'auto_approved', 'tightening, all checks passed')
        self.hosts(['app.example.com'])
        threat(self.app.db, 'CVE-2099-0002', severity='high')
        [c] = intel.propose_hub_patches(self.app, 1, log=lambda *a: None)
        self.wf.run_checks(c)
        self.assertEqual(self.wf.get(c)['state'], 'applying')          # the intelligence's own count is still 0
        self.assertFalse(self.wf._under_daily_limit(c, 'intel'))        # now it is used up
        self.assertFalse(self.wf._under_daily_limit(other, 'analyst'))
        self.assertTrue(self.wf._under_daily_limit(other, 'op'))
        self.wf._under_daily_limit(c, 'intel')
        n = self.app.db.one("SELECT COUNT(*) FROM change_log WHERE change_id=? AND action='auto_apply_skipped'", (c,))[0]
        self.assertEqual(n, 1)                                          # noted once a day, not every 10 minutes


class TestHubModifyDirection(unittest.TestCase):
    def test_cases(self):
        base = {'name': 'n', 'sha256': 'a', 'hosts': ['a.example.com'], 'source': 'external', 'all_sites': False}
        d = changes.hub_modify_direction
        self.assertEqual(d(base, dict(base, hosts=['a.example.com', 'b.example.com'])), 'tighten')
        self.assertEqual(d(base, dict(base, all_sites=True, hosts=[])), 'tighten')
        self.assertEqual(d(base, dict(base, source='all')), 'tighten')
        self.assertEqual(d(base, dict(base, hosts=['b.example.com'])), 'loosen')        # a site taken away
        self.assertEqual(d(base, dict(base, sha256='b')), 'loosen')                     # a newer file
        self.assertEqual(d(base, dict(base, source='internal')), 'loosen')
        self.assertEqual(d(dict(base, all_sites=True), base), 'loosen')
        self.assertEqual(d({}, base), 'loosen')


class TestWatch(unittest.TestCase):
    def setUp(self):
        from tests.helpers import TempEnv
        from jtwafmgr.app import App
        self.env = TempEnv()
        self.addCleanup(self.env.cleanup)
        self.env.cfg['intel'].update({'enabled': True, 'kev': True})
        self.app = App(self.env.cfg)
        self.runs = []
        for mod, name, val in ((intel, 'readiness', lambda cfg: None), (intel, 'over_budget', lambda cfg, db: None),
                               (software, 'confirmed', lambda db: [{'name': 'Example App', 'version': '1.0'}])):
            orig = getattr(mod, name)
            setattr(mod, name, val)
            self.addCleanup(setattr, mod, name, orig)
        self.entries = {}
        orig_update, orig_match = kev.update, kev.matching
        kev.update = lambda cfg, **k: 'fresh'
        kev.matching = lambda cfg, products, limit=40: [dict(e, cve=c) for c, e in self.entries.items()]
        self.addCleanup(setattr, kev, 'update', orig_update)
        self.addCleanup(setattr, kev, 'matching', orig_match)

    def add(self, cve, days_ago=0):
        self.entries[cve] = {'vendor': 'Example', 'product': 'App', 'name': 'x',
                             'added': time.strftime('%Y-%m-%d', time.localtime(time.time() - days_ago * 86400))}

    def test_first_look_notes_then_news_starts_a_search(self):
        self.add('CVE-2099-0100')
        self.assertIsNone(intel.watch(self.app, log=lambda *a: None))          # first look: what is there is noted
        self.assertIsNone(intel.watch(self.app, log=lambda *a: None))          # nothing new
        self.add('CVE-2099-0101')
        self.add('CVE-2099-0102', days_ago=90)                                  # old news: the periodic search's
        why = intel.watch(self.app, log=lambda *a: None)
        self.assertIn('CVE-2099-0101', why)
        self.assertNotIn('CVE-2099-0102', why)
        self.assertIsNone(intel.watch(self.app, log=lambda *a: None))          # not twice

    def test_already_known_as_exploited_or_a_search_just_ran(self):
        intel.watch(self.app, log=lambda *a: None)
        self.add('CVE-2099-0103')
        threat(self.app.db, 'CVE-2099-0103', exploited=1)
        self.assertIsNone(intel.watch(self.app, log=lambda *a: None))
        self.add('CVE-2099-0104')
        now = time.time()
        self.app.db.x("INSERT INTO intel_runs(node_id, started_at, trigger, provider, model) VALUES ('n', ?, 'schedule', 'openai', 'm')",
                      (now - 600,))
        self.assertIsNone(intel.watch(self.app, now=now, log=lambda *a: None))  # a search 10 minutes ago
        self.assertIn('CVE-2099-0104', intel.watch(self.app, now=now + 3600, log=lambda *a: None))   # an hour later


if __name__ == '__main__':
    unittest.main()
