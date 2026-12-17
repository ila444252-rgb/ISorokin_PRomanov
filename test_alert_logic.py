import os
import sqlite3
import tempfile
import time
import unittest

import server


class ServerCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(temp.name)
        from unittest.mock import patch
        counters = patch.object(server, '_counts', {})
        counters.start()
        self.addCleanup(counters.stop)
        server.init_db()
        self.client = server.app.test_client()
        self.db = sqlite3.connect('uley.db')
        self.addCleanup(self.db.close)
        with self.db:
            for school in ('a', 'b'):
                self.db.execute('INSERT INTO schools VALUES (?, ?, 50, 30)', (school, school))
            for name in ('near', 'far', 'old', 'unknown', 'other', 'teacher', 'dispatcher'):
                role = name if name in ('teacher', 'dispatcher') else 'student'
                school = 'b' if name == 'other' else 'a'
                self.db.execute('INSERT INTO students VALUES (?, ?, ?, ?, ?, 3)',
                                (name, name, role, school, name))

    def post(self, path, token, **data):
        response = self.client.post(path, headers={'Authorization': 'Bearer ' + token}, json=data)
        self.assertEqual(response.status_code, 200, response.json)
        return response.json

    def panel(self):
        return self.client.get('/alerts', headers={'Authorization': 'Bearer dispatcher'}).json['result']['fire']


class Alerts(ServerCase):
    def test_confirmation_and_recipients(self):
        now = int(time.time())
        with self.db:
            self.db.executemany('INSERT INTO locations VALUES (?, ?, 30, ?)',
                                [('near', 50, now), ('far', 51, now), ('old', 51, now-300)])
        result = self.post('/alert', 'teacher', alert_type='fire')
        for item in (result, self.panel()):
            self.assertFalse(item['confirmed'])
            self.assertTrue(item['can_confirm'])
        for _ in range(2):
            confirmed = self.post('/confirm', 'dispatcher', alert_id=result['alert_id'])
            self.assertEqual(confirmed['notified'], ['near', 'old', 'unknown'])
        for item in (self.panel(), self.post('/alert', 'teacher', alert_type='fire')):
            self.assertTrue(item['confirmed'])
            self.assertFalse(item['can_confirm'])

    def test_frozen_weight(self):
        self.post('/alert', 'near', alert_type='fire')
        self.post('/trust', 'teacher', device_id='near', weight=9)
        self.assertEqual(self.post('/alert', 'near', alert_type='fire')['score'], 3)
        self.assertEqual(self.panel()['score'], 3)
        self.assertEqual(self.post('/alert', 'near', alert_type='drone')['score'], 9)

    def test_upgrade(self):
        key = self.post('/alert', 'teacher', alert_type='fire')['alert_id']
        self.post('/alert', 'near', alert_type='fire')
        with self.db:
            self.db.execute('ALTER TABLE alert_signals DROP COLUMN signal_weight')
        server.init_db()
        self.post('/trust', 'teacher', device_id='near', weight=9)
        server.init_db()
        self.assertEqual(server.calc_score(key), (103, 2))


class AccessTests(ServerCase):

    def call(self, path, token='dispatcher', status=200, **data):
        response = self.client.open(path, headers={'Authorization': 'Bearer ' + token},
                                    method='POST' if data else 'GET', json=data or None)
        self.assertEqual(response.status_code, status, response.data)
        return response.json

    def device(self, action, target='near', status=200):
        self.call('/devices', device_id=target, action=action, status=status)

    def test_device_lifecycle(self):
        self.post('/location', 'near', lat=50, lon=30)
        self.device('block')
        self.call('/alert', 'near', 403, alert_type='fire')
        self.assertFalse(self.db.execute('SELECT * FROM locations').fetchall())
        k = self.post('/alert','teacher',alert_type='fire')['alert_id']
        self.assertNotIn('near', self.call('/confirm', alert_id=k)['notified'])
        self.device('unblock')
        self.post('/location', 'near', lat=50, lon=30)
        self.device('revoke')
        self.device('unblock', status=409)
        self.call('/location','near',401,lat=50,lon=30)
        self.device('delete')
        self.assertNotIn('near', self.call('/students'))
        self.assertEqual(self.call('/audit')['events'][0]['target_name'], 'Удалённый участник')

    def test_scope_and_permissions(self):
        self.device('delete','other',404)
        self.device('block','dispatcher',404)
        for token in ('teacher','near'):
            self.call('/devices',token,403,action='delete',device_id='near')
            self.call('/audit',token,403)
        self.device('block')
        with self.db:
            self.db.execute("INSERT INTO students VALUES ('d','d','dispatcher','b','d',1)")
        self.assertFalse(self.call('/audit','d')['events'])

    def test_audit(self):
        self.post('/trust','teacher',device_id='near',weight=6)
        k = self.post('/alert','teacher',alert_type='fire')['alert_id']
        for route in ('/confirm','/confirm','/close'):
            self.call(route,alert_id=k)
        k = self.post('/alert','near',alert_type='fire')['alert_id']
        self.call('/dismiss',alert_id=k)
        events = self.call('/audit')['events']
        self.assertEqual([e['action'] for e in events], ['dismiss','close','confirm','trust'])
        e = events[-1]
        self.assertEqual((e['actor'],e['previous'],e['current']),('teacher',3,6))

    def test_limits(self):
        from unittest.mock import patch
        with patch('server.time.time',return_value=1800000001):
            for _ in range(6):
                k = self.post('/alert','near',alert_type='fire')['alert_id']
            self.call('/alert','near',429,alert_type='fire')
            self.post('/alert','near',alert_type='drone')
            self.post('/alert','far',alert_type='fire')
            self.call('/dismiss',alert_id=k)
            self.assertNotEqual(self.post('/alert','near',alert_type='fire')['alert_id'],k)

    def test_bad_input(self):
        for path, token, data in [
            ('/register','near',dict(name=' ',device_id='foo',code='123')),
            ('/register','near',dict(name='x',device_id=[],code={})),
            ('/trust','teacher',dict(device_id='near',weight=True)),
            ('/trust','teacher',dict(device_id=[],weight=3)),
            ('/location','near',dict(lat=False,lon=0)),
            ('/location','near',dict(lat=91,lon=0)),
            ('/alert','near',dict(alert_type=[])),
            ('/confirm','dispatcher',dict(alert_id={})),
            ('/devices','dispatcher',dict(action='delete',device_id=[]))]:
            self.call(path,token,400,**data)
        self.call('/audit?page=-1',status=400)
        for body, code in [('[]',400),('{',400),('['*1500,400),('x'*20000,413)]:
            self.assertEqual(self.client.post('/register',data=body,content_type='application/json').status_code,code)

    def test_registration(self):
        with self.db:
            self.db.execute("INSERT INTO invites VALUES ('demo','a','student',0)")
        data = dict(name='Alice', device_id='new', code='demo')
        token = self.post('/register','new',**data)['token']
        self.post('/alert',token,alert_type='drone')
        self.call('/register','new',400,**data)

    def test_audit_pagination(self):
        for _ in range(13):
            self.device('block')
            self.device('unblock')
        first = self.call('/audit')
        second = self.call('/audit?page=2')
        self.assertTrue(first['has_next'])
        self.assertFalse(second['has_next'])
        self.assertEqual(len(first['events']), 25)
        self.assertEqual(len(second['events']), 1)
        self.assertGreater(first['events'][-1]['id'], second['events'][0]['id'])

    def test_limit_recovery(self):
        from unittest.mock import patch
        with patch('server.time.time', return_value=1800000001):
            for _ in range(30):
                self.call('/register', 'invalid', 400, code='bad')
            response = self.client.post('/register', json={})
            self.assertEqual(response.status_code, 429)
            self.assertEqual(response.headers['Retry-After'], '59')
            self.post('/alert', 'near', alert_type='fire')
        with patch('server.time.time', return_value=1800000060):
            self.call('/register', 'invalid', 400, code='bad')


class StorageTests(ServerCase):
    def test_read_only_request(self):
        from unittest.mock import patch
        queries = []
        def connect():
            db = sqlite3.connect('uley.db')
            db.set_trace_callback(queries.append)
            return db
        with patch.object(server, 'connect_db', side_effect=connect) as opened:
            response = self.client.get('/notifications', headers={'Authorization': 'Bearer near'})
            self.assertEqual(response.json['alerts'], [])
            opened.assert_called_once()
        self.assertTrue(all(q.strip().startswith('SELECT') for q in queries))
        self.assertEqual(self.db.execute('PRAGMA journal_mode').fetchone()[0], 'wal')
        self.assertIn('idx_notified_device', {r[1] for r in self.db.execute('PRAGMA index_list(notified)')})

    def test_concurrent_limit(self):
        from concurrent.futures import ThreadPoolExecutor
        from unittest.mock import patch
        with patch('server.time.time', return_value=1800000001), ThreadPoolExecutor(12) as pool:
            results = list(pool.map(lambda _: server.allow_request('a','warning:fire','near',6), range(100)))
        self.assertEqual(sum(results), 6)

    def test_token_timestamp(self):
        from unittest.mock import patch
        for now, token, expected in [(100,'a',100), (105,'a',100), (110,'b',110)]:
            with patch('server.time.time', return_value=now):
                response = self.client.put('/push-token', headers={'Authorization':'Bearer near'},
                                           json={'token':token*20})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(self.db.execute('SELECT updated_at FROM push_devices').fetchone()[0], expected)
