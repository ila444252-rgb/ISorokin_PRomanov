from contextlib import closing
from pathlib import Path
from functools import wraps
from threading import Lock

from flask import g, Flask, abort, request, jsonify, send_from_directory
import sqlite3
import uuid
import time
import math
from flask_cors import CORS
app = Flask(__name__)
CORS(app)
app.config['MAX_CONTENT_LENGTH'] = 16384
ALLOWED_ROLES = ['student', 'teacher', 'dispatcher']
ALLOWED_ALERT_TYPES = ['fire', 'terror', 'drone']
SIGNAL_NEEDED = 21
TEACHER_WEIGHT = 100
ALERT_RADIUS_METERS = 500
LOCATION_MAX_AGE_SECONDS = 120
ALERT_PENDING_TTL_SECONDS = 300
PANEL_HISTORY_PAGE_SIZE = 25
SCORE_TOTAL_SQL = "COALESCE(SUM(signal_weight), 0)"


@app.get('/admin')
@app.get('/panel')
@app.get('/panel.html')
def dispatcher_panel():
    response = send_from_directory(app.root_path, 'panel.html')
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; script-src 'self' https://unpkg.com; "
        "style-src 'self' https://unpkg.com 'unsafe-inline'; "
        "img-src 'self' data: https://tile.openstreetmap.org; "
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )
    return response


@app.get('/panel-assets/<name>')
def dispatcher_assets(name):
    if name not in ('panel.css', 'panel.js'):
        abort(404)
    return send_from_directory(Path(app.root_path) / 'panel_assets', name)


@app.after_request
def prevent_panel_data_caching(response):
    if request.endpoint in {
        'get_alerts', 'get_alert_history', 'get_students', 'get_audit', 'manage_device',
        'confirm_alert', 'close_alert', 'dismiss_alert',
    }:
        response.headers['Cache-Control'] = 'no-store'
    return response


def bad(message='Некорректные данные', status=400):
    return jsonify(status='error', message=message), status


def valid(value, size=256):
    return (isinstance(value, str) and 0 < len(value) <= size
            and value.isprintable() and value == value.strip())


@app.errorhandler(413)
def too_large(error):
    return bad('Слишком большой запрос', 413)


def connect_db():
    db = sqlite3.connect('uley.db')
    db.execute('PRAGMA foreign_keys = ON')
    return db


def get_db():
    if 'db' not in g:
        g.db = connect_db()
    return g.db


@app.teardown_appcontext
def close_db(error):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def auth():
    header = request.headers.get('Authorization', '')
    if not header.startswith('Bearer '):
        return None
    token = header[7:].strip()
    if not valid(token, 512):
        return None
    db = get_db()
    return db.execute("""
        SELECT device_id, name, role, school_id FROM students
        WHERE token = ? AND device_id NOT IN (SELECT device_id FROM disabled_devices)
    """, (token,)).fetchone()


def begin_write(db):
    db.execute('BEGIN IMMEDIATE')
    if not db.execute("""
        SELECT 1 FROM students WHERE device_id=? AND token=?
        AND device_id NOT IN (SELECT device_id FROM disabled_devices)
    """, (g.actor[0], request.headers['Authorization'][7:].strip())).fetchone():
        abort(401)


@app.errorhandler(401)
def unauthorized(error):
    return bad('Доступ отозван', 401)


_count_lock = Lock()
_count_minute = None
_counts = {}


def allow_request(school, route, scope, limit):
    global _count_minute
    with _count_lock:
        minute = int(time.time()) // 60
        if _count_minute != minute:
            _counts.clear()
            _count_minute = minute
        bucket = _counts.setdefault((school, route), {})
        hits = bucket.get(scope, 0)
        if hits >= limit:
            return False
        bucket[scope] = hits + 1
        return True


@app.before_request
def limit_requests():
    route = request.endpoint
    if not route or route in ('static', 'dispatcher_panel', 'dispatcher_assets') or request.method == 'OPTIONS':
        return
    g.actor = None if route == 'register' else auth()
    scope = 'ip:' + (request.remote_addr or 'unknown')
    limit = 30 if route == 'register' else 120
    if g.actor:
        scope = 'device:' + g.actor[0]
        limit = 90 if request.method in ('GET', 'HEAD') else 30
    invalid = False
    if request.method in ('POST', 'PUT'):
        try:
            data = request.get_json(silent=True)
        except (ValueError, RecursionError):
            data = None
        invalid = not isinstance(data, dict)
        if route == 'warning' and g.actor:
            kind = None if invalid else data.get('alert_type')
            invalid = kind not in ALLOWED_ALERT_TYPES
            if not invalid:
                route += ':' + kind
                limit = 6
    school = g.actor[3] if g.actor else None
    if not allow_request(school, route, scope, limit):
        return throttled(int(time.time()))
    if invalid:
        return bad()

def throttled(now):
    retry = 60 - now % 60
    return jsonify(status='error', message=f'Повторите через {retry} с'), 429, {'Retry-After': str(retry)}


def audit(db, actor, action, target, previous=None, current=None):
    db.execute("""
        INSERT INTO audit_log(school_id, actor, action, target, previous, current, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (actor[3], actor[0], action, target, previous, current, int(time.time())))

def require(role=None, denied='вы не диспетчер', *, missing=None, status=401):
    def decorate(view):
        @wraps(view)
        def checked(*args, **kwargs):
            if not g.actor:
                return bad(missing or denied, status if missing else 403)
            if role and g.actor[2] != role:
                return bad(denied, 403)
            return view(g.actor, *args, **kwargs)
        return checked
    return decorate

def page_number():
    page = request.args.get('page', type=int) if 'page' in request.args else 1
    return page if page and 1 <= page <= 1_000_000 else None

@app.get('/audit')
@require('dispatcher', 'Нужен диспетчер')
def get_audit(actor):
    page = page_number()
    if not page:
        return bad()
    db = get_db()
    db.row_factory = sqlite3.Row
    rows = db.execute("""
        SELECT a.*, s.name AS actor_name, t.name AS target_name
        FROM audit_log a JOIN students s ON s.device_id=a.actor
        LEFT JOIN students t ON t.device_id=a.target AND t.school_id=a.school_id
            AND a.action IN ('trust','block','unblock','revoke','delete')
        WHERE a.school_id=? ORDER BY a.id DESC LIMIT 26 OFFSET ?
    """, (actor[3], (page-1)*25)).fetchall()
    return jsonify(events=[dict(row) for row in rows[:25]], has_next=len(rows)>25)

@app.post('/devices')
@require('dispatcher', 'Нужен диспетчер')
def manage_device(actor):
    data = request.get_json()
    target, action = data.get('device_id'), data.get('action')
    if not valid(target) or action not in ('block','unblock','revoke','delete'):
        return bad()
    with get_db() as db:
        begin_write(db)
        row = db.execute("""
            SELECT d.state FROM students s LEFT JOIN disabled_devices d USING(device_id)
            WHERE s.device_id=? AND s.school_id=? AND s.role IN ('student','teacher')
        """, (target, actor[3])).fetchone()
        if not row or row[0] == 'delete':
            return bad('Участник не найден', 404)
        if (row[0], action) not in ((None,'block'), ('block','unblock'), (None,'revoke'),
                                    ('block','revoke'), (None,'delete'), ('block','delete'), ('revoke','delete')):
            return bad('Действие недоступно', 409)
        if action == 'unblock':
            db.execute('DELETE FROM disabled_devices WHERE device_id=?', (target,))
        else:
            db.execute('INSERT OR REPLACE INTO disabled_devices VALUES (?,?)', (target, action))
            db.execute('DELETE FROM locations WHERE device_id=?', (target,))
            db.execute('DELETE FROM push_devices WHERE device_id=?', (target,))
            if action in ('revoke','delete'):
                db.execute('UPDATE students SET token=? WHERE device_id=?', (generate_uuid_token(), target))
            if action == 'delete':
                db.execute("UPDATE students SET name='Удалённый участник' WHERE device_id=?", (target,))
        audit(db, actor, action, target)
    return jsonify(status='ok')


def distance_meters(lat1, lon1, lat2, lon2):
    R = 6371000
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    d_phi = math.radians(lat2 - lat1)
    d_lambda = math.radians(lon2 - lon1)
    a = math.sin(d_phi/2)**2 + math.cos(phi1) * math.cos(phi2) * math.sin(d_lambda/2)**2
    c = 2 * math.asin(math.sqrt(min(1.0, a)))
    return R * c

def generate_uuid_token():
    return uuid.uuid4().hex

def init_db():
    with closing(connect_db()) as conn, conn:
        conn.execute('PRAGMA journal_mode=WAL')
        create_schema(conn)

def create_schema(conn):
    conn.executescript("""
        BEGIN IMMEDIATE;
        CREATE TABLE IF NOT EXISTS schools (
            school_id TEXT PRIMARY KEY NOT NULL,
            name TEXT NOT NULL,
            lat REAL NOT NULL CHECK (lat BETWEEN -90 AND 90),
            lon REAL NOT NULL CHECK (lon BETWEEN -180 AND 180)
        );
        CREATE TABLE IF NOT EXISTS students (
            device_id TEXT PRIMARY KEY NOT NULL,
            name TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('student', 'teacher', 'dispatcher')),
            school_id TEXT NOT NULL REFERENCES schools(school_id),
            token TEXT UNIQUE NOT NULL,
            trust_weight INTEGER NOT NULL DEFAULT 1 CHECK (trust_weight BETWEEN 1 AND 10)
        );
        CREATE TABLE IF NOT EXISTS invites (
            code TEXT PRIMARY KEY NOT NULL,
            school_id TEXT NOT NULL REFERENCES schools(school_id),
            role TEXT NOT NULL CHECK (role IN ('student', 'teacher', 'dispatcher')),
            used INTEGER NOT NULL DEFAULT 0 CHECK (used IN (0, 1))
        );
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id TEXT PRIMARY KEY NOT NULL,
            school_id TEXT NOT NULL REFERENCES schools(school_id),
            alert_type TEXT NOT NULL CHECK (alert_type IN ('fire', 'terror', 'drone')),
            status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'confirmed', 'closed', 'expired')),
            created_at INTEGER NOT NULL,
            confirmed_at INTEGER,
            finished_at INTEGER,
            confirmed_by TEXT REFERENCES students(device_id)
        );
        CREATE UNIQUE INDEX IF NOT EXISTS one_active_alert_per_type
        ON alerts (school_id, alert_type)
        WHERE status IN ('pending', 'confirmed');
        CREATE TABLE IF NOT EXISTS alert_signals (
            alert_id TEXT NOT NULL REFERENCES alerts(alert_id),
            device_id TEXT NOT NULL REFERENCES students(device_id),
            sent_at INTEGER NOT NULL,
            signal_weight INTEGER NOT NULL CHECK (signal_weight > 0),
            PRIMARY KEY (alert_id, device_id)
        );
        CREATE TABLE IF NOT EXISTS locations (
            device_id TEXT PRIMARY KEY NOT NULL REFERENCES students(device_id),
            lat REAL NOT NULL CHECK (lat BETWEEN -90 AND 90),
            lon REAL NOT NULL CHECK (lon BETWEEN -180 AND 180),
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS alert_locations (
            alert_id TEXT PRIMARY KEY NOT NULL REFERENCES alerts(alert_id),
            device_id TEXT NOT NULL REFERENCES students(device_id),
            lat REAL NOT NULL CHECK (lat BETWEEN -90 AND 90),
            lon REAL NOT NULL CHECK (lon BETWEEN -180 AND 180),
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS notified (
            alert_id TEXT NOT NULL REFERENCES alerts(alert_id),
            device_id TEXT NOT NULL REFERENCES students(device_id),
            notified_at INTEGER NOT NULL,
            PRIMARY KEY (alert_id, device_id)
        );
        CREATE TABLE IF NOT EXISTS push_devices (
            device_id TEXT PRIMARY KEY NOT NULL REFERENCES students(device_id),
            push_token TEXT UNIQUE NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS push_deliveries (
            alert_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            next_attempt_at INTEGER NOT NULL,
            delivered_at INTEGER,
            PRIMARY KEY (alert_id, device_id),
            FOREIGN KEY (alert_id, device_id) REFERENCES notified(alert_id, device_id)
        );
        CREATE TABLE IF NOT EXISTS disabled_devices (
            device_id TEXT PRIMARY KEY REFERENCES students(device_id), state TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY, school_id TEXT NOT NULL, actor TEXT NOT NULL,
            action TEXT NOT NULL, target TEXT NOT NULL, previous INTEGER, current INTEGER, created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS audit_school ON audit_log(school_id, id);
        CREATE INDEX IF NOT EXISTS idx_notified_device ON notified(device_id, notified_at DESC, alert_id);
    """)
    if 'signal_weight' not in {row[1] for row in conn.execute('PRAGMA table_info(alert_signals)')}:
        conn.execute('ALTER TABLE alert_signals ADD COLUMN signal_weight INTEGER NOT NULL DEFAULT 1 CHECK (signal_weight > 0)')
        conn.execute('''
            UPDATE alert_signals SET signal_weight = COALESCE((
                SELECT CASE WHEN role = 'teacher' THEN ? ELSE trust_weight END
                FROM students WHERE students.device_id = alert_signals.device_id
            ), 1)
        ''', (TEACHER_WEIGHT,))

def calc_score(alert_id, conn=None):
    if conn is None:
        with closing(connect_db()) as connection:
            return calc_score(alert_id, connection)
    return conn.execute(f'''
        SELECT {SCORE_TOTAL_SQL}, COUNT(*)
        FROM alert_signals
        WHERE alert_signals.alert_id = ?
    ''', (alert_id,)).fetchone()

def get_student(device_id):
    with closing(connect_db()) as conn:
        return conn.execute('SELECT name, role, school_id FROM students WHERE device_id = ?',
                            (device_id,)).fetchone()

@app.post('/register')
def register():
    data = request.get_json()
    device_id, name, code = data.get('device_id'), data.get('name'), data.get('code')
    if not valid(device_id) or not valid(name, 120) or not valid(code, 128):
        return bad('ошибка')
    try:
        with get_db() as db:
            invite = db.execute("""
                UPDATE invites SET used=1 WHERE code=? AND used=0 RETURNING role, school_id
            """, (code,)).fetchone()
            if not invite:
                return bad('ошибка')
            token = generate_uuid_token()
            db.execute("""
                INSERT INTO students (device_id, name, role, school_id, token) VALUES (?, ?, ?, ?, ?)
            """, (device_id, name, *invite, token))
        return jsonify(status='ok', token=token)
    except sqlite3.IntegrityError:
        return bad('такой device_id уже есть')

def expire_pending_alerts(conn, school_id, now):
    cutoff = now - ALERT_PENDING_TTL_SECONDS
    if conn.execute('''
        SELECT 1 FROM alerts
        WHERE school_id = ? AND status = 'pending' AND created_at <= ?
        LIMIT 1
    ''', (school_id, cutoff)).fetchone() is None:
        return

    conn.execute('''
        UPDATE alerts
        SET status = 'expired', finished_at = created_at + ?
        WHERE school_id = ? AND status = 'pending' AND created_at <= ?
    ''', (ALERT_PENDING_TTL_SECONDS, school_id, cutoff))

def alert_flags(status, score):
    return dict(confirmed=status == 'confirmed', can_confirm=status == 'pending' and score >= SIGNAL_NEEDED)

@app.post('/alert')
@require(missing='устройство не зарегистрировано', status=403)
def warning(user):
    device_id, _, role, school_id = user
    alert_type = request.get_json().get('alert_type')
    if role == 'dispatcher':
        return bad('диспетчер не отправляет запросы', 403)
    conn = get_db()
    begin_write(conn)
    now = int(time.time())
    expire_pending_alerts(conn, school_id, now)
    active = conn.execute("""
        SELECT alert_id, status FROM alerts WHERE school_id=? AND alert_type=?
        AND status IN ('pending', 'confirmed')
    """, (school_id, alert_type)).fetchone()
    if active:
        alert_id, alert_status = active
    else:
        alert_id, alert_status = uuid.uuid4().hex, 'pending'
        conn.execute("INSERT INTO alerts (alert_id, school_id, alert_type, created_at) VALUES (?, ?, ?, ?)",
                     (alert_id, school_id, alert_type, now))
    conn.execute('''
        INSERT INTO alert_signals (alert_id, device_id, sent_at, signal_weight)
        SELECT ?, device_id, ?, CASE WHEN role = 'teacher' THEN ? ELSE trust_weight END
        FROM students WHERE device_id = ? AND school_id = ?
        ON CONFLICT (alert_id, device_id) DO NOTHING
    ''', (alert_id, now, TEACHER_WEIGHT, device_id, school_id))
    if alert_status == 'pending':
        cutoff = now - LOCATION_MAX_AGE_SECONDS
        conn.execute("""
            INSERT INTO alert_locations (alert_id, device_id, lat, lon, updated_at)
            SELECT ?, device_id, lat, lon, updated_at FROM locations WHERE device_id=? AND updated_at>=?
            ON CONFLICT (alert_id) DO UPDATE SET device_id=excluded.device_id, lat=excluded.lat,
                lon=excluded.lon, updated_at=excluded.updated_at
            WHERE ?='teacher' OR alert_locations.updated_at < ?
        """, (alert_id, device_id, cutoff, role, cutoff))
    score, count = calc_score(alert_id, conn)
    conn.commit()
    return jsonify(status='ok', alert_id=alert_id, count=count, score=score,
                   alert_status=alert_status, **alert_flags(alert_status, score))

def select_panel_alerts(conn, school_id, now, *, history_offset=None):
    is_history = history_offset is not None
    statuses = ('closed', 'expired') if is_history else ('pending', 'confirmed')
    order = 'alerts.finished_at' if is_history else 'alerts.created_at'
    limit = PANEL_HISTORY_PAGE_SIZE + 1 if is_history else -1
    rows = conn.execute(f'''
        SELECT alerts.alert_id, alerts.alert_type, alerts.status AS alert_status,
               alerts.created_at, alerts.confirmed_at, alerts.finished_at,
               dispatcher.name AS confirmed_by_name,
               COALESCE(alert_locations.lat, schools.lat) AS lat,
               COALESCE(alert_locations.lon, schools.lon) AS lon,
               CASE WHEN alert_locations.alert_id IS NULL THEN 'school' ELSE 'phone' END AS source,
               (SELECT COUNT(*) FROM alert_signals WHERE alert_id = alerts.alert_id) AS count,
               (SELECT {SCORE_TOTAL_SQL}
                FROM alert_signals
                WHERE alert_signals.alert_id = alerts.alert_id) AS score,
               (SELECT COUNT(*) FROM notified WHERE alert_id = alerts.alert_id) AS recipient_count
        FROM alerts
        JOIN schools ON schools.school_id = alerts.school_id
        LEFT JOIN alert_locations ON alert_locations.alert_id = alerts.alert_id
            AND (alerts.status <> 'pending' OR alert_locations.updated_at >= ?)
        LEFT JOIN students AS dispatcher ON dispatcher.device_id = alerts.confirmed_by
        WHERE alerts.school_id = ? AND alerts.status IN (?, ?)
        ORDER BY {order} DESC, alerts.alert_id DESC
        LIMIT ? OFFSET ?
    ''', (now - LOCATION_MAX_AGE_SECONDS, school_id, *statuses, limit, history_offset or 0))
    alerts = []
    for row in rows:
        alert = dict(row)
        alert['location'] = {key: alert.pop(key) for key in ('lat', 'lon', 'source')}
        alert.update(alert_flags(alert['alert_status'], alert['score']))
        alerts.append(alert)
    return alerts

def panel_alerts(school_id, offset=None):
    now = int(time.time())
    with get_db() as db:
        db.row_factory = sqlite3.Row
        expire_pending_alerts(db, school_id, now)
        return select_panel_alerts(db, school_id, now, history_offset=offset)

@app.get('/alerts')
@require('dispatcher', 'нужен действующий токен диспетчера')
def get_alerts(user):
    school = get_db().execute('SELECT name, lat, lon FROM schools WHERE school_id=?', (user[3],)).fetchone()
    if not school:
        return bad('школа диспетчера не найдена', 403)
    alerts = panel_alerts(user[3])
    return jsonify(result={a['alert_type']: a for a in alerts}, school_name=school[0],
                   school_location=dict(lat=school[1], lon=school[2]), dispatcher_name=user[1],
                   signal_threshold=SIGNAL_NEEDED, radius_meters=ALERT_RADIUS_METERS)

@app.get('/alerts/history')
@require('dispatcher', 'нужен действующий токен диспетчера')
def get_alert_history(user):
    page = page_number()
    if not page:
        return bad('некорректный номер страницы')
    size = PANEL_HISTORY_PAGE_SIZE
    alerts = panel_alerts(user[3], (page - 1) * size)
    return jsonify(alerts=alerts[:size], has_next=len(alerts) > size)

@app.get('/students')
@require('dispatcher', missing='устройство не зарегистрировано', status=403)
def get_students(user):
    rows = get_db().execute("""
        SELECT device_id, name, role, trust_weight, COALESCE(state,'active')
        FROM students LEFT JOIN disabled_devices USING(device_id)
        WHERE school_id=? AND (state IS NULL OR state!='delete')
    """, (user[3],))
    return jsonify({key: dict(name=name, role=role, school_id=user[3], trust_weight=weight, state=state)
                    for key, name, role, weight, state in rows})

@app.post('/trust')
@require('teacher', 'вы не учитель', missing='устройство не зарегистировано')
def set_trust(user):
    data = request.get_json()
    student_id = data.get('device_id')
    weight = data.get('weight')
    if not valid(student_id) or type(weight) is not int or not 1 <= weight <= 10:
        return bad()
    with get_db() as db:
        begin_write(db)
        row = db.execute("""
            SELECT trust_weight FROM students WHERE device_id=? AND role='student' AND school_id=?
            AND device_id NOT IN (SELECT device_id FROM disabled_devices)
        """, (student_id, user[3])).fetchone()
        if not row:
            return bad('ошибка', 403)
        if row[0] != weight:
            db.execute('UPDATE students SET trust_weight=? WHERE device_id=?', (weight, student_id))
            audit(db, user, 'trust', student_id, row[0], weight)
    return jsonify(status='ok')

@app.post('/location')
@require(missing='устройство не зарегистрировано')
def set_location(user):
    data = request.get_json()
    lat, lon = data.get('lat'), data.get('lon')
    if type(lat) not in (int, float) or type(lon) not in (int, float):
        return bad('ошибка')
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return bad('ошибка')
    with get_db() as db:
        begin_write(db)
        db.execute('INSERT OR REPLACE INTO locations (device_id, lat, lon, updated_at) VALUES (?, ?, ?, ?)',
                   (user[0], lat, lon, int(time.time())))
    return jsonify(status='ok')

@app.post('/confirm', endpoint='confirm_alert')
@app.post('/dismiss', endpoint='dismiss_alert')
@app.post('/close', endpoint='close_alert')
@require('dispatcher')
def change_alert(user):
    alert_id = request.get_json().get('alert_id')
    if not valid(alert_id):
        return bad('укажите alert_id')
    school_id = user[3]
    with get_db() as conn:
        begin_write(conn)
        now = int(time.time())
        location_cutoff = now - LOCATION_MAX_AGE_SECONDS
        expire_pending_alerts(conn, school_id, now)
        alert = conn.execute("""
            SELECT a.status, a.alert_type, COALESCE(l.lat,s.lat), COALESCE(l.lon,s.lon)
            FROM alerts a JOIN schools s USING(school_id)
            LEFT JOIN alert_locations l ON l.alert_id=a.alert_id AND l.updated_at>=?
            WHERE a.alert_id=? AND a.school_id=?
        """, (location_cutoff, alert_id, school_id)).fetchone()
        if not alert:
            return bad('тревога не найдена', 404)
        status, kind, lat, lon = alert
        if request.endpoint == 'confirm_alert':
            return confirm(conn, user, alert_id, status, lat, lon, now)
        closing_alert = request.endpoint == 'close_alert'
        expected, final = ('confirmed', 'closed') if closing_alert else ('pending', 'expired')
        if status not in (expected, final):
            return bad('закрыть можно только подтверждённую тревогу' if closing_alert else
                       'отклонить можно только неподтверждённую тревогу', 409)
        if status == expected:
            conn.execute('UPDATE alerts SET status=?, finished_at=? WHERE alert_id=?', (final, now, alert_id))
            audit(conn, user, 'close' if closing_alert else 'dismiss', alert_id)
    if status == expected:
        with _count_lock:
            _counts.pop((school_id, 'warning:' + kind), None)
    return jsonify(status='ok', alert_id=alert_id, alert_status=final, can_confirm=False)

def confirm(conn, user, alert_id, alert_status, alert_lat, alert_lon, now):
    device_id, _, _, school_id = user
    location_cutoff = now - LOCATION_MAX_AGE_SECONDS
    c = conn.cursor()
    if alert_status == 'pending':
        score, _ = calc_score(alert_id, conn)
        if score < SIGNAL_NEEDED:
            return bad("недостаточно баллов", 409)

        c.execute('''
            DELETE FROM alert_locations WHERE alert_id = ? AND updated_at < ?
        ''', (alert_id, location_cutoff))
        c.execute('''
            UPDATE alerts
            SET status = 'confirmed', confirmed_at = ?, confirmed_by = ?
            WHERE alert_id = ?
        ''', (now, device_id, alert_id))

        c.execute('''
            SELECT students.device_id, locations.lat, locations.lon
            FROM students
            LEFT JOIN locations ON locations.device_id = students.device_id
                AND locations.updated_at >= ?
            WHERE students.school_id = ? AND students.role = 'student'
                AND students.device_id NOT IN (SELECT device_id FROM disabled_devices)
        ''', (location_cutoff, school_id))
        audit(conn, user, 'confirm', alert_id)
        recipients = [
            student_id for student_id, lat, lon in c.fetchall()
            if lat is None or distance_meters(alert_lat, alert_lon, lat, lon) <= ALERT_RADIUS_METERS
        ]
        c.executemany('''
            INSERT INTO notified (alert_id, device_id, notified_at)
            VALUES (?, ?, ?)
        ''', ((alert_id, student_id, now) for student_id in recipients))
    elif alert_status != 'confirmed':
        return bad("тревога уже завершена", 409)

    c.execute('SELECT device_id FROM notified WHERE alert_id = ? ORDER BY device_id', (alert_id,))
    notified = [row[0] for row in c.fetchall()]
    response = dict(status='ok', alert_id=alert_id, notified=notified, alert_status='confirmed', can_confirm=False)
    if not notified:
        response["warning"] = "Нет получателей для оповещения"
    return jsonify(response)

@app.put('/push-token')
@require(missing='устройство не зарегистрировано')
def set_push_token(user):
    if user[2] == 'dispatcher':
        return bad("push недоступен для диспетчера", 403)
    token = request.get_json().get('token')
    if not isinstance(token, str) or not 16 <= len(token) <= 4096 or not token.isascii() or not token.isprintable() or any(char.isspace() for char in token):
        return bad("некорректный push-токен", 400)

    device_id = user[0]
    conn = get_db()
    with conn:
        begin_write(conn)
        conn.execute('DELETE FROM push_devices WHERE push_token = ? AND device_id != ?', (token, device_id))
        conn.execute('''
            INSERT INTO push_devices (device_id, push_token, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT (device_id) DO UPDATE SET
                push_token = excluded.push_token, updated_at = excluded.updated_at
            WHERE push_devices.push_token IS NOT excluded.push_token
        ''', (device_id, token, int(time.time())))
    return jsonify({"status": "ok"})
    return jsonify(status='ok')

@app.get('/notifications')
@require(missing='ошибка')
def alert_request(user):
    rows = get_db().execute('''
        SELECT a.alert_type
        FROM notified n JOIN alerts a ON a.alert_id = n.alert_id
        WHERE n.device_id = ? AND a.status = 'confirmed'
        ORDER BY n.notified_at DESC, n.alert_id
    ''', (user[0],))

    return jsonify({"status": "ok", "alerts": [row[0] for row in rows]})


if __name__ == '__main__':
    init_db()
    app.run()
