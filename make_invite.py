import sqlite3
import uuid
ALLOWED_ROLES = ['student', 'teacher', 'dispatcher']
conn = sqlite3.connect('uley.db')
c = conn.cursor()
school_id = input().strip() ## id школы
c.execute('SELECT 1 FROM schools WHERE school_id = ?', (school_id,))  
if c.fetchone() is None:
    print('данная школа не зарегистрирована')
else:
    role = input().strip().lower() ## role
    if role not in ALLOWED_ROLES:
        print('неизвестная роль')
    else:
        code = uuid.uuid4().hex[:8]
        c.execute('INSERT INTO invites (code, school_id, role) VALUES (?, ?, ?)',
                 (code, school_id, role))
        conn.commit()
        print(code)
conn.close()
