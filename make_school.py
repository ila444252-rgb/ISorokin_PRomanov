import sqlite3
conn = sqlite3.connect('uley.db')
c = conn.cursor()
school_id = input().strip() ## id школы
name = input().strip() ## название школы
lat_text = input('Широта школы: ').strip()
lon_text = input('Долгота школы: ').strip()
try:
    lat = float(lat_text)
    lon = float(lon_text)
except ValueError:
    print('Ошибка: координаты нужно вводить числами, используя точку.')
    conn.close()
    raise SystemExit
if not (-90 <= lat <= 90 and -180 <= lon <= 180):
    print('Ошибка: широта должна быть от -90 до 90, долгота — от -180 до 180.')
    conn.close()
    raise SystemExit
if not school_id or not name:
    print('ошибка')
else:
    c.execute('''
    SELECT 1 FROM schools WHERE school_id = ?''', (school_id,)
    )
    if c.fetchone() is None:
        c.execute('''
        INSERT INTO schools (school_id, name, lat, lon) VALUES (?, ?, ?, ?)''',
        (school_id, name, lat, lon)
        )
        conn.commit()
        print('школа создана')
    else:
        print('Школа уже есть')
conn.close()