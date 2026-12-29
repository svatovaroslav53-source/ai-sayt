from flask import Flask, request, jsonify, render_template, session
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
import re
import sqlite3
from datetime import datetime, timezone, timedelta

app = Flask(__name__)
app.secret_key = 'REPLACE-WITH-REALLY-RANDOM-SECRET'
app.permanent_session_lifetime = timedelta(days=30)

DB_PATH = 'tasks.db'
USERNAME_RE = re.compile(r'^[A-Za-z0-9_]+$')

PROTECTED_PREFIXES = ('/api/tasks', '/api/stats')


@app.before_request
def protect_api():
    if request.path.startswith(PROTECTED_PREFIXES) and 'user_id' not in session:
        return jsonify({"error": "unauthorized"}), 401
# ---------- база ----------

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS tasks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id),
        title TEXT NOT NULL,
        description TEXT DEFAULT '',
        priority INTEGER DEFAULT 1,
        completed INTEGER DEFAULT 0,
        created_at TEXT
    )''')
    cols = [r[1] for r in c.execute("PRAGMA table_info(tasks)")]
    if 'user_id' not in cols:
        c.execute("ALTER TABLE tasks ADD COLUMN user_id INTEGER DEFAULT 1")
    conn.commit()
    conn.close()


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# ---------- аутентификация ----------

def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({"error": "unauthorized"}), 401
        return f(*args, **kwargs)
    return wrapper


def current_user():
    """Возвращает словарь {id, username} или None, если не залогинен."""
    uid = session.get('user_id')
    if uid is None:
        return None
    conn = get_db()
    row = conn.execute("SELECT id, username FROM users WHERE id = ?", (uid,)).fetchone()
    conn.close()
    return dict(row) if row else None


@app.route('/api/auth/register', methods=['POST'])
def register():
    data = request.get_json() or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''

    if not 3 <= len(username) <= 32 or not USERNAME_RE.fullmatch(username):
        return jsonify({"error": "имя: 3–32 символа, буквы/цифры/подчёркивания"}), 400
    if len(password) < 6:
        return jsonify({"error": "пароль минимум 6 символов"}), 400

    conn = get_db()
    if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
        conn.close()
        return jsonify({"error": "имя занято"}), 409

    conn.execute(
        "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
        (username, generate_password_hash(password), datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    user = conn.execute(
        "SELECT id, username FROM users WHERE username = ?", (username,)
    ).fetchone()
    conn.close()

    session.clear()
    session['user_id'] = user['id']
    session.permanent = True
    return jsonify({"user": dict(user), "message": "registered"}), 201


@app.route('/api/auth/login', methods=['POST'])
def login():
    data = request.get_json() or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()

    # одинаковый ответ для «нет такого» и «неверный пароль» — не раскрываем, кто зарегистрирован
    if user is None or not check_password_hash(user['password_hash'], password):
        return jsonify({"error": "неверное имя или пароль"}), 401

    session.clear()
    session['user_id'] = user['id']
    session.permanent = True
    return jsonify({"user": {"id": user['id'], "username": user['username']}})


@app.route('/api/auth/logout', methods=['POST'])
@login_required
def logout():
    session.clear()
    return jsonify({"message": "logged out"})


@app.route('/api/auth/me', methods=['GET'])
def me():
    return jsonify({"user": current_user()})   # user == null, если не залогинен — это не ошибка


# ---------- страницы ----------

@app.route('/')
def index():
    return render_template('index.html')


# ---------- задачи ----------

@app.route('/api/tasks', methods=['GET'])
def get_tasks():
    status = request.args.get('status', 'all')
    try:
        page = max(1, int(request.args.get('page', 1)))
        per_page = min(max(1, int(request.args.get('per_page', 10))), 100)
    except ValueError:
        page, per_page = 1, 10

    query = "SELECT * FROM tasks WHERE user_id = ?"
    params = [session['user_id']]
    if status == 'active':
        query += " AND completed = 0"
    elif status == 'completed':
        query += " AND completed = 1"

    query += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
    params += [per_page, (page - 1) * per_page]

    conn = get_db()
    rows = conn.execute(query, params).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route('/api/tasks/search', methods=['GET'])
def search_tasks():
    q = request.args.get('q', '').strip()
    status = request.args.get('status', 'all')
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM tasks WHERE user_id = ? AND title LIKE ?"
        + (" AND completed = 0" if status == 'active' else
           " AND completed = 1" if status == 'completed' else ''),
        (session['user_id'], f"%{q}%"),
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route('/api/tasks', methods=['POST'])
def create_task():
    data = request.get_json() or {}
    title = (data.get('title') or '').strip()
    if not title:
        return jsonify({"error": "title is required"}), 400
    priority = data.get('priority', 1)
    if not isinstance(priority, int) or not 1 <= priority <= 3:
        return jsonify({"error": "priority must be 1..3"}), 400

    conn = get_db()
    c = conn.cursor()
    c.execute(
        "INSERT INTO tasks (user_id, title, description, priority, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (session['user_id'], title, data.get('description', ''), priority,
         datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    task_id = c.lastrowid
    conn.close()
    return jsonify({"id": task_id, "message": "created"}), 201


@app.route('/api/tasks/<int:task_id>', methods=['PUT'])
def update_task(task_id):
    data = request.get_json() or {}

    sets, params = [], []
    if 'completed' in data:
        completed = data['completed']
        if completed not in (0, 1, True, False):
            return jsonify({"error": "completed must be 0 or 1"}), 400
        sets.append("completed = ?")
        params.append(int(completed))
    if 'title' in data:
        title = (data['title'] or '').strip()
        if not title:
            return jsonify({"error": "title cannot be empty"}), 400
        sets.append("title = ?")
        params.append(title)
    if 'description' in data:
        sets.append("description = ?")
        params.append(data['description'] or '')

    if not sets:
        return jsonify({"error": "nothing to update"}), 400

    conn = get_db()
    c = conn.cursor()
    c.execute(
        f"UPDATE tasks SET {', '.join(sets)} WHERE id = ? AND user_id = ?",
        params + [task_id, session['user_id']],
    )
    found = c.rowcount > 0
    conn.commit()
    conn.close()
    if not found:
        return jsonify({"error": "task not found"}), 404
    return jsonify({"message": "updated"})


@app.route('/api/tasks/<int:task_id>', methods=['DELETE'])
def delete_task(task_id):
    conn = get_db()
    c = conn.cursor()
    c.execute("DELETE FROM tasks WHERE id = ? AND user_id = ?", (task_id, session['user_id']))
    found = c.rowcount > 0
    conn.commit()
    conn.close()
    if not found:
        return jsonify({"error": "task not found"}), 404
    return jsonify({"message": "deleted"})


@app.route('/api/stats', methods=['GET'])
def stats():
    uid = session['user_id']
    conn = get_db()
    total = conn.execute("SELECT COUNT(*) FROM tasks WHERE user_id = ?", (uid,)).fetchone()[0]
    completed = conn.execute(
        "SELECT COUNT(*) FROM tasks WHERE user_id = ? AND completed = 1", (uid,)
    ).fetchone()[0]
    conn.close()
    return jsonify({
        "total": total,
        "completed": completed,
        "active": total - completed,
        "rate": round(completed / total * 100, 1) if total > 0 else 0,
    })


if __name__ == '__main__':
    init_db()
    app.run(debug=True, port=5000)
