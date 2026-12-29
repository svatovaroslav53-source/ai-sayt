from flask import Blueprint, request, jsonify, session
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
import re
from datetime import datetime, timezone

auth_bp = Blueprint('auth', __name__, url_prefix='/api/auth')

USERNAME_RE = re.compile(r'^[A-Za-z0-9_]+$')


def get_db():
    from app import get_db as _get_db   # чтобы не дублировать подключение
    return _get_db()


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({"error": "unauthorized"}), 401
        return f(*args, **kwargs)
    return wrapper


def current_user():
    """Возвращает (id, username) текущего пользователя или None."""
    uid = session.get('user_id')
    if uid is None:
        return None
    conn = get_db()
    row = conn.execute(
        "SELECT id, username FROM users WHERE id = ?", (uid,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


@auth_bp.route('/register', methods=['POST'])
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


@auth_bp.route('/login', methods=['POST'])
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


@auth_bp.route('/logout', methods=['POST'])
@login_required
def logout():
    session.clear()
    return jsonify({"message": "logged out"})


@auth_bp.route('/me', methods=['GET'])
def me():
    user = current_user()
    return jsonify({"user": user})   # user == null, если не залогинен — это не ошибка
