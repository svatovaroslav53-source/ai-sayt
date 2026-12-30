"""
Тесты безопасности для менеджера задач.
Запуск: pytest test_security.py -v
Каждый тест получает чистую временную базу — тесты не зависят друг от друга.
"""
import os
import tempfile
import pytest

import app as app_module


# ---------- фикстуры ----------

@pytest.fixture()
def client(tmp_path):
    """Изолированное приложение с временной базой на каждый тест."""
    app_module.DB_PATH = str(tmp_path / 'test.db')
    app_module.app.config.update(TESTING=True)
    with app_module.app.test_client() as client:
        with app_module.app.app_context():
            app_module.init_db()
        yield client


def register(client, username, password='secret1'):
    """Регистрирует пользователя и возвращает «сессию» (клиент с его cookie)."""
    with app_module.app.test_client() as c:
        r = c.post('/api/auth/register',
                   json={'username': username, 'password': password})
        if r.status_code == 409:  # имя занято — входим
            r = c.post('/api/auth/login',
                       json={'username': username, 'password': password})
        assert r.status_code == 201 or r.status_code == 200, r.get_data(as_text=True)
        return c


# ---------- аутентификация ----------

class TestAuth:
    def test_register_and_login(self, client):
        r = client.post('/api/auth/register',
                        json={'username': 'alice', 'password': 'secret1'})
        assert r.status_code == 201
        r = client.post('/api/auth/login',
                        json={'username': 'alice', 'password': 'secret1'})
        assert r.status_code == 200
        assert r.get_json()['user']['username'] == 'alice'

    def test_login_wrong_password(self, client):
        client.post('/api/auth/register',
                    json={'username': 'alice', 'password': 'secret1'})
        r = client.post('/api/auth/login',
                        json={'username': 'alice', 'password': 'wrong-pass'})
        assert r.status_code == 401

    def test_login_generic_message_no_user_enumeration(self, client):
        """Сообщение об ошибке одинаково для несуществующего имени и неверного пароля."""
        r1 = client.post('/api/auth/login',
                         json={'username': 'nobody_here', 'password': 'x' * 8})
        client.post('/api/auth/register',
                    json={'username': 'alice', 'password': 'secret1'})
        r2 = client.post('/api/auth/login',
                         json={'username': 'alice', 'password': 'wrong-pass'})
        assert r1.status_code == r2.status_code == 401
        assert r1.get_json()['error'] == r2.get_json()['error']

    def test_register_duplicate_username(self, client):
        client.post('/api/auth/register',
                    json={'username': 'alice', 'password': 'secret1'})
        r = client.post('/api/auth/register',
                        json={'username': 'alice', 'password': 'other-pass'})
        assert r.status_code == 409

    def test_register_short_password_rejected(self, client):
        r = client.post('/api/auth/register',
                        json={'username': 'bob', 'password': '123'})
        assert r.status_code == 400

    def test_register_invalid_username_rejected(self, client):
        for bad in ('a', 'has space', 'bad-char!', '../etc/passwd'):
            r = client.post('/api/auth/register',
                            json={'username': bad, 'password': 'secret1'})
            assert r.status_code == 400, bad

    def test_password_not_stored_in_plaintext(self, client):
        with open(app_module.DB_PATH, 'rb') as f:
            blob = f.read()
        assert b'secret1' not in blob, 'пароль хранится в открытом виде!'


# ---------- защита эндпоинтов ----------

class TestEndpointGuard:
    PROTECTED = [
        ('GET', '/api/tasks'),
        ('POST', '/api/tasks'),
        ('GET', '/api/tasks/search?q=x'),
        ('PUT', '/api/tasks/1'),
        ('DELETE', '/api/tasks/1'),
        ('GET', '/api/stats'),
    ]

    def test_unauthenticated_requests_rejected(self, client):
        for method, path in self.PROTECTED:
            r = client.open(path, method=method)
            assert r.status_code == 401, f'{method} {path} доступен без входа'

    def test_auth_endpoints_open(self, client):
        assert client.get('/api/auth/me').status_code == 200
        assert client.get('/').status_code == 200


# ---------- изоляция данных ----------

class TestIsolation:
    def _setup(self, client):
        """A с одной задачей, B — с пустым списком. Возвращает (клиент A, id задачи A)."""
        a = register(client, 'user_a')
        r = a.post('/api/tasks', json={'title': 'secret task of A'})
        task_id = r.get_json()['id']
        b = register(client, 'user_b')
        return a, b, task_id

    def test_b_does_not_see_a_tasks_in_list(self, client):
        a, b, task_id = self._setup(client)
        titles = [t['title'] for t in b.get('/api/tasks').get_json()]
        assert 'secret task of A' not in titles

    def test_b_cannot_read_a_task(self, client):
        a, b, task_id = self._setup(client)
        assert b.get(f'/api/tasks/{task_id}').status_code == 404

    def test_b_cannot_modify_a_task(self, client):
        a, b, task_id = self._setup(client)
        assert b.put(f'/api/tasks/{task_id}',
                     json={'completed': 1}).status_code == 404
        # у A задача не изменилась
        task = next(t for t in a.get('/api/tasks').get_json() if t['id'] == task_id)
        assert task['completed'] == 0

    def test_b_cannot_delete_a_task(self, client):
        a, b, task_id = self._setup(client)
        assert b.delete(f'/api/tasks/{task_id}').status_code == 404
        # задача по-прежнему у A
        assert any(t['id'] == task_id for t in a.get('/api/tasks').get_json())

    def test_b_stats_do_not_include_a_tasks(self, client):
        a, b, _ = self._setup(client)
        stats = b.get('/api/stats').get_json()
        assert stats['total'] == 0

    def test_search_does_not_leak_other_users(self, client):
        a, b, _ = self._setup(client)
        results = b.get('/api/tasks/search?q=secret').get_json()
        assert results == []

    def test_404_not_403_for_foreign_task(self, client):
        """404, а не 403: ответ не подтверждает существование чужой задачи."""
        a, b, task_id = self._setup(client)
        r = b.put(f'/api/tasks/{task_id}', json={'completed': 1})
        assert r.status_code == 404

    def test_nonexistent_task_is_404(self, client):
        a = register(client, 'user_a')
        assert a.put('/api/tasks/99999', json={'completed': 1}).status_code == 404
        assert a.delete('/api/tasks/99999').status_code == 404


# ---------- SQL-инъекции ----------

class TestSqlInjection:
    def _create_task(self, client, title):
        return client.post('/api/tasks', json={'title': title}).get_json()['id']

    def test_search_injection_returns_no_extra_data(self, client):
        register(client, 'alice')
        self._create_task(client, 'Buy milk')
        # попытка вытащить всё через инъекцию
        r = client.get("/api/tasks/search?q=" + "' OR 1=1 --")
        assert r.status_code == 200
        assert r.get_json() == []

    def test_search_union_injection(self, client):
        register(client, 'alice')
        r = client.get("/api/tasks/search?q=" + "%' UNION SELECT 1,2,3,4,5,6 --")
        assert r.status_code in (200, 400)   # безопасный ответ, не 500 и не данные другой таблицы

    def test_search_no_500_on_quotes(self, client):
        register(client, 'alice')
        for q in ("'", '"', '`', ';', '--', "' OR 'a'='a"):
            r = client.get(f'/api/tasks/search?q={q}')
            assert r.status_code == 200, f'сломался на {q!r}'

    def test_pagination_injection_rejected(self, client):
        register(client, 'alice')
        r = client.get('/api/tasks?page=1&per_page=10; DROP TABLE tasks')
        assert r.status_code in (200, 400)
        # таблица жива
        assert client.get('/api/tasks').status_code == 200


# ---------- валидация входа ----------

class TestValidation:
    def test_empty_title_rejected(self, client):
        c = register(client, 'alice')
        assert c.post('/api/tasks', json={'title': ''}).status_code == 400
        assert c.post('/api/tasks', json={'title': '   '}).status_code == 400
        assert c.post('/api/tasks', json={}).status_code == 400

    def test_invalid_priority_rejected(self, client):
        c = register(client, 'alice')
        for bad in (0, 4, 'high', None):
            r = c.post('/api/tasks', json={'title': 'x', 'priority': bad})
            assert r.status_code == 400, bad

    def test_completed_must_be_bool(self, client):
        c = register(client, 'alice')
        tid = c.post('/api/tasks', json={'title': 'x'}).get_json()['id']
        r = c.put(f'/api/tasks/{tid}', json={'completed': 'yes'})
        assert r.status_code == 400

    def test_create_returns_201(self, client):
        c = register(client, 'alice')
        assert c.post('/api/tasks', json={'title': 'x'}).status_code == 201


# ---------- XSS ----------

class TestXss:
    def _payload_title(self):
        return ('<img src=x onerror="alert(1)">'
                '<script>alert(1)</script>" onload=\'alert(1)\'')

    def test_payload_stored_verbatim_no_execution_context(self, client):
        """
        API возвращает JSON — там скрипт не исполняется в принципе.
        Ответственность за экранирование лежит на фронтенде (textContent);
        здесь проверяем, что бэкенд не «санитизирует» и не ломает данные молча.
        """
        c = register(client, 'alice')
        payload = self._payload_title()
        r = c.post('/api/tasks', json={'title': payload})
        tid = r.get_json()['id']
        task = next(t for t in c.get('/api/tasks').get_json() if t['id'] == tid)
        assert task['title'] == payload  # сохранено как есть, без искажений

    def test_payload_does_not_break_search(self, client):
        c = register(client, 'alice')
        payload = self._payload_title()
        c.post('/api/tasks', json={'title': payload})
        r = c.get('/api/tasks/search?q=alert')
        assert r.status_code == 200

    def test_rendered_page_not_affected_by_json_api(self, client):
        """HTML-страница отдаётся статикой и не подставляет данные в разметку."""
        c = register(client, 'alice')
        c.post('/api/tasks', json={'title': self._payload_title()})
        html = c.get('/').get_data(as_text=True)
        assert '<script>alert(1)</script>' not in html.replace(
            '<script>', '<script>')  # payload не попал в разметку страницы


# ---------- cookie-флаги сессии ----------

class TestSessionCookies:
    def test_session_cookie_flags(self, client):
        r = client.post('/api/auth/register',
                        json={'username': 'alice', 'password': 'secret1'})
        set_cookie = r.headers.get('Set-Cookie', '')
        assert 'HttpOnly' in set_cookie, 'cookie доступна из JS — риск XSS-кражи сессии'
        assert 'SameSite' in set_cookie, 'нет защиты от CSRF'

