from __future__ import annotations

from datetime import date, datetime
import hashlib
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import secrets
import sqlite3
from urllib.parse import parse_qs, urlparse

DB_PATH = "finance.db"
SESSIONS: dict[str, int] = {}


def db_connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    with db_connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                account_type TEXT NOT NULL CHECK(account_type IN ('bank','cash')),
                balance REAL NOT NULL DEFAULT 0,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS debts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                debt_type TEXT NOT NULL CHECK(debt_type IN ('personal_loan','credit_card')),
                initial_amount REAL NOT NULL,
                pending_balance REAL NOT NULL,
                interest_rate REAL,
                start_date TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS movements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                account_id INTEGER NOT NULL,
                movement_type TEXT NOT NULL CHECK(movement_type IN ('income','expense')),
                category TEXT NOT NULL,
                description TEXT NOT NULL,
                amount REAL NOT NULL,
                movement_date TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY(account_id) REFERENCES accounts(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS debt_payments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                debt_id INTEGER NOT NULL,
                account_id INTEGER NOT NULL,
                payment_date TEXT NOT NULL,
                amount REAL NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(debt_id) REFERENCES debts(id) ON DELETE CASCADE,
                FOREIGN KEY(account_id) REFERENCES accounts(id) ON DELETE CASCADE
            );
            """
        )


def hash_password(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def parse_body(handler: BaseHTTPRequestHandler) -> dict[str, str]:
    length = int(handler.headers.get("Content-Length", 0))
    payload = handler.rfile.read(length).decode("utf-8")
    data = parse_qs(payload)
    return {k: v[0] for k, v in data.items()}


def money(value: float) -> str:
    return f"{value:,.2f}"


def html_page(title: str, body: str, user: str | None = None) -> str:
    nav = '<a href="/">Dashboard</a> | <a href="/logout">Salir</a>' if user else ""
    return f"""
<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{title}</title>
  <style>
    body {{ font-family: Arial,sans-serif; background:#f3f4f6; margin:0; color:#111827; }}
    header {{ background:#111827; color:white; padding:1rem 2rem; display:flex; justify-content:space-between; }}
    a {{ color:#2563eb; }}
    main {{ padding:1rem 2rem 3rem; }}
    .card {{ background:white; border-radius:10px; padding:1rem; margin-bottom:1rem; box-shadow:0 2px 8px rgba(0,0,0,.08); }}
    .grid {{ display:grid; gap:1rem; grid-template-columns: repeat(auto-fit, minmax(300px,1fr)); }}
    form {{ display:grid; gap:.5rem; margin-top:.6rem; }}
    input, select, button {{ padding:.5rem; border-radius:6px; border:1px solid #d1d5db; }}
    button {{ background:#2563eb; color:white; border:none; cursor:pointer; }}
    table {{ width:100%; border-collapse:collapse; }}
    th,td {{ border-bottom:1px solid #e5e7eb; text-align:left; padding:.4rem; vertical-align:top; }}
    .inline {{ display:flex; gap:.4rem; flex-wrap:wrap; }}
    .danger {{ background:#dc2626; }}
    .stats p {{ margin:.2rem 0; font-size:1.2rem; }}
  </style>
</head>
<body>
  <header><strong>Control financiero personal</strong><nav>{nav}</nav></header>
  <main>{body}</main>
</body>
</html>
"""


class App(BaseHTTPRequestHandler):
    def send_html(self, html: str, code: int = 200, set_cookie: str | None = None) -> None:
        self.send_response(code)
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(html.encode("utf-8"))

    def redirect(self, to: str, set_cookie: str | None = None) -> None:
        self.send_response(303)
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.send_header("Location", to)
        self.end_headers()

    def session_user(self) -> sqlite3.Row | None:
        c = cookies.SimpleCookie(self.headers.get("Cookie"))
        token = c.get("session")
        if not token:
            return None
        user_id = SESSIONS.get(token.value)
        if not user_id:
            return None
        with db_connect() as conn:
            return conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()

    def require_user(self) -> sqlite3.Row | None:
        user = self.session_user()
        if not user:
            self.redirect("/login")
            return None
        return user

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/login":
            form = """
            <section class='card' style='max-width:420px;margin:auto'>
              <h2>Iniciar sesión</h2>
              <form method='post' action='/login'>
                <input name='username' placeholder='Usuario' required />
                <input name='password' placeholder='Contraseña' type='password' required />
                <button type='submit'>Entrar</button>
              </form>
              <p><a href='/register'>Crear cuenta</a></p>
            </section>
            """
            self.send_html(html_page("Login", form))
            return

        if path == "/register":
            form = """
            <section class='card' style='max-width:420px;margin:auto'>
              <h2>Registro</h2>
              <form method='post' action='/register'>
                <input name='username' placeholder='Usuario' required />
                <input name='password' placeholder='Contraseña' type='password' required />
                <button type='submit'>Crear cuenta</button>
              </form>
              <p><a href='/login'>Iniciar sesión</a></p>
            </section>
            """
            self.send_html(html_page("Registro", form))
            return

        if path == "/logout":
            c = cookies.SimpleCookie(self.headers.get("Cookie"))
            token = c.get("session")
            if token and token.value in SESSIONS:
                del SESSIONS[token.value]
            self.redirect("/login", "session=deleted; Path=/; Max-Age=0")
            return

        if path == "/":
            user = self.require_user()
            if not user:
                return
            q = parse_qs(parsed.query)
            from_date = q.get("from_date", [""])[0]
            to_date = q.get("to_date", [""])[0]
            category = q.get("category", [""])[0]

            with db_connect() as conn:
                accounts = conn.execute("SELECT * FROM accounts WHERE user_id=? ORDER BY name", (user["id"],)).fetchall()
                debts = conn.execute("SELECT * FROM debts WHERE user_id=? ORDER BY name", (user["id"],)).fetchall()

                movement_sql = "SELECT m.*, a.name account_name FROM movements m JOIN accounts a ON a.id=m.account_id WHERE m.user_id=?"
                params: list = [user["id"]]
                if from_date:
                    movement_sql += " AND m.movement_date >= ?"
                    params.append(from_date)
                if to_date:
                    movement_sql += " AND m.movement_date <= ?"
                    params.append(to_date)
                if category:
                    movement_sql += " AND m.category LIKE ?"
                    params.append(f"%{category}%")
                movement_sql += " ORDER BY m.movement_date DESC, m.id DESC"
                movements = conn.execute(movement_sql, params).fetchall()

                debt_payments = conn.execute(
                    """
                    SELECT dp.*, d.name debt_name, a.name account_name
                    FROM debt_payments dp
                    JOIN debts d ON d.id = dp.debt_id
                    JOIN accounts a ON a.id = dp.account_id
                    WHERE d.user_id=?
                    ORDER BY dp.payment_date DESC, dp.id DESC
                    """,
                    (user["id"],),
                ).fetchall()

                month = datetime.utcnow().strftime("%Y-%m")
                month_rows = conn.execute(
                    "SELECT movement_type, COALESCE(SUM(amount),0) total FROM movements WHERE user_id=? AND substr(movement_date,1,7)=? GROUP BY movement_type",
                    (user["id"], month),
                ).fetchall()

            month_map = {r["movement_type"]: r["total"] for r in month_rows}
            total_available = sum(a["balance"] for a in accounts)
            total_debts = sum(d["pending_balance"] for d in debts)

            account_opts = "".join([f"<option value='{a['id']}'>{a['name']}</option>" for a in accounts])
            debt_opts = "".join([f"<option value='{d['id']}'>{d['name']}</option>" for d in debts])
            cards_opts = "".join([f"<option value='{d['id']}'>{d['name']}</option>" for d in debts if d["debt_type"] == "credit_card"])

            movement_rows = "".join(
                [
                    f"""
                    <tr>
                      <td>{m['movement_date']}</td><td>{'Ingreso' if m['movement_type']=='income' else 'Gasto'}</td><td>{m['category']}</td>
                      <td>{m['description']}</td><td>{m['account_name']}</td><td>${money(m['amount'])}</td>
                      <td>
                        <details><summary>Editar</summary>
                          <form method='post' action='/movements/{m['id']}/edit'>
                            <select name='movement_type'>
                              <option value='income' {'selected' if m['movement_type']=='income' else ''}>Ingreso</option>
                              <option value='expense' {'selected' if m['movement_type']=='expense' else ''}>Gasto</option>
                            </select>
                            <select name='account_id'>{''.join([f"<option value='{a['id']}' {'selected' if a['id']==m['account_id'] else ''}>{a['name']}</option>" for a in accounts])}</select>
                            <input name='category' value='{m['category']}' required />
                            <input name='description' value='{m['description']}' required />
                            <input type='number' step='0.01' name='amount' value='{m['amount']}' required />
                            <input type='date' name='movement_date' value='{m['movement_date']}' required />
                            <button>Guardar</button>
                          </form>
                        </details>
                        <form method='post' action='/movements/{m['id']}/delete'><button class='danger'>Eliminar</button></form>
                      </td>
                    </tr>
                    """
                    for m in movements
                ]
            )
            if not movement_rows:
                movement_rows = "<tr><td colspan='7'>Sin movimientos.</td></tr>"

            debt_payments_rows = "".join(
                [f"<tr><td>{p['payment_date']}</td><td>{p['debt_name']}</td><td>{p['account_name']}</td><td>${money(p['amount'])}</td></tr>" for p in debt_payments]
            )
            if not debt_payments_rows:
                debt_payments_rows = "<tr><td colspan='4'>Sin pagos registrados.</td></tr>"

            body = f"""
            <section class='grid stats'>
              <article class='card'><h3>Total disponible</h3><p>${money(total_available)}</p></article>
              <article class='card'><h3>Total de deudas</h3><p>${money(total_debts)}</p></article>
              <article class='card'><h3>Balance neto</h3><p>${money(total_available - total_debts)}</p></article>
            </section>

            <section class='grid'>
              <article class='card'>
                <h3>Cuentas</h3>
                <ul>{''.join([f"<li>{a['name']} ({'Banco' if a['account_type']=='bank' else 'Efectivo'}): <strong>${money(a['balance'])}</strong></li>" for a in accounts]) or '<li>Sin cuentas</li>'}</ul>
                <form method='post' action='/accounts'>
                  <input name='name' placeholder='Nombre cuenta' required />
                  <select name='account_type'><option value='bank'>Bancaria</option><option value='cash'>Efectivo</option></select>
                  <input type='number' step='0.01' name='initial_balance' placeholder='Saldo inicial' value='0' required />
                  <button>Crear cuenta</button>
                </form>
              </article>

              <article class='card'>
                <h3>Deudas</h3>
                <ul>{''.join([f"<li>{d['name']} ({'Tarjeta' if d['debt_type']=='credit_card' else 'Préstamo'}): <strong>${money(d['pending_balance'])}</strong></li>" for d in debts]) or '<li>Sin deudas</li>'}</ul>
                <form method='post' action='/debts'>
                  <input name='name' placeholder='Nombre deuda' required />
                  <select name='debt_type'><option value='personal_loan'>Préstamo personal</option><option value='credit_card'>Tarjeta de crédito</option></select>
                  <input type='number' step='0.01' name='initial_amount' placeholder='Monto inicial' required />
                  <input type='number' step='0.01' name='interest_rate' placeholder='Interés % (opcional)' />
                  <input type='date' name='start_date' required />
                  <button>Crear deuda</button>
                </form>
              </article>
            </section>

            <section class='grid'>
              <article class='card'>
                <h3>Ingreso / Gasto</h3>
                <form method='post' action='/movements'>
                  <select name='movement_type'><option value='income'>Ingreso</option><option value='expense'>Gasto</option></select>
                  <select name='account_id'>{account_opts}</select>
                  <input name='category' placeholder='Categoría' required />
                  <input name='description' placeholder='Descripción' required />
                  <input type='number' step='0.01' name='amount' placeholder='Monto' required />
                  <input type='date' name='movement_date' required />
                  <button>Guardar movimiento</button>
                </form>
              </article>

              <article class='card'>
                <h3>Pago a deuda</h3>
                <form method='post' action='/debt-payments'>
                  <select name='debt_id'>{debt_opts}</select>
                  <select name='account_id'>{account_opts}</select>
                  <input type='number' step='0.01' name='amount' placeholder='Monto pago' required />
                  <input type='date' name='payment_date' required />
                  <button>Registrar pago</button>
                </form>
                <h3>Compra con tarjeta</h3>
                <form method='post' action='/credit-card-purchases'>
                  <select name='debt_id'>{cards_opts}</select>
                  <input type='number' step='0.01' name='amount' placeholder='Monto compra' required />
                  <button>Registrar compra</button>
                </form>
              </article>
            </section>

            <section class='card'>
              <h3>Resumen mensual</h3>
              <p>Ingresos del mes: <strong>${money(month_map.get('income',0))}</strong></p>
              <p>Gastos del mes: <strong>${money(month_map.get('expense',0))}</strong></p>
            </section>

            <section class='card'>
              <h3>Historial de movimientos</h3>
              <form method='get' action='/' class='inline'>
                <input type='date' name='from_date' value='{from_date}' />
                <input type='date' name='to_date' value='{to_date}' />
                <input name='category' placeholder='Categoría' value='{category}' />
                <button>Filtrar</button>
              </form>
              <table><thead><tr><th>Fecha</th><th>Tipo</th><th>Categoría</th><th>Descripción</th><th>Cuenta</th><th>Monto</th><th>Acciones</th></tr></thead><tbody>{movement_rows}</tbody></table>
            </section>

            <section class='card'>
              <h3>Historial de pagos</h3>
              <table><thead><tr><th>Fecha</th><th>Deuda</th><th>Cuenta</th><th>Monto</th></tr></thead><tbody>{debt_payments_rows}</tbody></table>
            </section>
            """
            self.send_html(html_page("Dashboard", body, user=user["username"]))
            return

        self.send_html(html_page("404", "<section class='card'><h2>No encontrado</h2></section>"), 404)

    def do_POST(self) -> None:
        path = urlparse(self.path).path

        if path == "/register":
            data = parse_body(self)
            username = data.get("username", "").strip()
            password = data.get("password", "")
            if not username or not password:
                self.redirect("/register")
                return
            with db_connect() as conn:
                try:
                    conn.execute(
                        "INSERT INTO users(username, password_hash) VALUES(?, ?)",
                        (username, hash_password(password)),
                    )
                    conn.commit()
                except sqlite3.IntegrityError:
                    pass
            self.redirect("/login")
            return

        if path == "/login":
            data = parse_body(self)
            with db_connect() as conn:
                user = conn.execute(
                    "SELECT * FROM users WHERE username=? AND password_hash=?",
                    (data.get("username", ""), hash_password(data.get("password", ""))),
                ).fetchone()
            if not user:
                self.redirect("/login")
                return
            token = secrets.token_hex(24)
            SESSIONS[token] = user["id"]
            self.redirect("/", f"session={token}; Path=/; HttpOnly")
            return

        user = self.session_user()
        if not user:
            self.redirect("/login")
            return

        data = parse_body(self)
        with db_connect() as conn:
            if path == "/accounts":
                conn.execute(
                    "INSERT INTO accounts(user_id,name,account_type,balance) VALUES(?,?,?,?)",
                    (user["id"], data.get("name", ""), data.get("account_type", "cash"), float(data.get("initial_balance", "0") or 0)),
                )
                conn.commit()
                self.redirect("/")
                return

            if path == "/debts":
                interest = data.get("interest_rate")
                conn.execute(
                    "INSERT INTO debts(user_id,name,debt_type,initial_amount,pending_balance,interest_rate,start_date) VALUES(?,?,?,?,?,?,?)",
                    (
                        user["id"],
                        data.get("name", ""),
                        data.get("debt_type", "personal_loan"),
                        float(data.get("initial_amount", "0") or 0),
                        float(data.get("initial_amount", "0") or 0),
                        float(interest) if interest else None,
                        data.get("start_date") or str(date.today()),
                    ),
                )
                conn.commit()
                self.redirect("/")
                return

            if path == "/movements":
                amount = float(data.get("amount", "0") or 0)
                mtype = data.get("movement_type", "expense")
                sign = 1 if mtype == "income" else -1
                conn.execute(
                    "INSERT INTO movements(user_id,account_id,movement_type,category,description,amount,movement_date,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    (
                        user["id"],
                        int(data.get("account_id", "0") or 0),
                        mtype,
                        data.get("category", ""),
                        data.get("description", ""),
                        amount,
                        data.get("movement_date") or str(date.today()),
                        datetime.utcnow().isoformat(),
                    ),
                )
                conn.execute("UPDATE accounts SET balance=balance+? WHERE id=? AND user_id=?", (sign * amount, int(data.get("account_id", "0") or 0), user["id"]))
                conn.commit()
                self.redirect("/")
                return

            if path.startswith("/movements/") and path.endswith("/edit"):
                movement_id = int(path.split("/")[2])
                old = conn.execute("SELECT * FROM movements WHERE id=? AND user_id=?", (movement_id, user["id"])).fetchone()
                if old:
                    old_sign = 1 if old["movement_type"] == "income" else -1
                    conn.execute("UPDATE accounts SET balance=balance-? WHERE id=?", (old_sign * old["amount"], old["account_id"]))
                    new_amount = float(data.get("amount", "0") or 0)
                    new_type = data.get("movement_type", "expense")
                    new_sign = 1 if new_type == "income" else -1
                    conn.execute(
                        "UPDATE movements SET account_id=?, movement_type=?, category=?, description=?, amount=?, movement_date=? WHERE id=? AND user_id=?",
                        (
                            int(data.get("account_id", "0") or 0),
                            new_type,
                            data.get("category", ""),
                            data.get("description", ""),
                            new_amount,
                            data.get("movement_date") or str(date.today()),
                            movement_id,
                            user["id"],
                        ),
                    )
                    conn.execute("UPDATE accounts SET balance=balance+? WHERE id=?", (new_sign * new_amount, int(data.get("account_id", "0") or 0)))
                    conn.commit()
                self.redirect("/")
                return

            if path.startswith("/movements/") and path.endswith("/delete"):
                movement_id = int(path.split("/")[2])
                old = conn.execute("SELECT * FROM movements WHERE id=? AND user_id=?", (movement_id, user["id"])).fetchone()
                if old:
                    old_sign = 1 if old["movement_type"] == "income" else -1
                    conn.execute("UPDATE accounts SET balance=balance-? WHERE id=?", (old_sign * old["amount"], old["account_id"]))
                    conn.execute("DELETE FROM movements WHERE id=? AND user_id=?", (movement_id, user["id"]))
                    conn.commit()
                self.redirect("/")
                return

            if path == "/debt-payments":
                amount = float(data.get("amount", "0") or 0)
                debt_id = int(data.get("debt_id", "0") or 0)
                account_id = int(data.get("account_id", "0") or 0)
                conn.execute(
                    "INSERT INTO debt_payments(debt_id,account_id,payment_date,amount,created_at) VALUES(?,?,?,?,?)",
                    (debt_id, account_id, data.get("payment_date") or str(date.today()), amount, datetime.utcnow().isoformat()),
                )
                conn.execute("UPDATE accounts SET balance=balance-? WHERE id=? AND user_id=?", (amount, account_id, user["id"]))
                conn.execute("UPDATE debts SET pending_balance=MAX(0,pending_balance-?) WHERE id=? AND user_id=?", (amount, debt_id, user["id"]))
                conn.commit()
                self.redirect("/")
                return

            if path == "/credit-card-purchases":
                amount = float(data.get("amount", "0") or 0)
                debt_id = int(data.get("debt_id", "0") or 0)
                conn.execute(
                    "UPDATE debts SET pending_balance=pending_balance+? WHERE id=? AND user_id=? AND debt_type='credit_card'",
                    (amount, debt_id, user["id"]),
                )
                conn.commit()
                self.redirect("/")
                return

        self.redirect("/")


def run() -> None:
    init_db()
    server = ThreadingHTTPServer(("0.0.0.0", 8000), App)
    print("Servidor listo en http://0.0.0.0:8000")
    server.serve_forever()


if __name__ == "__main__":
    run()
