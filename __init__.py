import os
import re
import secrets
from datetime import date, datetime, timedelta

import click
from flask import Flask, g, render_template, request, session
from werkzeug.security import generate_password_hash

from . import db as dbm
from . import security
from .services.common import ValidationError, audit, fmt_fee, username_problem, EMAIL_RE


def _persisted_secret(app):
    path = os.path.join(app.instance_path, "secret_key")
    if not os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_hex(32))
    with open(path) as fh:
        return fh.read().strip()


def create_app(config=None):
    app = Flask(__name__, instance_relative_config=True)
    os.makedirs(app.instance_path, exist_ok=True)
    app.config.update(
        DATABASE=os.path.join(app.instance_path, "aee.sqlite3"),
        UPLOAD_DIR=os.path.join(app.instance_path, "uploads"),
        MAX_CONTENT_LENGTH=8 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("AEE_SECURE_COOKIES", "0") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(days=14),
        RATELIMIT_ENABLED=True,
    )
    if config:
        app.config.update(config)
    app.config["SECRET_KEY"] = app.config.get("SECRET_KEY") or os.environ.get("AEE_SECRET_KEY") or _persisted_secret(app)
    os.makedirs(app.config["UPLOAD_DIR"], exist_ok=True)
    dbm.migrate(app.config["DATABASE"])
    app.teardown_appcontext(dbm.close_db)

    from .blueprints import admin, auth, public, social
    for bp in (public.bp, auth.bp, social.bp, admin.bp):
        app.register_blueprint(bp)

    @app.before_request
    def load_user():
        g.user = None
        uid = session.get("uid")
        if uid:
            u = dbm.get_db().execute("SELECT * FROM users WHERE id = ? AND is_active = 1 AND role != 'official'", (uid,)).fetchone()
            if u is None:
                session.clear()
            else:
                g.user = u
        security.check_csrf()

    app.after_request(security.apply_headers)

    @app.context_processor
    def inject():
        return dict(csrf_token=security.csrf_token, current_user=g.get("user"), year=date.today().year)

    @app.template_filter("datefmt")
    def datefmt(v):
        try:
            return datetime.strptime(v[:10], "%Y-%m-%d").strftime("%d %b %Y")
        except (TypeError, ValueError):
            return v or ""

    @app.template_filter("dt")
    def dtfmt(v):
        try:
            return datetime.strptime(v[:19], "%Y-%m-%d %H:%M:%S").strftime("%d %b %Y, %H:%M UTC")
        except (TypeError, ValueError):
            return v or ""

    app.add_template_filter(fmt_fee, "fee")

    for code, title in ((400, "Bad request"), (403, "Not allowed"), (404, "Page not found"), (413, "File too large"), (429, "Too many attempts")):
        def handler(e, code=code, title=title):
            msg = getattr(e, "description", "") if code in (400, 429) else ""
            if code == 413:
                msg = "The upload is too large."
            return render_template("error.html", code=code, title=title, message=msg), code
        app.register_error_handler(code, handler)

    @app.cli.command("create-admin")
    @click.option("--username", prompt=True)
    @click.option("--email", prompt=True)
    @click.password_option()
    def create_admin(username, email, password):
        """Create THE administrator account (only one can exist)."""
        if not re.fullmatch(r"[A-Za-z0-9_]{3,20}", username):
            raise click.ClickException("Username must be 3-20 letters, numbers or underscores.")
        if username.lower().startswith("aeesport"):
            raise click.ClickException("This username is reserved.")
        if not EMAIL_RE.match(email):
            raise click.ClickException("Invalid email address.")
        if len(password) < 10:
            raise click.ClickException("Admin password must be at least 10 characters.")
        db = dbm.connect(app.config["DATABASE"])
        try:
            if db.execute("SELECT 1 FROM users WHERE role = 'admin'").fetchone():
                raise click.ClickException("An administrator already exists.")
            with db:
                cur = db.execute("INSERT INTO users (username, email, password_hash, role) VALUES (?,?,?,'admin')",
                                 (username, email, generate_password_hash(password)))
                audit(db, cur.lastrowid, "create", "admin", cur.lastrowid, "administrator created via CLI")
        finally:
            db.close()
        click.echo("Administrator created.")

    return app
