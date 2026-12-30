import re

from flask import Blueprint, abort, g, redirect, render_template, request, session as cookie, url_for
from sqlalchemy import select

from .. import config
from ..db import session
from ..models import User
from ..security import audit, authenticate, ph
from ..services import public_counts
from . import text

bp = Blueprint("auth", __name__)


def _sign_in(user, keep):
    cookie.clear()
    cookie["uid"] = user.id
    cookie.permanent = keep
    audit("login", "Successful login", user_id=user.id)
    session().commit()
    return redirect(url_for("dashboard.home"))


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("dashboard.home"))
    error = None
    if request.method == "POST":
        user = authenticate(text("username").lower(), request.form.get("password", ""))
        if user:
            return _sign_in(user, bool(request.form.get("keep")))
        error = "Authentication failed. Check your user ID and password, or try again in a few minutes."
    return render_template("login.html", error=error, counts=public_counts(), demo=config.DEMO_MODE)


@bp.post("/demo")
def demo():
    if not config.DEMO_MODE:
        abort(404)
    user = session().scalar(select(User).where(User.username == "demo"))
    if not user:
        abort(404, "Run seed_demo.py first.")
    return _sign_in(user, False)


@bp.post("/logout")
def logout():
    if g.user:
        audit("logout", "User logged out")
        session().commit()
    cookie.clear()
    return redirect(url_for("auth.login"))


@bp.route("/signup", methods=["GET", "POST"])
def signup():
    """Public sign-up. It only ever creates a Student account, linked to no student record."""
    if g.user:
        return redirect(url_for("dashboard.home"))
    error, form = None, {}
    if request.method == "POST":
        form = {name: text(name) for name in ("full_name", "username", "email")}
        username, name = form["username"].lower(), form["full_name"]
        password = request.form.get("password", "").strip()  # sign-in trims spaces, so match it
        db = session()
        if not 3 <= len(name) <= 160 or len(form["email"]) > 180:
            error = "Enter your full name."
        elif not re.fullmatch(r"[a-z0-9._-]{3,30}", username):
            error = "User ID: 3 to 30 letters or numbers, without spaces. Dot, dash and underscore are allowed."
        elif len(password) < 12:
            error = "Password must be at least 12 characters."
        elif password != request.form.get("confirm", "").strip():
            error = "The two passwords do not match."
        elif db.scalar(select(User).where(User.username == username)):
            error = "That user ID is already taken."
        else:
            user = User(username=username, full_name=name, email=form["email"], role="student",
                        department="", password_hash=ph.hash(password), active=True)
            db.add(user)
            db.flush()
            audit("signup", f"Self sign-up: {username}", user_id=user.id)
            return _sign_in(user, False)
    return render_template("signup.html", error=error, form=form, counts=public_counts())
