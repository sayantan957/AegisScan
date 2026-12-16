"""Authentication routes: register, login, logout, and profile management."""

from __future__ import annotations

from urllib.parse import urlparse

from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user

from auth.forms import ChangePasswordForm, LoginForm, RegisterForm
from database import db
from database.models import Scan, User
from rate_limiter import SlidingWindowRateLimiter


auth_bp = Blueprint("auth", __name__)

_AUTH_RATE_LIMITER = SlidingWindowRateLimiter(window_seconds=60.0)


def _is_safe_redirect_url(target: str | None) -> bool:
    """Prevent open redirect vulnerabilities on login `next` parameter."""
    if not target:
        return False
    ref_url = urlparse(request.host_url)
    test_url = urlparse(target)
    return (
        not test_url.scheme and not test_url.netloc and target.startswith("/") and not target.startswith("//")
    ) or (test_url.scheme in ("http", "https") and test_url.netloc == ref_url.netloc)


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Register a new analyst account with duplicate email/username checks."""
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    form = RegisterForm()
    if form.validate_on_submit():
        limit = current_app.config.get("AUTH_RATE_LIMIT_PER_MINUTE", 20)
        if not _AUTH_RATE_LIMITER.allow(request.remote_addr or "unknown", limit):
            flash("Too many authentication attempts. Please wait a minute.", "danger")
            return render_template("register.html", form=form), 429

        email_norm = form.email.data.strip().lower()
        username_norm = form.username.data.strip()

        if User.query.filter_by(email=email_norm).first():
            flash("An account with this email address already exists.", "danger")
            return render_template("register.html", form=form), 409

        if User.query.filter_by(username=username_norm).first():
            flash("This username is already taken. Please choose another.", "danger")
            return render_template("register.html", form=form), 409

        user = User(username=username_norm, email=email_norm)
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()

        flash("Registration successful. Please sign in with your credentials.", "success")
        return redirect(url_for("auth.login"))

    return render_template("register.html", form=form)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate an existing user and start a secure session."""
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    form = LoginForm()
    if form.validate_on_submit():
        limit = current_app.config.get("AUTH_RATE_LIMIT_PER_MINUTE", 20)
        if not _AUTH_RATE_LIMITER.allow(request.remote_addr or "unknown", limit):
            flash("Too many login attempts. Please wait a minute and try again.", "danger")
            return render_template("login.html", form=form), 429

        email_norm = form.email.data.strip().lower()
        user = User.query.filter_by(email=email_norm).first()

        if user is None or not user.check_password(form.password.data):
            flash("Invalid email address or password.", "danger")
            return render_template("login.html", form=form), 401

        login_user(user, remember=False)
        flash(f"Welcome back, {user.username}.", "success")

        next_page = request.args.get("next")
        if next_page and _is_safe_redirect_url(next_page):
            return redirect(next_page)
        return redirect(url_for("dashboard"))

    return render_template("login.html", form=form)


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """Terminate the current authenticated user session."""
    logout_user()
    flash("You have been signed out securely.", "info")
    return redirect(url_for("index"))


@auth_bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    """Display user profile metrics and allow secure password update."""
    form = ChangePasswordForm()
    if form.validate_on_submit():
        if not current_user.check_password(form.current_password.data):
            flash("Current password is incorrect.", "danger")
            return redirect(url_for("auth.profile"))

        current_user.set_password(form.new_password.data)
        db.session.commit()
        flash("Password updated successfully.", "success")
        return redirect(url_for("auth.profile"))

    user_scans = Scan.query.filter_by(user_id=current_user.id).all()
    total_scans = len(user_scans)
    total_vulns = sum(s.total_vulnerabilities for s in user_scans)
    return render_template(
        "profile.html",
        form=form,
        total_scans=total_scans,
        total_vulns=total_vulns,
    )
