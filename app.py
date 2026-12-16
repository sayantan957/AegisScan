"""Main Flask application factory and routes for AegisScan."""

from __future__ import annotations

import json
import os
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

from flask import (
    Flask,
    Response,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import LoginManager, current_user, login_required
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import text
from werkzeug.middleware.proxy_fix import ProxyFix

from auth.routes import auth_bp
from config import (
    Config,
    INSTANCE_DIR,
    TestingConfig,
    get_config_from_env,
    load_or_create_dev_secret,
)
from database import db
from database.models import Scan, User, Vulnerability
from demo_lab.manager import DemoLabManager
from mitigation.recommendations import get_mitigation_guidance
from rate_limiter import SlidingWindowRateLimiter
from reports.pdf_generator import generate_scan_pdf_bytes
from scanner.engine import DEFAULT_MODULES, run_scan_sync
from scanner.forms import NewScanForm
from scanner.target_validator import (
    TargetValidationError,
    is_local_loopback_hostname,
    validate_target_url,
)


csrf = CSRFProtect()
login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.login_message_category = "warning"

_SCAN_RATE_LIMITER = SlidingWindowRateLimiter(window_seconds=60.0)


def _normalize_submitted_target_url(raw_url: str) -> str:
    """Normalize bare domain/localhost inputs while preserving explicit schemes."""
    candidate = raw_url.strip()
    if "://" in candidate:
        return candidate
    lower = candidate.lower()
    if lower.startswith(("file:", "ftp:", "javascript:", "data:", "mailto:", "gopher:")):
        return candidate
    host_part = candidate.split("/", 1)[0].split("?", 1)[0].lower()
    host_only = host_part.split(":", 1)[0]
    if host_part.startswith(("127.", "localhost", "[::1]", "::1")) or is_local_loopback_hostname(host_only):
        return f"http://{candidate}"
    return f"https://{candidate}"


def _check_scan_rate_limit(user_id: int, limit: int) -> bool:
    """Return True if user is within scan rate limits, False if throttled."""
    return _SCAN_RATE_LIMITER.allow(user_id, limit)


def _launch_background_scan(
    app: Flask,
    scan_id: int,
    modules: list[str],
    max_depth: int,
    max_pages: int,
    auth_config: dict | None = None,
) -> None:
    """Run scan asynchronously inside Flask application context using bounded workers."""

    def _worker():
        with app.app_context():
            run_scan_sync(
                scan_id=scan_id,
                selected_modules=modules,
                max_depth=max_depth,
                max_pages=max_pages,
                auth_config=auth_config,
            )

    executor: ThreadPoolExecutor | None = app.extensions.get("scan_executor")
    if executor is None:
        executor = ThreadPoolExecutor(
            max_workers=max(1, int(app.config.get("SCAN_WORKERS", 4))),
            thread_name_prefix="aegis-scan",
        )
        app.extensions["scan_executor"] = executor
    executor.submit(_worker)


def create_app(config_object=Config) -> Flask:
    """Create and configure the AegisScan Flask application."""
    os.makedirs(INSTANCE_DIR, exist_ok=True)
    os.makedirs(os.path.join(INSTANCE_DIR, "reports"), exist_ok=True)

    app = Flask(__name__)
    app.config.from_object(config_object)

    raw_secret = app.config.get("SECRET_KEY") or os.environ.get("AEGIS_SECRET_KEY", "")
    if app.config.get("ENV_NAME") == "production":
        if not raw_secret or len(str(raw_secret)) < 16 or str(raw_secret) == TestingConfig.SECRET_KEY:
            raise RuntimeError(
                "AEGIS_SECRET_KEY environment variable (>= 16 chars) is required in production."
            )
        app.config["SECRET_KEY"] = raw_secret
    elif not raw_secret:
        app.config["SECRET_KEY"] = load_or_create_dev_secret(INSTANCE_DIR)

    proxy_hops = int(app.config.get("TRUST_PROXY_COUNT", 0) or 0)
    if proxy_hops > 0:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=proxy_hops, x_proto=proxy_hops, x_host=proxy_hops)

    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)

    app.register_blueprint(auth_bp)

    app.extensions["demo_lab_manager"] = DemoLabManager(
        vulnerable_port=app.config.get("DEMO_VULNERABLE_PORT", 5001),
        secure_port=app.config.get("DEMO_SECURE_PORT", 5002),
    )
    app.extensions["scan_executor"] = ThreadPoolExecutor(
        max_workers=max(1, int(app.config.get("SCAN_WORKERS", 4))),
        thread_name_prefix="aegis-scan",
    )

    @app.context_processor
    def inject_app_globals():
        css_path = os.path.join(app.static_folder or "", "css", "style.css")
        try:
            ver = int(os.path.getmtime(css_path))
        except OSError:
            ver = 1
        return {
            "asset_version": ver,
            "demo_lab_enabled": bool(app.config.get("DEMO_LAB_ENABLED", True)),
            "allow_localhost_targets": bool(app.config.get("ALLOW_LOCALHOST_TARGETS", True)),
        }

    with app.app_context():
        db.create_all()

    @login_manager.user_loader
    def load_user(user_id: str) -> User | None:
        try:
            return db.session.get(User, int(user_id))
        except (TypeError, ValueError):
            return None

    @app.after_request
    def apply_app_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        if app.config.get("HSTS_ENABLED") or request.is_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
            "font-src 'self' https://cdnjs.cloudflare.com https://fonts.gstatic.com data:; "
            "img-src 'self' data:; "
            "frame-ancestors 'none'; base-uri 'self';"
        )
        return response

    @app.errorhandler(403)
    def forbidden_error(error):
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found_error(error):
        return render_template("errors/404.html"), 404

    @app.errorhandler(500)
    def internal_error(error):
        db.session.rollback()
        return render_template("errors/500.html"), 500

    # ------------------------------------------------------------------
    # Public Routes
    # ------------------------------------------------------------------
    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/about")
    def about():
        return render_template("about.html")

    @app.route("/healthz")
    def healthz():
        try:
            db.session.execute(text("SELECT 1"))
            return jsonify({"status": "ok"}), 200
        except Exception:
            return jsonify({"status": "error"}), 503

    # ------------------------------------------------------------------
    # Dashboard & Analytics
    # ------------------------------------------------------------------
    @app.route("/dashboard")
    @login_required
    def dashboard():
        scans = (
            Scan.query.filter_by(user_id=current_user.id)
            .order_by(Scan.started_at.desc())
            .all()
        )
        total_scans = len(scans)
        total_vulns = sum(s.total_vulnerabilities for s in scans)
        critical_total = sum(s.critical_count for s in scans)
        high_total = sum(s.high_count for s in scans)
        medium_total = sum(s.medium_count for s in scans)
        low_total = sum(s.low_count for s in scans)
        info_total = sum(s.info_count for s in scans)
        passed_total = sum(s.checks_passed for s in scans)

        # Category breakdown for Pie Chart
        user_vulns = (
            Vulnerability.query.join(Scan)
            .filter(Scan.user_id == current_user.id)
            .all()
        )
        category_counts: dict[str, int] = defaultdict(int)
        for v in user_vulns:
            short_cat = v.category.split(" - ")[-1] if " - " in v.category else v.category
            category_counts[short_cat] += 1

        # Recent 7 scans chronological for Scan Activity chart
        recent_for_chart = list(reversed(scans[:7]))
        activity_labels = [f"Scan #{s.id}" for s in recent_for_chart]
        activity_vulns = [s.total_vulnerabilities for s in recent_for_chart]
        activity_passed = [s.checks_passed for s in recent_for_chart]

        chart_payload = {
            "severity": {
                "labels": ["Critical", "High", "Medium", "Low", "Informational"],
                "values": [critical_total, high_total, medium_total, low_total, info_total],
            },
            "categories": {
                "labels": list(category_counts.keys()) or ["No Findings Yet"],
                "values": list(category_counts.values()) or [0],
            },
            "activity": {
                "labels": activity_labels or ["No Scans"],
                "vulns": activity_vulns or [0],
                "passed": activity_passed or [0],
            },
        }

        return render_template(
            "dashboard.html",
            total_scans=total_scans,
            total_vulns=total_vulns,
            critical_total=critical_total,
            high_total=high_total,
            medium_total=medium_total,
            low_total=low_total,
            info_total=info_total,
            passed_total=passed_total,
            recent_scans=scans[:6],
            chart_payload=chart_payload,
        )

    # ------------------------------------------------------------------
    # Scanning Workflow
    # ------------------------------------------------------------------
    @app.route("/scan/new", methods=["GET", "POST"])
    @login_required
    def new_scan():
        form = NewScanForm()
        preset_url = request.args.get("target", "").strip()
        if request.method == "GET" and preset_url:
            form.target_url.data = preset_url

        demo_status = app.extensions["demo_lab_manager"].status()
        authorized_targets = app.config.get("AUTHORIZED_LAB_TARGETS", ())

        if form.validate_on_submit():
            limit = app.config.get("SCAN_RATE_LIMIT_PER_MINUTE", 10)
            if not _check_scan_rate_limit(current_user.id, limit):
                flash("Scan rate limit reached. Please wait a minute before starting another scan.", "danger")
                return render_template(
                    "new_scan.html",
                    form=form,
                    demo_status=demo_status,
                    authorized_targets=authorized_targets,
                ), 429

            raw_url = _normalize_submitted_target_url(form.target_url.data)
            try:
                validated = validate_target_url(
                    raw_url,
                    allow_localhost=app.config.get("ALLOW_LOCALHOST_TARGETS", True),
                    allowed_localhost_hosts=app.config.get("ALLOWED_LOCALHOST_HOSTS", ("127.0.0.1", "localhost", "::1")),
                    authorized_lab_targets=authorized_targets,
                    allow_public_targets=app.config.get("ALLOW_PUBLIC_TARGETS", True),
                )
            except TargetValidationError as exc:
                flash(str(exc), "danger")
                return render_template(
                    "new_scan.html",
                    form=form,
                    demo_status=demo_status,
                    authorized_targets=authorized_targets,
                ), 400

            # Auto-start Demo Lab target if user selected a built-in demo port directly
            if app.config.get("DEMO_LAB_ENABLED", True) and not app.config.get("TESTING"):
                demo_mgr: DemoLabManager = app.extensions["demo_lab_manager"]
                if validated.hostname in ("127.0.0.1", "localhost"):
                    try:
                        if validated.port == demo_mgr.vulnerable.port and not demo_mgr.vulnerable.is_running:
                            demo_mgr.vulnerable.start()
                        elif validated.port == demo_mgr.secure.port and not demo_mgr.secure.is_running:
                            demo_mgr.secure.start()
                    except OSError:
                        pass

            auth_cookie = (form.auth_cookie.data or "").strip()
            auth_header = (form.auth_header.data or "").strip()
            raw_login_url = (form.login_url.data or "").strip()
            login_username = (form.login_username.data or "").strip()
            login_password = form.login_password.data or ""

            resolved_login_url = ""
            if raw_login_url:
                if raw_login_url.startswith("/"):
                    from urllib.parse import urljoin
                    raw_login_url = urljoin(validated.normalized_url, raw_login_url)
                else:
                    raw_login_url = _normalize_submitted_target_url(raw_login_url)
                try:
                    login_validated = validate_target_url(
                        raw_login_url,
                        allow_localhost=app.config.get("ALLOW_LOCALHOST_TARGETS", True),
                        allowed_localhost_hosts=app.config.get("ALLOWED_LOCALHOST_HOSTS", ("127.0.0.1", "localhost", "::1")),
                        authorized_lab_targets=authorized_targets,
                        allow_public_targets=app.config.get("ALLOW_PUBLIC_TARGETS", True),
                    )
                    resolved_login_url = login_validated.normalized_url
                except TargetValidationError as exc:
                    flash(f"Invalid Login Form URL: {exc}", "danger")
                    return render_template(
                        "new_scan.html",
                        form=form,
                        demo_status=demo_status,
                        authorized_targets=authorized_targets,
                    ), 400

            auth_config: dict | None = None
            if auth_cookie or auth_header or (login_username and login_password):
                auth_config = {
                    "cookie": auth_cookie,
                    "auth_header": auth_header,
                    "login_url": resolved_login_url or validated.normalized_url,
                    "login_username": login_username,
                    "login_password": login_password,
                }

            selected_modules = form.modules.data or list(DEFAULT_MODULES)
            scan = Scan(
                user_id=current_user.id,
                target_url=validated.normalized_url,
                scan_status="queued",
                progress_percent=5,
                current_stage="Queued for assessment",
                scan_config_json=json.dumps(
                    {
                        "max_depth": form.max_depth.data,
                        "max_pages": form.max_pages.data,
                        "modules": selected_modules,
                        "authorized_confirmed": True,
                        "auth_configured": bool(auth_config),
                    }
                ),
            )
            db.session.add(scan)
            db.session.commit()

            if app.config.get("TESTING") and request.form.get("run_sync") == "1":
                run_scan_sync(
                    scan_id=scan.id,
                    selected_modules=selected_modules,
                    max_depth=form.max_depth.data or 2,
                    max_pages=form.max_pages.data or 30,
                    auth_config=auth_config,
                )
                return redirect(url_for("scan_results", scan_id=scan.id))

            _launch_background_scan(
                app=app,
                scan_id=scan.id,
                modules=selected_modules,
                max_depth=form.max_depth.data or 2,
                max_pages=form.max_pages.data or 30,
                auth_config=auth_config,
            )
            return redirect(url_for("scan_progress", scan_id=scan.id))

        return render_template(
            "new_scan.html",
            form=form,
            demo_status=demo_status,
            authorized_targets=authorized_targets,
        )

    def _get_owned_scan_or_403(scan_id: int) -> Scan:
        scan = db.session.get(Scan, scan_id)
        if scan is None:
            abort(404)
        if scan.user_id != current_user.id:
            abort(403)
        return scan

    @app.route("/scan/<int:scan_id>/progress")
    @login_required
    def scan_progress(scan_id: int):
        scan = _get_owned_scan_or_403(scan_id)
        if scan.scan_status == "completed":
            return redirect(url_for("scan_results", scan_id=scan.id))
        return render_template("scan_progress.html", scan=scan)

    @app.route("/api/scan/<int:scan_id>/status")
    @login_required
    def api_scan_status(scan_id: int):
        scan = _get_owned_scan_or_403(scan_id)
        return jsonify(
            {
                "id": scan.id,
                "status": scan.scan_status,
                "progress": scan.progress_percent,
                "stage": scan.current_stage,
                "pages_crawled": scan.pages_crawled,
                "forms_found": scan.forms_found,
                "total_vulnerabilities": scan.total_vulnerabilities,
                "error_message": scan.error_message,
                "results_url": url_for("scan_results", scan_id=scan.id),
            }
        )

    @app.route("/scan/<int:scan_id>/results")
    @login_required
    def scan_results(scan_id: int):
        scan = _get_owned_scan_or_403(scan_id)
        sev_filter = request.args.get("severity", "").strip()
        vulns_query = Vulnerability.query.filter_by(scan_id=scan.id)
        if sev_filter in Vulnerability.VALID_SEVERITIES:
            vulns_query = vulns_query.filter_by(severity=sev_filter)

        sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
        findings = sorted(vulns_query.all(), key=lambda v: (sev_order.get(v.severity, 9), v.id))

        return render_template(
            "results.html",
            scan=scan,
            findings=findings,
            sev_filter=sev_filter,
        )

    # ------------------------------------------------------------------
    # Vulnerabilities Explorer & Detail Page
    # ------------------------------------------------------------------
    @app.route("/vulnerabilities")
    @login_required
    def vulnerabilities_list():
        sev_filter = request.args.get("severity", "").strip()
        query = Vulnerability.query.join(Scan).filter(Scan.user_id == current_user.id)
        if sev_filter in Vulnerability.VALID_SEVERITIES:
            query = query.filter(Vulnerability.severity == sev_filter)
        vulns = query.order_by(Vulnerability.created_at.desc()).all()
        return render_template("vulnerabilities.html", vulnerabilities=vulns, sev_filter=sev_filter)

    @app.route("/vulnerabilities/<int:vuln_id>")
    @login_required
    def vulnerability_details(vuln_id: int):
        vuln = db.session.get(Vulnerability, vuln_id)
        if vuln is None:
            abort(404)
        if vuln.scan.user_id != current_user.id:
            abort(403)
        guidance = get_mitigation_guidance(vuln.mitigation_key, fallback_name=vuln.vulnerability_name)
        return render_template("vulnerability_details.html", vuln=vuln, guidance=guidance)

    # ------------------------------------------------------------------
    # Scan History & Reports
    # ------------------------------------------------------------------
    @app.route("/history")
    @login_required
    def scan_history():
        scans = (
            Scan.query.filter_by(user_id=current_user.id)
            .order_by(Scan.started_at.desc())
            .all()
        )
        return render_template("history.html", scans=scans)

    @app.route("/scan/<int:scan_id>/delete", methods=["POST"])
    @login_required
    def delete_scan(scan_id: int):
        scan = _get_owned_scan_or_403(scan_id)
        db.session.delete(scan)
        db.session.commit()
        flash(f"Scan #{scan_id} and its associated findings have been deleted.", "info")
        return redirect(url_for("scan_history"))

    @app.route("/reports")
    @login_required
    def reports_center():
        scans = (
            Scan.query.filter_by(user_id=current_user.id, scan_status="completed")
            .order_by(Scan.started_at.desc())
            .all()
        )
        return render_template("reports.html", scans=scans)

    @app.route("/scan/<int:scan_id>/report.pdf")
    @login_required
    def download_scan_pdf(scan_id: int):
        scan = _get_owned_scan_or_403(scan_id)
        pdf_bytes = generate_scan_pdf_bytes(scan, analyst_username=current_user.username)
        filename = f"AegisScan_Report_{scan.id:05d}.pdf"
        return Response(
            pdf_bytes,
            mimetype="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "X-Content-Type-Options": "nosniff",
            },
        )

    # ------------------------------------------------------------------
    # Local Vulnerable & Hardened Demo Lab
    # ------------------------------------------------------------------
    @app.route("/demo-lab")
    @login_required
    def demo_lab():
        if not app.config.get("DEMO_LAB_ENABLED", True):
            flash("Demo Lab is disabled in current environment configuration.", "warning")
            return redirect(url_for("dashboard"))

        manager: DemoLabManager = app.extensions["demo_lab_manager"]
        status = manager.status()

        vuln_url = status["vulnerable"]["url"]
        sec_url = status["secure"]["url"]

        latest_vuln_scan = (
            Scan.query.filter_by(user_id=current_user.id, target_url=vuln_url, scan_status="completed")
            .order_by(Scan.started_at.desc())
            .first()
        )
        latest_sec_scan = (
            Scan.query.filter_by(user_id=current_user.id, target_url=sec_url, scan_status="completed")
            .order_by(Scan.started_at.desc())
            .first()
        )

        return render_template(
            "demo_lab.html",
            demo_status=status,
            latest_vuln_scan=latest_vuln_scan,
            latest_sec_scan=latest_sec_scan,
        )

    @app.route("/demo-lab/action", methods=["POST"])
    @login_required
    def demo_lab_action():
        if not app.config.get("DEMO_LAB_ENABLED", True):
            abort(403)

        manager: DemoLabManager = app.extensions["demo_lab_manager"]
        action = request.form.get("action", "")

        if action == "start":
            try:
                manager.start_both()
                flash("Local Vulnerable (port 5001) and Hardened (port 5002) demo servers started.", "success")
            except OSError as exc:
                flash(f"Could not bind local demo ports (already in use or restricted): {exc}", "warning")
        elif action == "stop":
            manager.stop_both()
            flash("Local Demo Lab servers stopped.", "info")
        elif action in ("scan_vulnerable", "scan_secure"):
            try:
                manager.start_both()
            except OSError as exc:
                flash(f"Could not start local Demo Lab servers: {exc}", "warning")
                return redirect(url_for("demo_lab"))
            target_url = (
                manager.vulnerable.url if action == "scan_vulnerable" else manager.secure.url
            )
            scan = Scan(
                user_id=current_user.id,
                target_url=target_url,
                scan_status="queued",
                progress_percent=5,
                current_stage="Queued for Demo Lab comparison",
                scan_config_json=json.dumps(
                    {
                        "max_depth": 2,
                        "max_pages": 15,
                        "modules": list(DEFAULT_MODULES),
                        "authorized_confirmed": True,
                        "demo_lab": True,
                    }
                ),
            )
            db.session.add(scan)
            db.session.commit()

            _launch_background_scan(
                app=app,
                scan_id=scan.id,
                modules=list(DEFAULT_MODULES),
                max_depth=2,
                max_pages=15,
            )
            return redirect(url_for("scan_progress", scan_id=scan.id))
        else:
            flash("Unknown Demo Lab action.", "warning")

        return redirect(url_for("demo_lab"))

    return app


if __name__ == "__main__":
    aegis_app = create_app(get_config_from_env())
    host = os.environ.get("AEGIS_HOST", "127.0.0.1")
    port = int(os.environ.get("AEGIS_PORT", "5000"))
    aegis_app.run(host=host, port=port, debug=False)
