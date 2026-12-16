"""SQLAlchemy database models for users, scans, and vulnerabilities."""

import json
from datetime import datetime, timezone
from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from database import db


def utcnow() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class User(UserMixin, db.Model):
    """Authenticated user account."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(32), nullable=False, default="Security Analyst")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    scans = db.relationship(
        "Scan",
        backref="user",
        lazy=True,
        cascade="all, delete-orphan",
        order_by="Scan.started_at.desc()",
    )

    def set_password(self, password: str) -> None:
        """Hash and store a plaintext password securely."""
        if not password or len(password) < 8:
            raise ValueError("Password must be at least 8 characters long.")
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        """Verify a candidate password against the stored hash."""
        if not password:
            return False
        return check_password_hash(self.password_hash, password)

    def __repr__(self) -> str:
        return f"<User {self.username}>"


class Scan(db.Model):
    """Security assessment scan record owned by a specific user."""

    __tablename__ = "scans"

    VALID_STATUSES = ("queued", "running", "completed", "failed")

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    target_url = db.Column(db.String(512), nullable=False)
    scan_status = db.Column(db.String(32), nullable=False, default="queued")
    progress_percent = db.Column(db.Integer, nullable=False, default=0)
    current_stage = db.Column(db.String(128), nullable=False, default="Queued")
    pages_crawled = db.Column(db.Integer, nullable=False, default=0)
    forms_found = db.Column(db.Integer, nullable=False, default=0)
    checks_passed = db.Column(db.Integer, nullable=False, default=0)
    passed_checks_json = db.Column(db.Text, nullable=False, default="[]")
    scan_config_json = db.Column(db.Text, nullable=False, default="{}")
    error_message = db.Column(db.Text, nullable=True)
    started_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    completed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    total_vulnerabilities = db.Column(db.Integer, nullable=False, default=0)
    critical_count = db.Column(db.Integer, nullable=False, default=0)
    high_count = db.Column(db.Integer, nullable=False, default=0)
    medium_count = db.Column(db.Integer, nullable=False, default=0)
    low_count = db.Column(db.Integer, nullable=False, default=0)
    info_count = db.Column(db.Integer, nullable=False, default=0)

    vulnerabilities = db.relationship(
        "Vulnerability",
        backref="scan",
        lazy=True,
        cascade="all, delete-orphan",
        order_by="Vulnerability.id.asc()",
    )

    @property
    def passed_checks(self) -> list[dict]:
        """Return parsed list of security checks that passed."""
        try:
            data = json.loads(self.passed_checks_json or "[]")
            return data if isinstance(data, list) else []
        except json.JSONDecodeError:
            return []

    @passed_checks.setter
    def passed_checks(self, items: list[dict]) -> None:
        self.passed_checks_json = json.dumps(items or [])
        self.checks_passed = len(items or [])

    @property
    def scan_config(self) -> dict:
        """Return parsed scan configuration dictionary."""
        try:
            data = json.loads(self.scan_config_json or "{}")
            return data if isinstance(data, dict) else {}
        except json.JSONDecodeError:
            return {}

    @property
    def duration_seconds(self) -> float | None:
        """Compute scan duration in seconds if completed."""
        if not self.started_at or not self.completed_at:
            return None
        start = self.started_at
        end = self.completed_at
        if start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        if end.tzinfo is None:
            end = end.replace(tzinfo=timezone.utc)
        return max(0.0, (end - start).total_seconds())

    @property
    def duration_formatted(self) -> str:
        """Human-readable duration string."""
        dur = self.duration_seconds
        if dur is None:
            return "In progress" if self.scan_status in ("queued", "running") else "N/A"
        if dur < 1:
            return f"{dur * 1000:.0f} ms"
        if dur < 60:
            return f"{dur:.2f} s"
        minutes = int(dur // 60)
        seconds = dur % 60
        return f"{minutes}m {seconds:.1f}s"

    def recalculate_counts(self) -> None:
        """Recompute severity summary counts from stored vulnerabilities."""
        counts = {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "Informational": 0,
        }
        for vuln in self.vulnerabilities:
            if vuln.severity in counts:
                counts[vuln.severity] += 1
        self.critical_count = counts["Critical"]
        self.high_count = counts["High"]
        self.medium_count = counts["Medium"]
        self.low_count = counts["Low"]
        self.info_count = counts["Informational"]
        self.total_vulnerabilities = sum(counts.values())

    def __repr__(self) -> str:
        return f"<Scan {self.id} target={self.target_url} status={self.scan_status}>"


class Vulnerability(db.Model):
    """Detected vulnerability or security indicator associated with a scan."""

    __tablename__ = "vulnerabilities"

    VALID_SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")
    VALID_CONFIDENCE = ("Confirmed", "Potential Indicator", "Informational")

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(
        db.Integer,
        db.ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    vulnerability_name = db.Column(db.String(200), nullable=False)
    category = db.Column(db.String(100), nullable=False, index=True)
    affected_url = db.Column(db.String(512), nullable=False)
    severity = db.Column(db.String(32), nullable=False, index=True)
    confidence = db.Column(db.String(32), nullable=False, default="Potential Indicator")
    evidence = db.Column(db.Text, nullable=False)
    description = db.Column(db.Text, nullable=False)
    impact = db.Column(db.Text, nullable=False)
    mitigation = db.Column(db.Text, nullable=False)
    mitigation_key = db.Column(db.String(80), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    def __repr__(self) -> str:
        return f"<Vulnerability {self.id} {self.vulnerability_name} [{self.severity}]>"
