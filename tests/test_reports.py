"""ReportLab PDF security assessment report generation tests."""

from database import db
from database.models import Scan, User
from reports.pdf_generator import generate_scan_pdf_bytes
from scanner.engine import run_scan_sync


def test_pdf_generation_produces_valid_pdf(app, demo_servers):
    with app.app_context():
        user = User(username="pdf_analyst", email="pdf@example.com")
        user.set_password("Password123!")
        db.session.add(user)
        db.session.commit()

        scan = Scan(user_id=user.id, target_url=demo_servers["vulnerable_url"])
        db.session.add(scan)
        db.session.commit()

        completed = run_scan_sync(scan.id, max_depth=1, max_pages=10)
        assert completed.scan_status == "completed"
        assert completed.total_vulnerabilities >= 5
        pdf_bytes = generate_scan_pdf_bytes(completed, analyst_username=user.username)

        assert pdf_bytes.startswith(b"%PDF-")
        assert b"%%EOF" in pdf_bytes[-128:]
        assert len(pdf_bytes) > 2000
