"""WTForms for scan configuration and target authorization."""

from flask_wtf import FlaskForm
from wtforms import (
    BooleanField,
    IntegerField,
    PasswordField,
    SelectMultipleField,
    StringField,
    SubmitField,
)
from wtforms.validators import DataRequired, Length, NumberRange, Optional
from wtforms.widgets import CheckboxInput, ListWidget


class MultiCheckboxField(SelectMultipleField):
    """Render multiple checkboxes cleanly in Bootstrap."""

    widget = ListWidget(prefix_label=False)
    option_widget = CheckboxInput()


class NewScanForm(FlaskForm):
    """Target URL submission and authorized scan configuration form."""

    target_url = StringField(
        "Target URL (Authorized Website or Localhost Lab)",
        validators=[
            DataRequired(message="Please enter a target URL."),
            Length(min=4, max=512, message="URL length must be between 4 and 512 characters."),
        ],
    )
    authorized = BooleanField(
        "I confirm I own this target or have explicit written authorization to perform a defensive assessment.",
        validators=[DataRequired(message="Authorization confirmation is required before scanning.")],
    )
    max_depth = IntegerField(
        "Max Crawl Depth",
        default=2,
        validators=[NumberRange(min=0, max=4, message="Depth must be between 0 and 4.")],
    )
    max_pages = IntegerField(
        "Max Pages to Crawl",
        default=30,
        validators=[NumberRange(min=1, max=60, message="Max pages must be between 1 and 60.")],
    )
    modules = MultiCheckboxField(
        "Detection Modules",
        choices=[
            ("sqli", "SQL Injection (SQLi)"),
            ("xss", "Reflected Cross-Site Scripting (XSS)"),
            ("csrf", "Cross-Site Request Forgery (CSRF)"),
            ("headers", "Security Misconfiguration & Headers"),
            ("auth", "Authentication & Session Cookies"),
            ("info", "Sensitive Information Exposure"),
        ],
        default=["sqli", "xss", "csrf", "headers", "auth", "info"],
    )

    # Optional user-supplied authentication context for targets behind login pages
    auth_cookie = StringField(
        "Session Cookie Header (Optional)",
        validators=[Optional(), Length(max=2048)],
    )
    auth_header = StringField(
        "Authorization Header (Optional)",
        validators=[Optional(), Length(max=1024)],
    )
    login_url = StringField(
        "Login Form URL (Optional)",
        validators=[Optional(), Length(max=512)],
    )
    login_username = StringField(
        "Login Username (Optional)",
        validators=[Optional(), Length(max=128)],
    )
    login_password = PasswordField(
        "Login Password (Optional)",
        validators=[Optional(), Length(max=256)],
    )

    submit = SubmitField("Launch Authorized Scan")
