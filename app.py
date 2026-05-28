import os
import io
import base64
import pyotp
import qrcode
from flask import Flask, render_template_string, redirect, url_for, flash, request
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_bcrypt import Bcrypt
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Length, EqualTo, ValidationError

# ================= CONFIG =================
app = Flask(__name__)
app.config['SECRET_KEY'] = 'change-this-to-a-super-secure-random-key'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['WTF_CSRF_ENABLED'] = True

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

# ================= DATABASE =================
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(20), unique=True, nullable=False)
    password_hash = db.Column(db.String(60), nullable=False)
    totp_secret = db.Column(db.String(32), nullable=True)

# ================= FORMS =================
class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=2, max=20)])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=8)])
    confirm_password = PasswordField('Confirm Password', validators=[DataRequired(), EqualTo('password')])
    submit = SubmitField('Register')

    def validate_username(self, username):
        if User.query.filter_by(username=username.data).first():
            raise ValidationError('Username already taken.')

class LoginForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired()])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Login')

class TwoFactorForm(FlaskForm):
    token = StringField('6-Digit Code', validators=[DataRequired(), Length(min=6, max=6)])
    submit = SubmitField('Submit')

# ================= HTML TEMPLATES =================
BASE_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Secure Login App</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <style>body { background-color: #f8f9fa; } .container { max-width: 500px; margin-top: 50px; }</style>
</head>
<body>
    <nav class="navbar navbar-dark bg-dark mb-4">
        <div class="container">
            <a class="navbar-brand" href="/">🔒 SecureApp</a>
            <div>
                {% if current_user.is_authenticated %}
                    <a href="/dashboard" class="btn btn-sm btn-outline-light">Dashboard</a>
                    <a href="/logout" class="btn btn-sm btn-outline-danger">Logout</a>
                {% else %}
                    <a href="/login" class="btn btn-sm btn-outline-light">Login</a>
                    <a href="/register" class="btn btn-sm btn-primary">Register</a>
                {% endif %}
            </div>
        </div>
    </nav>
    <div class="container bg-white p-4 rounded shadow">
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}
                {% for category, message in messages %}
                    <div class="alert alert-{{ category }}">{{ message }}</div>
                {% endfor %}
            {% endif %}
        {% endwith %}
        
        {% block content %}{% endblock %}
    </div>
</body>
</html>
"""

LOGIN_HTML = """
{% extends "base" %}
{% block content %}
    <h2 class="text-center mb-4">Login</h2>
    <form method="POST">
        {{ form.hidden_tag() }}
        <div class="mb-3">
            {{ form.username.label(class="form-label") }}
            {{ form.username(class="form-control") }}
        </div>
        <div class="mb-3">
            {{ form.password.label(class="form-label") }}
            {{ form.password(class="form-control") }}
        </div>
        {{ form.submit(class="btn btn-success w-100") }}
    </form>
    <p class="text-center mt-3">Don't have an account? <a href="/register">Register here</a>.</p>
{% endblock %}
"""

REGISTER_HTML = """
{% extends "base" %}
{% block content %}
    <h2 class="text-center mb-4">Create Account</h2>
    <form method="POST">
        {{ form.hidden_tag() }}
        <div class="mb-3">
            {{ form.username.label(class="form-label") }}
            {{ form.username(class="form-control") }}
        </div>
        <div class="mb-3">
            {{ form.password.label(class="form-label") }}
            {{ form.password(class="form-control") }}
        </div>
        <div class="mb-3">
            {{ form.confirm_password.label(class="form-label") }}
            {{ form.confirm_password(class="form-control") }}
        </div>
        {{ form.submit(class="btn btn-primary w-100") }}
    </form>
    <p class="text-center mt-3">Already have an account? <a href="/login">Login here</a>.</p>
{% endblock %}
"""

DASHBOARD_HTML = """
{% extends "base" %}
{% block content %}
    <h2>Welcome, {{ current_user.username }}!</h2>
    <hr>
    <div class="card mb-3">
        <div class="card-body">
            <h5 class="card-title">Security Status</h5>
            <p class="card-text">
                Two-Factor Authentication: 
                <span class="badge {% if current_user.totp_secret %}bg-success{% else %}bg-warning{% endif %}">
                    {% if current_user.totp_secret %}Enabled{% else %}Disabled{% endif %}
                </span>
            </p>
            {% if not current_user.totp_secret %}
                <a href="/setup_2fa" class="btn btn-warning">Enable 2FA</a>
            {% else %}
                <a href="/setup_2fa" class="btn btn-secondary">Manage 2FA</a>
            {% endif %}
        </div>
    </div>
    <p class="text-muted">This is a protected area. Only logged-in users can see this.</p>
{% endblock %}
"""

SETUP_2FA_HTML = """
{% extends "base" %}
{% block content %}
    <h2 class="text-center mb-4">Setup 2FA</h2>
    
    {% if not current_user.totp_secret %}
        <p>Scan this QR code with your Google Authenticator / Authy app:</p>
        <div class="text-center mb-3">
            <img src="data:image/png;base64,{{ qr_code }}" alt="QR Code">
        </div>
    {% else %}
        <p>2FA is currently enabled. Enter code to verify or disable.</p>
    {% endif %}

    <form method="POST">
        {{ form.hidden_tag() }}
        <div class="mb-3">
            {{ form.token.label(class="form-label") }}
            {{ form.token(class="form-control") }}
        </div>
        {{ form.submit(class="btn btn-primary w-100") }}
    </form>
{% endblock %}
"""

# ================= ROUTES =================

@app.route('/')
def home():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    form = RegistrationForm()
    if form.validate_on_submit():
        hashed = bcrypt.generate_password_hash(form.password.data).decode('utf-8')
        user = User(username=form.username.data, password_hash=hashed)
        db.session.add(user)
        db.session.commit()
        flash('Account created! Please login.', 'success')
        return redirect(url_for('login'))
    
    # Render template with base template injected
    html = REGISTER_HTML.replace('{% extends "base" %}', BASE_HTML)
    return render_template_string(html, form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()
        if user and bcrypt.check_password_hash(user.password_hash, form.password.data):
            login_user(user)
            
            # If 2FA is enabled, go to verification
            if user.totp_secret:
                return redirect(url_for('verify_2fa'))
            
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password', 'danger')
            
    html = LOGIN_HTML.replace('{% extends "base" %}', BASE_HTML)
    return render_template_string(html, form=form)

@app.route('/dashboard')
@login_required
def dashboard():
    html = DASHBOARD_HTML.replace('{% extends "base" %}', BASE_HTML)
    return render_template_string(html)

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route('/setup_2fa', methods=['GET', 'POST'])
@login_required
def setup_2fa():
    form = TwoFactorForm()
    
    # Generate secret if not exists
    if not current_user.totp_secret:
        secret = pyotp.random_base32()
        current_user.totp_secret = secret
        db.session.commit()
    
    # Generate QR Code
    totp_uri = pyotp.totp.TOTP(current_user.totp_secret).provisioning_uri(
        name=current_user.username, issuer_name="SecureApp"
    )
    qr = qrcode.make(totp_uri)
    buffer = io.BytesIO()
    qr.save(buffer, format="PNG")
    qr_code = base64.b64encode(buffer.getvalue()).decode('utf-8')
    
    if form.validate_on_submit():
        totp = pyotp.TOTP(current_user.totp_secret)
        if totp.verify(form.token.data):
            flash('2FA Enabled Successfully!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid Code. Try again.', 'danger')
            
    html = SETUP_2FA_HTML.replace('{% extends "base" %}', BASE_HTML)
    return render_template_string(html, form=form, qr_code=qr_code)

@app.route('/verify_2fa', methods=['GET', 'POST'])
@login_required
def verify_2fa():
    form = TwoFactorForm()
    
    if form.validate_on_submit():
        totp = pyotp.TOTP(current_user.totp_secret)
        if totp.verify(form.token.data):
            flash('Login Verified.', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid 2FA Code. Logged out.', 'danger')
            logout_user()
            return redirect(url_for('login'))
            
    html = SETUP_2FA_HTML.replace('{% extends "base" %}', BASE_HTML)
    return render_template_string(html, form=form)

if __name__ == '__main__':
    # Initialize DB
    with app.app_context():
        db.create_all()
    
    print("🚀 App running at http://127.0.0.1:5000")
    app.run(debug=True)
