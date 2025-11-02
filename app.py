"""
Secure FinTech Application - Savings and Lending Platform
CY4053 Assignment 2
"""

from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, send_file
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
from datetime import datetime, timedelta
from cryptography.fernet import Fernet
import bcrypt
import os
import re
import json
import logging

app = Flask(__name__)
app.config['SECRET_KEY'] = os.urandom(32).hex()  # Random secret key
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///fintech.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size
app.config['ALLOWED_EXTENSIONS'] = {'txt', 'pdf', 'png', 'jpg', 'jpeg', 'gif', 'doc', 'docx'}

# Initialize extensions
db = SQLAlchemy(app)

# Setup logging for audit trail
logging.basicConfig(
    filename='audit.log',
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

# Generate encryption key (in production, store securely)
if not os.path.exists('key.key'):
    key = Fernet.generate_key()
    with open('key.key', 'wb') as key_file:
        key_file.write(key)
else:
    with open('key.key', 'rb') as key_file:
        key = key_file.read()

cipher = Fernet(key)


# Database Models
class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    full_name = db.Column(db.String(100))
    phone = db.Column(db.String(20))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    failed_login_attempts = db.Column(db.Integer, default=0)
    account_locked = db.Column(db.Boolean, default=False)
    locked_until = db.Column(db.DateTime, nullable=True)

    def set_password(self, password):
        """Hash password using bcrypt"""
        salt = bcrypt.gensalt()
        self.password_hash = bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

    def check_password(self, password):
        """Check password against hash"""
        return bcrypt.checkpw(password.encode('utf-8'), self.password_hash.encode('utf-8'))


class SavingsPlan(db.Model):
    __tablename__ = 'savings_plans'
    id = db.Column(db.Integer, primary_key=True)
    plan_name = db.Column(db.String(100), nullable=False)
    plan_type = db.Column(db.String(20), nullable=False)  # short, medium, long
    min_duration = db.Column(db.Integer, nullable=False)  # months or years
    max_duration = db.Column(db.Integer, nullable=False)
    interest_rate = db.Column(db.Float, nullable=False)  # Annual interest rate
    min_amount = db.Column(db.Float, default=0)


class LendingPlan(db.Model):
    __tablename__ = 'lending_plans'
    id = db.Column(db.Integer, primary_key=True)
    plan_name = db.Column(db.String(100), nullable=False)
    plan_type = db.Column(db.String(20), nullable=False)  # short, medium, long
    min_duration = db.Column(db.Integer, nullable=False)  # months or years
    max_duration = db.Column(db.Integer, nullable=False)
    interest_rate = db.Column(db.Float, nullable=False)  # Annual interest rate
    min_amount = db.Column(db.Float, default=0)
    max_amount = db.Column(db.Float, nullable=True)


class Transaction(db.Model):
    __tablename__ = 'transactions'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    transaction_type = db.Column(db.String(20), nullable=False)  # savings, lending
    plan_id = db.Column(db.Integer, nullable=False)
    amount = db.Column(db.Float, nullable=False)
    duration = db.Column(db.Integer, nullable=False)
    interest_rate = db.Column(db.Float, nullable=False)
    start_date = db.Column(db.DateTime, default=datetime.utcnow)
    end_date = db.Column(db.DateTime, nullable=False)
    status = db.Column(db.String(20), default='active')  # active, completed, cancelled
    # Encrypted sensitive data
    encrypted_data = db.Column(db.Text, nullable=True)


class AuditLog(db.Model):
    __tablename__ = 'audit_logs'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    action = db.Column(db.String(100), nullable=False)
    ip_address = db.Column(db.String(50))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    details = db.Column(db.Text)


# Helper Functions
def log_audit(user_id, action, ip_address=None, details=None):
    """Log user actions for audit trail"""
    log = AuditLog(
        user_id=user_id,
        action=action,
        ip_address=ip_address,
        details=details
    )
    db.session.add(log)
    db.session.commit()
    logging.info(f"User {user_id}: {action} - {details}")


def login_required(f):
    """Decorator to require login and check session expiry"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login to access this page.', 'warning')
            return redirect(url_for('login'))
        
        # Check session expiry (5 minutes = 300 seconds)
        if 'last_activity' in session:
            last_activity = datetime.fromtimestamp(session['last_activity'])
            if datetime.utcnow() - last_activity > timedelta(minutes=5):
                log_audit(session.get('user_id'), 'SESSION_EXPIRED', request.remote_addr, 'Session timeout')
                session.clear()
                flash('Your session has expired. Please login again.', 'warning')
                return redirect(url_for('login'))
        
        # Update last activity timestamp
        session['last_activity'] = datetime.utcnow().timestamp()
        return f(*args, **kwargs)
    return decorated_function


def validate_password(password):
    """Validate password strength"""
    if len(password) < 8:
        return False, "Password must be at least 8 characters long"
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter"
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter"
    if not re.search(r"\d", password):
        return False, "Password must contain at least one digit"
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        return False, "Password must contain at least one special character"
    return True, "Password is valid"


def sanitize_input(input_str):
    """Sanitize user input to prevent XSS and SQL injection"""
    if not input_str:
        return ""
    # Remove potential SQL injection patterns
    dangerous_patterns = [
        r"(\bOR\b|\bAND\b)\s+\d+\s*=\s*\d+",
        r"(\bOR\b|\bAND\b)\s+['\"]\w+['\"]\s*=\s*['\"]\w+['\"]",
        r"--",
        r";",
        r"\/\*",
        r"\*\/",
        r"xp_",
        r"exec\s*\(",
    ]
    sanitized = str(input_str)
    for pattern in dangerous_patterns:
        sanitized = re.sub(pattern, "", sanitized, flags=re.IGNORECASE)
    # HTML escape
    sanitized = sanitized.replace("<", "&lt;").replace(">", "&gt;")
    sanitized = sanitized.replace("'", "&#39;").replace('"', "&quot;")
    return sanitized


def allowed_file(filename):
    """Check if file extension is allowed"""
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in app.config['ALLOWED_EXTENSIONS']


def encrypt_data(data):
    """Encrypt sensitive data"""
    return cipher.encrypt(data.encode()).decode()


def decrypt_data(encrypted_data):
    """Decrypt sensitive data"""
    try:
        return cipher.decrypt(encrypted_data.encode()).decode()
    except Exception:
        return None


# Routes
@app.route('/')
def index():
    """Home page"""
    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    """User registration"""
    if request.method == 'POST':
        username = sanitize_input(request.form.get('username', '').strip())
        email = sanitize_input(request.form.get('email', '').strip())
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        full_name = sanitize_input(request.form.get('full_name', '').strip())
        phone = sanitize_input(request.form.get('phone', '').strip())

        # Validation
        if not username or not email or not password:
            flash('All required fields must be filled.', 'danger')
            return render_template('register.html')

        # Validate email format
        email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        if not re.match(email_pattern, email):
            flash('Invalid email format.', 'danger')
            log_audit(None, 'REGISTER_ATTEMPT', request.remote_addr, f'Invalid email: {email}')
            return render_template('register.html')

        # Check password match
        if password != confirm_password:
            flash('Passwords do not match.', 'danger')
            return render_template('register.html')

        # Validate password strength
        is_valid, message = validate_password(password)
        if not is_valid:
            flash(message, 'danger')
            return render_template('register.html')

        # Check if user exists
        if User.query.filter_by(username=username).first():
            flash('Username already exists. Please choose another.', 'danger')
            log_audit(None, 'REGISTER_ATTEMPT', request.remote_addr, f'Duplicate username: {username}')
            return render_template('register.html')

        if User.query.filter_by(email=email).first():
            flash('Email already registered.', 'danger')
            log_audit(None, 'REGISTER_ATTEMPT', request.remote_addr, f'Duplicate email: {email}')
            return render_template('register.html')

        # Create new user
        user = User(
            username=username,
            email=email,
            full_name=full_name,
            phone=phone
        )
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        log_audit(user.id, 'USER_REGISTERED', request.remote_addr, f'New user: {username}')
        flash('Registration successful! Please login.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    """User login"""
    if request.method == 'POST':
        username = sanitize_input(request.form.get('username', '').strip())
        password = request.form.get('password', '')

        if not username or not password:
            flash('Please enter both username and password.', 'danger')
            return render_template('login.html')

        user = User.query.filter_by(username=username).first()

        if user:
            # Check if account is locked
            if user.account_locked:
                if user.locked_until and datetime.utcnow() < user.locked_until:
                    remaining = (user.locked_until - datetime.utcnow()).seconds // 60
                    flash(f'Account is locked. Try again in {remaining} minutes.', 'danger')
                    log_audit(user.id, 'LOGIN_ATTEMPT_LOCKED', request.remote_addr, 'Locked account')
                    return render_template('login.html')
                else:
                    # Unlock account
                    user.account_locked = False
                    user.failed_login_attempts = 0
                    user.locked_until = None

            # Verify password
            if user.check_password(password):
                # Successful login
                session['user_id'] = user.id
                session['username'] = user.username
                session['last_activity'] = datetime.utcnow().timestamp()
                user.failed_login_attempts = 0
                db.session.commit()
                log_audit(user.id, 'LOGIN_SUCCESS', request.remote_addr, 'User logged in')
                flash('Login successful!', 'success')
                return redirect(url_for('dashboard'))
            else:
                # Failed login
                user.failed_login_attempts += 1
                if user.failed_login_attempts >= 5:
                    user.account_locked = True
                    user.locked_until = datetime.utcnow() + timedelta(minutes=30)
                    flash('Too many failed login attempts. Account locked for 30 minutes.', 'danger')
                    log_audit(user.id, 'ACCOUNT_LOCKED', request.remote_addr, '5 failed attempts')
                else:
                    flash(f'Invalid credentials. {5 - user.failed_login_attempts} attempts remaining.', 'danger')
                db.session.commit()
                log_audit(user.id, 'LOGIN_FAILED', request.remote_addr, f'Failed attempt {user.failed_login_attempts}')
        else:
            flash('Invalid username or password.', 'danger')
            log_audit(None, 'LOGIN_ATTEMPT', request.remote_addr, f'Invalid username: {username}')

    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    """User logout"""
    user_id = session.get('user_id')
    log_audit(user_id, 'LOGOUT', request.remote_addr, 'User logged out')
    session.clear()
    flash('You have been logged out successfully.', 'success')
    return redirect(url_for('index'))


@app.route('/dashboard')
@login_required
def dashboard():
    """User dashboard"""
    user = User.query.get(session['user_id'])
    savings_plans = SavingsPlan.query.all()
    lending_plans = LendingPlan.query.all()
    user_transactions = Transaction.query.filter_by(user_id=user.id).order_by(Transaction.start_date.desc()).limit(10).all()
    return render_template('dashboard.html', 
                         user=user, 
                         savings_plans=savings_plans,
                         lending_plans=lending_plans,
                         transactions=user_transactions)


@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    """User profile management"""
    user = User.query.get(session['user_id'])
    
    if request.method == 'POST':
        full_name = sanitize_input(request.form.get('full_name', '').strip())
        email = sanitize_input(request.form.get('email', '').strip())
        phone = sanitize_input(request.form.get('phone', '').strip())
        current_password = request.form.get('current_password', '')
        new_password = request.form.get('new_password', '')
        
        # Validate email if changed
        if email != user.email:
            email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
            if not re.match(email_pattern, email):
                flash('Invalid email format.', 'danger')
                return render_template('profile.html', user=user)
            
            if User.query.filter_by(email=email).first():
                flash('Email already in use.', 'danger')
                return render_template('profile.html', user=user)
        
        # Update profile
        user.full_name = full_name
        user.email = email
        user.phone = phone
        
        # Update password if provided
        if new_password:
            if not current_password or not user.check_password(current_password):
                flash('Current password is incorrect.', 'danger')
                return render_template('profile.html', user=user)
            
            is_valid, message = validate_password(new_password)
            if not is_valid:
                flash(message, 'danger')
                return render_template('profile.html', user=user)
            
            user.set_password(new_password)
            log_audit(user.id, 'PASSWORD_CHANGED', request.remote_addr, 'Password updated')
        
        db.session.commit()
        log_audit(user.id, 'PROFILE_UPDATED', request.remote_addr, 'Profile information updated')
        flash('Profile updated successfully!', 'success')
        return redirect(url_for('profile'))
    
    return render_template('profile.html', user=user)


@app.route('/savings', methods=['GET', 'POST'])
@login_required
def savings():
    """Savings plan selection and application"""
    if request.method == 'POST':
        plan_id = request.form.get('plan_id')
        amount = request.form.get('amount')
        duration = request.form.get('duration')
        
        # Input validation
        try:
            plan_id = int(plan_id)
            amount = float(amount)
            duration = int(duration)
        except (ValueError, TypeError):
            flash('Invalid input. Please enter valid numbers.', 'danger')
            return redirect(url_for('savings'))
        
        if amount <= 0:
            flash('Amount must be greater than zero.', 'danger')
            return redirect(url_for('savings'))
        
        # Get plan
        plan = SavingsPlan.query.get(plan_id)
        if not plan:
            flash('Invalid plan selected.', 'danger')
            return redirect(url_for('savings'))
        
        # Validate duration
        if duration < plan.min_duration or duration > plan.max_duration:
            flash(f'Duration must be between {plan.min_duration} and {plan.max_duration}.', 'danger')
            return redirect(url_for('savings'))
        
        if amount < plan.min_amount:
            flash(f'Minimum amount is {plan.min_amount}.', 'danger')
            return redirect(url_for('savings'))
        
        # Calculate end date
        if plan.plan_type == 'short':
            end_date = datetime.utcnow() + timedelta(days=duration * 30)
        elif plan.plan_type == 'medium':
            end_date = datetime.utcnow() + timedelta(days=duration * 365)
        else:  # long
            end_date = datetime.utcnow() + timedelta(days=duration * 365)
        
        # Encrypt sensitive transaction data
        transaction_data = json.dumps({
            'amount': amount,
            'plan_name': plan.plan_name
        })
        encrypted_data = encrypt_data(transaction_data)
        
        # Create transaction
        transaction = Transaction(
            user_id=session['user_id'],
            transaction_type='savings',
            plan_id=plan_id,
            amount=amount,
            duration=duration,
            interest_rate=plan.interest_rate,
            end_date=end_date,
            encrypted_data=encrypted_data
        )
        db.session.add(transaction)
        db.session.commit()
        
        log_audit(session['user_id'], 'SAVINGS_PLAN_CREATED', request.remote_addr, 
                 f'Plan: {plan.plan_name}, Amount: {amount}')
        flash('Savings plan created successfully!', 'success')
        return redirect(url_for('dashboard'))
    
    plans = SavingsPlan.query.all()
    return render_template('savings.html', plans=plans)


@app.route('/lending', methods=['GET', 'POST'])
@login_required
def lending():
    """Lending plan selection and application"""
    if request.method == 'POST':
        plan_id = request.form.get('plan_id')
        amount = request.form.get('amount')
        duration = request.form.get('duration')
        
        # Input validation
        try:
            plan_id = int(plan_id)
            amount = float(amount)
            duration = int(duration)
        except (ValueError, TypeError):
            flash('Invalid input. Please enter valid numbers.', 'danger')
            return redirect(url_for('lending'))
        
        if amount <= 0:
            flash('Amount must be greater than zero.', 'danger')
            return redirect(url_for('lending'))
        
        # Get plan
        plan = LendingPlan.query.get(plan_id)
        if not plan:
            flash('Invalid plan selected.', 'danger')
            return redirect(url_for('lending'))
        
        # Validate duration
        if duration < plan.min_duration or duration > plan.max_duration:
            flash(f'Duration must be between {plan.min_duration} and {plan.max_duration}.', 'danger')
            return redirect(url_for('lending'))
        
        if amount < plan.min_amount:
            flash(f'Minimum amount is {plan.min_amount}.', 'danger')
            return redirect(url_for('lending'))
        
        if plan.max_amount and amount > plan.max_amount:
            flash(f'Maximum amount is {plan.max_amount}.', 'danger')
            return redirect(url_for('lending'))
        
        # Calculate end date
        if plan.plan_type == 'short':
            end_date = datetime.utcnow() + timedelta(days=duration * 30)
        elif plan.plan_type == 'medium':
            end_date = datetime.utcnow() + timedelta(days=duration * 365)
        else:  # long
            end_date = datetime.utcnow() + timedelta(days=duration * 365)
        
        # Encrypt sensitive transaction data
        transaction_data = json.dumps({
            'amount': amount,
            'plan_name': plan.plan_name
        })
        encrypted_data = encrypt_data(transaction_data)
        
        # Create transaction
        transaction = Transaction(
            user_id=session['user_id'],
            transaction_type='lending',
            plan_id=plan_id,
            amount=amount,
            duration=duration,
            interest_rate=plan.interest_rate,
            end_date=end_date,
            encrypted_data=encrypted_data
        )
        db.session.add(transaction)
        db.session.commit()
        
        log_audit(session['user_id'], 'LENDING_PLAN_CREATED', request.remote_addr, 
                 f'Plan: {plan.plan_name}, Amount: {amount}')
        flash('Loan application submitted successfully!', 'success')
        return redirect(url_for('dashboard'))
    
    plans = LendingPlan.query.all()
    return render_template('lending.html', plans=plans)


@app.route('/transactions')
@login_required
def transactions():
    """View user transactions"""
    user_transactions = Transaction.query.filter_by(user_id=session['user_id']).order_by(Transaction.start_date.desc()).all()
    return render_template('transactions.html', transactions=user_transactions)


@app.route('/encrypt_decrypt', methods=['GET', 'POST'])
@login_required
def encrypt_decrypt():
    """Encryption/Decryption utility"""
    result = None
    error = None
    
    if request.method == 'POST':
        action = request.form.get('action')
        data = request.form.get('data', '')
        
        if not data:
            error = 'Please enter data to process.'
        elif action == 'encrypt':
            try:
                result = encrypt_data(data)
                log_audit(session['user_id'], 'DATA_ENCRYPTED', request.remote_addr, 'Data encrypted')
            except Exception as e:
                error = 'Encryption failed.'
                log_audit(session['user_id'], 'ENCRYPTION_ERROR', request.remote_addr, str(e))
        elif action == 'decrypt':
            try:
                result = decrypt_data(data)
                if result is None:
                    error = 'Invalid encrypted data.'
                else:
                    log_audit(session['user_id'], 'DATA_DECRYPTED', request.remote_addr, 'Data decrypted')
            except Exception as e:
                error = 'Decryption failed. Invalid encrypted data.'
                log_audit(session['user_id'], 'DECRYPTION_ERROR', request.remote_addr, str(e))
    
    return render_template('encrypt_decrypt.html', result=result, error=error)


@app.route('/upload', methods=['GET', 'POST'])
@login_required
def upload_file():
    """File upload with validation"""
    if request.method == 'POST':
        if 'file' not in request.files:
            flash('No file selected.', 'danger')
            return redirect(url_for('upload_file'))
        
        file = request.files['file']
        if file.filename == '':
            flash('No file selected.', 'danger')
            return redirect(url_for('upload_file'))
        
        if file and allowed_file(file.filename):
            filename = secure_filename(file.filename)
            # Add user ID and timestamp to filename
            timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
            filename = f"{session['user_id']}_{timestamp}_{filename}"
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            
            # Create uploads directory if it doesn't exist
            os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
            
            file.save(filepath)
            log_audit(session['user_id'], 'FILE_UPLOADED', request.remote_addr, f'File: {filename}')
            flash('File uploaded successfully!', 'success')
        else:
            flash(f'Invalid file type. Allowed types: {", ".join(app.config["ALLOWED_EXTENSIONS"])}', 'danger')
            log_audit(session['user_id'], 'FILE_UPLOAD_REJECTED', request.remote_addr, 
                     f'Invalid file type: {file.filename}')
    
    return render_template('upload.html')


@app.route('/audit_logs')
@login_required
def audit_logs():
    """View audit logs"""
    logs = AuditLog.query.filter_by(user_id=session['user_id']).order_by(AuditLog.timestamp.desc()).limit(100).all()
    return render_template('audit_logs.html', logs=logs)


@app.errorhandler(404)
def not_found(error):
    """Handle 404 errors"""
    return render_template('error.html', error='Page not found', code=404), 404


@app.errorhandler(500)
def internal_error(error):
    """Handle 500 errors without exposing sensitive information"""
    db.session.rollback()
    return render_template('error.html', error='An internal error occurred. Please try again later.', code=500), 500


@app.errorhandler(413)
def request_entity_too_large(error):
    """Handle file size errors"""
    flash('File too large. Maximum size is 16MB.', 'danger')
    return redirect(url_for('upload_file'))


# Initialize database and create default plans
def init_db():
    """Initialize database with default plans"""
    db.create_all()
    
    # Create default savings plans if they don't exist
    if SavingsPlan.query.count() == 0:
        plans = [
            SavingsPlan(plan_name='Short Term Savings', plan_type='short', min_duration=1, max_duration=12, 
                       interest_rate=3.5, min_amount=100),
            SavingsPlan(plan_name='Medium Term Savings', plan_type='medium', min_duration=1, max_duration=10, 
                       interest_rate=5.5, min_amount=500),
            SavingsPlan(plan_name='Long Term Savings', plan_type='long', min_duration=10, max_duration=30, 
                       interest_rate=8.0, min_amount=1000),
        ]
        for plan in plans:
            db.session.add(plan)
    
    # Create default lending plans if they don't exist
    if LendingPlan.query.count() == 0:
        plans = [
            LendingPlan(plan_name='Short Term Loan', plan_type='short', min_duration=1, max_duration=12, 
                       interest_rate=6.5, min_amount=500, max_amount=50000),
            LendingPlan(plan_name='Medium Term Loan', plan_type='medium', min_duration=1, max_duration=10, 
                       interest_rate=9.0, min_amount=1000, max_amount=200000),
            LendingPlan(plan_name='Long Term Loan', plan_type='long', min_duration=10, max_duration=30, 
                       interest_rate=12.0, min_amount=5000, max_amount=500000),
        ]
        for plan in plans:
            db.session.add(plan)
    
    db.session.commit()


if __name__ == '__main__':
    # Create uploads directory
    os.makedirs('uploads', exist_ok=True)
    # Initialize database
    with app.app_context():
        init_db()
    app.run(debug=True, host='0.0.0.0', port=5000)

