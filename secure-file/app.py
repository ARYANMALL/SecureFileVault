import os, uuid, base64, io, hashlib, struct, csv, zipfile, mimetypes, smtplib, re
from datetime import datetime, timedelta
from email.message import EmailMessage
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, send_file, session, abort, Response
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from flask_session import Session
from flask_wtf.csrf import CSRFProtect, CSRFError
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from werkzeug.exceptions import RequestEntityTooLarge
from sqlalchemy import text, func
from sqlalchemy.exc import IntegrityError

from models import db, User, File, SharedFile, AuditLog, Notification
from crypto_utils import (
    generate_rsa_keypair, encrypt_private_key_with_password, decrypt_private_key_with_password,
    compute_file_hash, sign_hash, verify_signature,
    encrypt_file_with_aes, decrypt_file_with_aes,
    encrypt_aes_key_with_rsa, decrypt_aes_key_with_rsa
)

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', os.urandom(32))
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///securefilevault.db'
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16 MB
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('FLASK_ENV') == 'production'
app.config['SESSION_TYPE'] = 'filesystem'
app.config['SESSION_PERMANENT'] = False
app.config['SESSION_USE_SIGNER'] = True
app.config['SESSION_FILE_DIR'] = os.path.join(app.instance_path, 'flask_session')

os.makedirs(app.instance_path, exist_ok=True)
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs(app.config['SESSION_FILE_DIR'], exist_ok=True)

# Restrict uploaded file extensions.
ALLOWED_EXTENSIONS = {
    'txt', 'pdf', 'doc', 'docx', 'csv', 'json', 'xml', 'zip',
    'png', 'jpg', 'jpeg', 'gif', 'mp3', 'mp4', 'wav', 'secure', 'enc'
}

Session(app)
csrf = CSRFProtect(app)

db.init_app(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

with app.app_context():
    db.create_all()

def ensure_schema_updates():
    # Lightweight runtime migration for SQLite deployments without Alembic.
    cols = db.session.execute(text("PRAGMA table_info(shared_file)")).fetchall()
    col_names = {row[1] for row in cols}
    if 'recipient_encrypted_aes_key' not in col_names:
        db.session.execute(text("ALTER TABLE shared_file ADD COLUMN recipient_encrypted_aes_key BLOB"))
        db.session.commit()

    user_cols = db.session.execute(text("PRAGMA table_info(user)")).fetchall()
    user_col_names = {row[1] for row in user_cols}
    if 'email' not in user_col_names:
        db.session.execute(text("ALTER TABLE user ADD COLUMN email VARCHAR(255)"))
    if 'failed_login_attempts' not in user_col_names:
        db.session.execute(text("ALTER TABLE user ADD COLUMN failed_login_attempts INTEGER DEFAULT 0"))
    if 'lockout_until' not in user_col_names:
        db.session.execute(text("ALTER TABLE user ADD COLUMN lockout_until DATETIME"))

    file_cols = db.session.execute(text("PRAGMA table_info(file)")).fetchall()
    file_col_names = {row[1] for row in file_cols}
    if 'version_group' not in file_col_names:
        db.session.execute(text("ALTER TABLE file ADD COLUMN version_group VARCHAR(64)"))
    if 'version_number' not in file_col_names:
        db.session.execute(text("ALTER TABLE file ADD COLUMN version_number INTEGER DEFAULT 1"))
    if 'is_latest' not in file_col_names:
        db.session.execute(text("ALTER TABLE file ADD COLUMN is_latest BOOLEAN DEFAULT 1"))
    if 'download_count' not in file_col_names:
        db.session.execute(text("ALTER TABLE file ADD COLUMN download_count INTEGER DEFAULT 0"))
    if 'share_count' not in file_col_names:
        db.session.execute(text("ALTER TABLE file ADD COLUMN share_count INTEGER DEFAULT 0"))
    if 'last_downloaded_at' not in file_col_names:
        db.session.execute(text("ALTER TABLE file ADD COLUMN last_downloaded_at DATETIME"))

    # Ensure notifications table exists.
    db.create_all()
    db.session.commit()

with app.app_context():
    ensure_schema_updates()

def get_user_private_key():
    private_pem_b64 = session.get('private_key_pem')
    if private_pem_b64:
        return base64.b64decode(private_pem_b64)
    return None

def set_user_private_key(private_pem):
    # Stored server-side via Flask-Session filesystem backend.
    session['private_key_pem'] = base64.b64encode(private_pem).decode()

def clear_user_private_key():
    session.pop('private_key_pem', None)

def create_notification(user_id, message, kind='info'):
    note = Notification(user_id=user_id, message=message, kind=kind)
    db.session.add(note)
    db.session.commit()

def send_email_notification(to_email, subject, body):
    smtp_host = os.environ.get('SMTP_HOST')
    smtp_port = int(os.environ.get('SMTP_PORT', '587'))
    smtp_user = os.environ.get('SMTP_USER')
    smtp_pass = os.environ.get('SMTP_PASS')
    smtp_sender = os.environ.get('SMTP_SENDER', smtp_user)
    if not all([smtp_host, smtp_user, smtp_pass, smtp_sender, to_email]):
        return False
    msg = EmailMessage()
    msg['From'] = smtp_sender
    msg['To'] = to_email
    msg['Subject'] = subject
    msg.set_content(body)
    with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as smtp:
        smtp.starttls()
        smtp.login(smtp_user, smtp_pass)
        smtp.send_message(msg)
    return True

def register_failed_login(user):
    user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
    if user.failed_login_attempts >= 5:
        user.lockout_until = datetime.utcnow() + timedelta(minutes=15)
        user.failed_login_attempts = 0
    db.session.commit()

def reset_login_security_state(user):
    user.failed_login_attempts = 0
    user.lockout_until = None
    db.session.commit()

def get_database_path():
    # For sqlite:///securefilevault.db Flask resolves relative to instance_path.
    return os.path.join(app.instance_path, 'securefilevault.db')

def allowed_file(filename: str) -> bool:
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
PASSWORD_SPECIALS = set("!@#$%^&*()-_=+[]{}|;:'\",.<>/?`~")


def validate_email(email: str | None) -> bool:
    if not email:
        return True
    return bool(EMAIL_REGEX.fullmatch(email))


def validate_password_policy(password: str) -> str | None:
    if len(password) < 8:
        return 'Password must be at least 8 characters long.'
    if not any(ch.isupper() for ch in password):
        return 'Password must include at least one uppercase letter.'
    if not any(ch.islower() for ch in password):
        return 'Password must include at least one lowercase letter.'
    if not any(ch.isdigit() for ch in password):
        return 'Password must include at least one number.'
    if not any(ch in PASSWORD_SPECIALS for ch in password):
        return 'Password must include at least one special character.'
    return None

@app.errorhandler(RequestEntityTooLarge)
def handle_file_too_large(_e):
    if request.path in ('/upload', '/hash_tool_ajax'):
        return jsonify({'error': 'File too large. Max allowed size is 16 MB.'}), 413
    flash('File too large. Max allowed size is 16 MB.')
    return redirect(request.referrer or url_for('dashboard'))

@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    if request.path in ('/upload', '/hash_tool_ajax'):
        return jsonify({'error': f'CSRF validation failed: {e.description}'}), 400
    flash('Security validation failed. Please refresh and try again.')
    return redirect(request.referrer or url_for('login'))

def log_action(user_id, action, ip=None):
    if ip is None:
        ip = request.remote_addr
    log = AuditLog(user_id=user_id, action=action, ip_address=ip)
    db.session.add(log)
    db.session.commit()

def delete_expired_files():
    now = datetime.utcnow()
    expired = File.query.filter(File.expiry_date < now).all()
    for file in expired:
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], file.stored_filename)
        if os.path.exists(file_path):
            os.remove(file_path)
        db.session.delete(file)
    db.session.commit()

# ------------------- Routes -------------------
@app.route('/')
def index():
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        email = request.form.get('email', '').strip().lower() or None
        password = request.form['password']
        confirm_password = request.form.get('confirm_password', '')
        if not username:
            flash('Username is required.')
            return redirect(url_for('register'))
        if len(username) < 3 or len(username) > 80:
            flash('Username must be between 3 and 80 characters.')
            return redirect(url_for('register'))
        if not re.fullmatch(r'[A-Za-z0-9_.-]+', username):
            flash('Username may only contain letters, numbers, underscores, dots, and hyphens.')
            return redirect(url_for('register'))

        if not validate_email(email):
            flash('Please enter a valid email address.')
            return redirect(url_for('register'))

        if password != confirm_password:
            flash('Passwords do not match.')
            return redirect(url_for('register'))

        password_error = validate_password_policy(password)
        if password_error:
            flash(password_error)
            return redirect(url_for('register'))

        if User.query.filter(func.lower(User.username) == username.lower()).first():
            flash('Username already exists.')
            return redirect(url_for('register'))
        if email and User.query.filter(func.lower(User.email) == email.lower()).first():
            flash('Email already exists.')
            return redirect(url_for('register'))

        private_pem, public_pem = generate_rsa_keypair()
        salt = os.urandom(16)
        encrypted_private = encrypt_private_key_with_password(private_pem, password, salt=salt)
        salt_b64 = base64.urlsafe_b64encode(salt).decode()
        user = User(
            username=username,
            email=email,
            password_hash=generate_password_hash(password),
            public_key=public_pem.decode(),
            encrypted_private_key=f"{salt_b64}${encrypted_private.decode()}"
        )
        db.session.add(user)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash('Username or email already exists. Please choose different values.')
            return redirect(url_for('register'))
        flash('Registration successful! Please login.')
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        user = User.query.filter_by(username=username).first()

        if user and user.lockout_until and user.lockout_until > datetime.utcnow():
            flash('Account temporarily locked due to repeated failed logins. Try again later.')
            return render_template('login.html')

        if user and check_password_hash(user.password_hash, password):
            try:
                stored = user.encrypted_private_key
                if '$' in stored:
                    salt_b64, encrypted_priv_str = stored.split('$', 1)
                    salt = base64.urlsafe_b64decode(salt_b64.encode())
                    encrypted_priv = encrypted_priv_str.encode()
                    private_pem = decrypt_private_key_with_password(encrypted_priv, password, salt=salt)
                else:
                    # Legacy format fallback
                    encrypted_priv = stored.encode()
                    private_pem = decrypt_private_key_with_password(encrypted_priv, password)
            except Exception:
                register_failed_login(user)
                flash('Unable to decrypt your private key. Please reset your account password.')
                return redirect(url_for('login'))

            reset_login_security_state(user)
            set_user_private_key(private_pem)
            login_user(user)
            log_action(user.id, f"Logged in from {request.remote_addr}")
            return redirect(url_for('dashboard'))

        if user:
            register_failed_login(user)
        flash('Invalid credentials')
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    log_action(current_user.id, "Logged out")
    clear_user_private_key()
    logout_user()
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    delete_expired_files()
    my_files = File.query.filter(
        File.user_id == current_user.id,
        db.or_(File.is_latest == True, File.is_latest.is_(None))
    ).order_by(File.upload_date.desc()).all()
    shared_with_me = SharedFile.query.filter_by(shared_with_id=current_user.id).all()
    shared_by_me = SharedFile.query.filter_by(shared_by_id=current_user.id).order_by(SharedFile.created_at.desc()).all()

    # Expiry reminders (within 24h) as in-app notifications.
    reminder_cutoff = datetime.utcnow() + timedelta(hours=24)
    soon_expiring = File.query.filter(
        File.user_id == current_user.id,
        File.is_latest == True,
        File.expiry_date.isnot(None),
        File.expiry_date <= reminder_cutoff,
        File.expiry_date >= datetime.utcnow()
    ).all()
    for f in soon_expiring:
        msg = f"Expiry reminder: '{f.original_filename}' expires on {f.expiry_date.strftime('%Y-%m-%d %H:%M')} UTC"
        existing = Notification.query.filter_by(user_id=current_user.id, message=msg).first()
        if not existing:
            create_notification(current_user.id, msg, kind='warning')

    recent_notifications = Notification.query.filter_by(user_id=current_user.id).order_by(Notification.created_at.desc()).limit(10).all()
    unread_count = Notification.query.filter_by(user_id=current_user.id, read_at=None).count()
    return render_template(
        'dashboard.html',
        my_files=my_files,
        shared_files=shared_with_me,
        shared_by_me=shared_by_me,
        notifications=recent_notifications,
        unread_notifications_count=unread_count
    )

@app.route('/upload', methods=['POST'])
@login_required
def upload_file():
    if 'file' not in request.files:
        return jsonify({'error': 'No file part'}), 400
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No selected file'}), 400

    original_filename = secure_filename(file.filename)
    if not allowed_file(original_filename):
        return jsonify({'error': 'Unsupported file type'}), 400

    file_data = file.read()
    if not file_data:
        return jsonify({'error': 'Empty file not allowed'}), 400

    file_hash = compute_file_hash(file_data)
    private_pem = get_user_private_key()
    if private_pem is None:
        return jsonify({'error': 'Session expired'}), 401
    public_pem = current_user.public_key.encode()
    signature = sign_hash(file_hash, private_pem)
    aes_result = encrypt_file_with_aes(file_data)
    encrypted_aes_key = encrypt_aes_key_with_rsa(aes_result['aes_key'], public_pem)
    stored_filename = f"{uuid.uuid4().hex}.enc"
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], stored_filename)
    with open(file_path, 'wb') as f:
        f.write(aes_result['ciphertext'])

    expiry_days = request.form.get('expiry_days', type=int)
    if expiry_days is not None and expiry_days < 0:
        return jsonify({'error': 'expiry_days must be a non-negative integer'}), 400

    expiry_date = datetime.utcnow() + timedelta(days=expiry_days) if expiry_days else None

    # File versioning by filename per user.
    latest_existing = File.query.filter_by(user_id=current_user.id, original_filename=original_filename, is_latest=True).first()
    version_group = uuid.uuid4().hex
    version_number = 1
    if latest_existing:
        version_group = latest_existing.version_group or uuid.uuid4().hex
        version_number = (latest_existing.version_number or 1) + 1
        latest_existing.is_latest = False

    new_file = File(
        original_filename=original_filename,
        version_group=version_group,
        version_number=version_number,
        is_latest=True,
        stored_filename=stored_filename,
        file_hash=file_hash,
        signature=signature,
        encrypted_aes_key=encrypted_aes_key,
        nonce=aes_result['nonce'],
        tag=aes_result['tag'],
        user_id=current_user.id,
        expiry_date=expiry_date
    )
    db.session.add(new_file)
    db.session.commit()
    log_action(current_user.id, f"Uploaded file '{original_filename}' v{version_number} (hash: {file_hash[:8]}...)")
    return jsonify({'message': 'File uploaded, encrypted, signed, and expiry set!'}), 200

@app.route('/decrypt/<int:file_id>')
@login_required
def decrypt_file(file_id):
    file_entry = File.query.filter_by(id=file_id).first_or_404()
    is_owner = file_entry.user_id == current_user.id
    shared = None
    if not is_owner:
        shared = SharedFile.query.filter_by(file_id=file_id, shared_with_id=current_user.id, can_decrypt=True).first()
    if not is_owner and not shared:
        abort(403)

    private_pem = get_user_private_key()
    if private_pem is None:
        flash('Session expired')
        return redirect(url_for('login'))

    try:
        key_blob = file_entry.encrypted_aes_key if is_owner else shared.recipient_encrypted_aes_key
        if not key_blob:
            flash('Share key missing. Ask owner to re-share with decrypt permission.')
            return redirect(url_for('dashboard'))
        aes_key = decrypt_aes_key_with_rsa(key_blob, private_pem)
    except (ValueError, TypeError):
        flash('Decryption failed')
        return redirect(url_for('dashboard'))

    file_path = os.path.join(app.config['UPLOAD_FOLDER'], file_entry.stored_filename)
    with open(file_path, 'rb') as f:
        ciphertext = f.read()
    encrypted_data = {
        'ciphertext': ciphertext,
        'nonce': file_entry.nonce,
        'tag': file_entry.tag,
        'aes_key': aes_key
    }
    try:
        plaintext = decrypt_file_with_aes(encrypted_data)
    except (ValueError, TypeError):
        flash('Integrity check failed')
        return redirect(url_for('dashboard'))

    decrypted_hash = compute_file_hash(plaintext)
    if decrypted_hash != file_entry.file_hash:
        flash('Hash mismatch! File corrupted.')
        return redirect(url_for('dashboard'))
    public_pem = file_entry.owner.public_key.encode()
    if not verify_signature(file_entry.file_hash, file_entry.signature, public_pem):
        flash('Digital signature invalid!')
        return redirect(url_for('dashboard'))

    log_action(current_user.id, f"Decrypted file '{file_entry.original_filename}'")
    file_entry.download_count = (file_entry.download_count or 0) + 1
    file_entry.last_downloaded_at = datetime.utcnow()
    db.session.commit()
    return send_file(io.BytesIO(plaintext), as_attachment=True, download_name=file_entry.original_filename)

@app.route('/verify/<int:file_id>')
@login_required
def verify_file(file_id):
    file_entry = File.query.filter_by(id=file_id).first_or_404()
    if file_entry.user_id != current_user.id:
        abort(403)
    public_pem = current_user.public_key.encode()
    is_valid = verify_signature(file_entry.file_hash, file_entry.signature, public_pem)
    return jsonify({'filename': file_entry.original_filename, 'hash': file_entry.file_hash, 'signature_valid': is_valid})

@app.route('/search_by_hash', methods=['GET'])
@login_required
def search_by_hash():
    hash_query = request.args.get('hash', '').strip()
    if not hash_query:
        return jsonify([])

    # First, match canonical stored plaintext hashes.
    files = File.query.filter(File.file_hash.like(f"{hash_query}%"), File.user_id == current_user.id).all()
    results = [
        {
            'id': f.id,
            'name': f.original_filename,
            'hash': f.file_hash,
            'upload_date': f.upload_date.isoformat(),
            'hash_type': 'plaintext'
        }
        for f in files
    ]

    # Also support searching by encrypted file hash (.enc content downloaded from vault).
    existing_ids = {item['id'] for item in results}
    my_files = File.query.filter_by(user_id=current_user.id).all()
    for f in my_files:
        if f.id in existing_ids:
            continue
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], f.stored_filename)
        if not os.path.exists(file_path):
            continue
        try:
            with open(file_path, 'rb') as enc_file:
                encrypted_hash = compute_file_hash(enc_file.read())
            if encrypted_hash.startswith(hash_query):
                results.append(
                    {
                        'id': f.id,
                        'name': f.original_filename,
                        'hash': encrypted_hash,
                        'upload_date': f.upload_date.isoformat(),
                        'hash_type': 'encrypted'
                    }
                )
        except OSError:
            # Skip unreadable files instead of failing the whole search.
            continue

    return jsonify(results)

@app.route('/hash_tool', methods=['GET', 'POST'])
@login_required
def hash_tool():
    result = None
    if request.method == 'POST':
        if 'file' in request.files and request.files['file'].filename:
            file = request.files['file']
            data = file.read()
            result = compute_file_hash(data)
        elif 'text' in request.form and request.form['text'].strip():
            text = request.form['text'].strip()
            result = compute_file_hash(text.encode())
    return render_template('hash_tool.html', result=result)

@app.route('/hash_tool_ajax', methods=['POST'])
@login_required
def hash_tool_ajax():
    if 'file' in request.files and request.files['file'].filename:
        file = request.files['file']
        data = file.read()
        hash_val = hashlib.sha256(data).hexdigest()
        return jsonify({'hash': hash_val})
    elif 'text' in request.form and request.form['text'].strip():
        text = request.form['text'].strip()
        hash_val = hashlib.sha256(text.encode()).hexdigest()
        return jsonify({'hash': hash_val})
    return jsonify({'error': 'No input'}), 400

@app.route('/share/<int:file_id>', methods=['GET', 'POST'])
@login_required
def share_file(file_id):
    file_entry = File.query.filter_by(id=file_id, user_id=current_user.id).first_or_404()
    if request.method == 'POST':
        username = request.form['username'].strip()
        can_decrypt = 'can_decrypt' in request.form
        target_user = User.query.filter_by(username=username).first()
        if not target_user:
            flash('User not found')
        elif target_user.id == current_user.id:
            flash('Cannot share with yourself')
        else:
            recipient_wrapped_key = None
            if can_decrypt:
                owner_private_pem = get_user_private_key()
                if owner_private_pem is None:
                    flash('Session expired. Please login again before sharing.')
                    return redirect(url_for('login'))
                try:
                    raw_aes_key = decrypt_aes_key_with_rsa(file_entry.encrypted_aes_key, owner_private_pem)
                    recipient_wrapped_key = encrypt_aes_key_with_rsa(raw_aes_key, target_user.public_key.encode())
                except (ValueError, TypeError):
                    flash('Unable to prepare share key. Please try again.')
                    return redirect(url_for('dashboard'))

            existing = SharedFile.query.filter_by(file_id=file_id, shared_with_id=target_user.id).first()
            if existing:
                existing.can_decrypt = can_decrypt
                existing.recipient_encrypted_aes_key = recipient_wrapped_key if can_decrypt else None
                db.session.commit()
                log_action(current_user.id, f"Updated share permission for '{file_entry.original_filename}' with {username}")
                create_notification(target_user.id, f"Share permission updated for file '{file_entry.original_filename}' by {current_user.username}", kind='info')
                flash(f'Share permission updated for {username}')
            else:
                share = SharedFile(
                    file_id=file_id,
                    shared_by_id=current_user.id,
                    shared_with_id=target_user.id,
                    can_decrypt=can_decrypt,
                    recipient_encrypted_aes_key=recipient_wrapped_key
                )
                db.session.add(share)
                file_entry.share_count = (file_entry.share_count or 0) + 1
                db.session.commit()
                log_action(current_user.id, f"Shared file '{file_entry.original_filename}' with {username}")
                create_notification(target_user.id, f"'{current_user.username}' shared '{file_entry.original_filename}' with you", kind='success')
                try:
                    if target_user.email:
                        send_email_notification(
                            target_user.email,
                            'SecureFileVault: New Shared File',
                            f"{current_user.username} shared '{file_entry.original_filename}' with you."
                        )
                except Exception:
                    pass
                flash(f'File shared with {username}')
        return redirect(url_for('dashboard'))
    return render_template('share_file.html', file=file_entry)

@app.route('/share/update/<int:share_id>', methods=['POST'])
@login_required
def update_share(share_id):
    share = SharedFile.query.filter_by(id=share_id, shared_by_id=current_user.id).first_or_404()
    can_decrypt = request.form.get('can_decrypt') == '1'

    if can_decrypt:
        owner_private = get_user_private_key()
        if owner_private is None:
            flash('Session expired. Please login again before updating share permissions.')
            return redirect(url_for('login'))
        try:
            aes_key = decrypt_aes_key_with_rsa(share.file.encrypted_aes_key, owner_private)
            share.recipient_encrypted_aes_key = encrypt_aes_key_with_rsa(aes_key, share.granted_user.public_key.encode())
            share.can_decrypt = True
        except (ValueError, TypeError):
            flash('Unable to update share permission. Please try again.')
            return redirect(url_for('dashboard'))
    else:
        share.can_decrypt = False
        share.recipient_encrypted_aes_key = None

    db.session.commit()
    log_action(current_user.id, f"Updated share permission for '{share.file.original_filename}' with {share.granted_user.username}")
    flash(f"Updated share permission for {share.granted_user.username}")
    return redirect(url_for('dashboard'))

@app.route('/share/revoke/<int:share_id>', methods=['POST'])
@login_required
def revoke_share(share_id):
    share = SharedFile.query.filter_by(id=share_id, shared_by_id=current_user.id).first_or_404()
    recipient = share.granted_user.username
    recipient_id = share.shared_with_id
    filename = share.file.original_filename
    db.session.delete(share)
    db.session.commit()
    log_action(current_user.id, f"Revoked share of '{filename}' from {recipient}")
    create_notification(recipient_id, f"Your access to '{filename}' was revoked by {current_user.username}", kind='warning')
    flash(f"Revoked access for {recipient}")
    return redirect(url_for('dashboard'))

@app.route('/audit_log')
@login_required
def audit_log():
    query = AuditLog.query.filter_by(user_id=current_user.id)
    action_filter = request.args.get('action', '').strip()
    from_date = request.args.get('from_date', '').strip()
    to_date = request.args.get('to_date', '').strip()
    if action_filter:
        query = query.filter(AuditLog.action.ilike(f"%{action_filter}%"))
    if from_date:
        try:
            query = query.filter(AuditLog.timestamp >= datetime.fromisoformat(from_date))
        except ValueError:
            pass
    if to_date:
        try:
            query = query.filter(AuditLog.timestamp <= datetime.fromisoformat(to_date) + timedelta(days=1))
        except ValueError:
            pass
    logs = query.order_by(AuditLog.timestamp.desc()).limit(500).all()
    return render_template('audit_log.html', logs=logs)

@app.route('/audit_log/export.csv')
@login_required
def export_audit_log_csv():
    logs = AuditLog.query.filter_by(user_id=current_user.id).order_by(AuditLog.timestamp.desc()).all()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['timestamp', 'action', 'ip_address'])
    for log in logs:
        writer.writerow([log.timestamp.isoformat(), log.action, log.ip_address or ''])
    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': 'attachment; filename=audit_log.csv'}
    )

@app.route('/notifications/read/<int:notification_id>', methods=['POST'])
@login_required
def mark_notification_read(notification_id):
    note = Notification.query.filter_by(id=notification_id, user_id=current_user.id).first_or_404()
    note.read_at = datetime.utcnow()
    db.session.commit()
    return redirect(url_for('dashboard'))

@app.route('/notifications/read_all', methods=['POST'])
@login_required
def mark_all_notifications_read():
    Notification.query.filter_by(user_id=current_user.id, read_at=None).update({'read_at': datetime.utcnow()})
    db.session.commit()
    return redirect(url_for('dashboard'))

@app.route('/analytics')
@login_required
def analytics():
    total_files = File.query.filter_by(user_id=current_user.id).count()
    total_downloads = db.session.query(db.func.sum(File.download_count)).filter_by(user_id=current_user.id).scalar() or 0
    total_shares = db.session.query(db.func.sum(File.share_count)).filter_by(user_id=current_user.id).scalar() or 0
    top_downloaded = File.query.filter_by(user_id=current_user.id).order_by(File.download_count.desc()).limit(5).all()
    top_shared = File.query.filter_by(user_id=current_user.id).order_by(File.share_count.desc()).limit(5).all()
    recent_events = AuditLog.query.filter_by(user_id=current_user.id).order_by(AuditLog.timestamp.desc()).limit(10).all()
    return render_template(
        'analytics.html',
        total_files=total_files,
        total_downloads=total_downloads,
        total_shares=total_shares,
        top_downloaded=top_downloaded,
        top_shared=top_shared,
        recent_events=recent_events
    )

@app.route('/bulk_action', methods=['POST'])
@login_required
def bulk_action():
    file_ids = request.form.getlist('file_ids')
    action = request.form.get('action', '')
    if not file_ids:
        flash('No files selected.')
        return redirect(url_for('dashboard'))
    files = File.query.filter(File.id.in_(file_ids), File.user_id == current_user.id).all()
    if not files:
        flash('No valid files selected.')
        return redirect(url_for('dashboard'))

    if action == 'delete':
        for f in files:
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], f.stored_filename)
            if os.path.exists(file_path):
                os.remove(file_path)
            db.session.delete(f)
        db.session.commit()
        flash(f'Deleted {len(files)} file(s).')
    elif action == 'set_expiry':
        expiry_days = request.form.get('expiry_days', type=int)
        if expiry_days is None or expiry_days < 0:
            flash('Please provide a valid non-negative expiry days value.')
            return redirect(url_for('dashboard'))
        expiry_date = datetime.utcnow() + timedelta(days=expiry_days)
        for f in files:
            f.expiry_date = expiry_date
        db.session.commit()
        flash(f'Updated expiry for {len(files)} file(s).')
    elif action == 'share':
        username = request.form.get('share_username', '').strip()
        can_decrypt = request.form.get('bulk_can_decrypt') == '1'
        target_user = User.query.filter_by(username=username).first()
        if not target_user:
            flash('Recipient user not found for bulk share.')
            return redirect(url_for('dashboard'))
        if target_user.id == current_user.id:
            flash('Cannot bulk share with yourself.')
            return redirect(url_for('dashboard'))

        owner_private = get_user_private_key() if can_decrypt else None
        if can_decrypt and owner_private is None:
            flash('Session expired. Please login again before bulk sharing.')
            return redirect(url_for('login'))

        count = 0
        for f in files:
            recipient_wrapped_key = None
            if can_decrypt:
                try:
                    aes_key = decrypt_aes_key_with_rsa(f.encrypted_aes_key, owner_private)
                    recipient_wrapped_key = encrypt_aes_key_with_rsa(aes_key, target_user.public_key.encode())
                except (ValueError, TypeError):
                    continue
            existing = SharedFile.query.filter_by(file_id=f.id, shared_with_id=target_user.id).first()
            if existing:
                existing.can_decrypt = can_decrypt
                existing.recipient_encrypted_aes_key = recipient_wrapped_key if can_decrypt else None
            else:
                db.session.add(SharedFile(
                    file_id=f.id,
                    shared_by_id=current_user.id,
                    shared_with_id=target_user.id,
                    can_decrypt=can_decrypt,
                    recipient_encrypted_aes_key=recipient_wrapped_key
                ))
                f.share_count = (f.share_count or 0) + 1
            count += 1

        db.session.commit()
        if count:
            create_notification(target_user.id, f"{current_user.username} shared {count} file(s) with you", kind='success')
        flash(f'Bulk shared {count} file(s) with {username}.')
    else:
        flash('Unsupported bulk action.')
    return redirect(url_for('dashboard'))

@app.route('/versions/<int:file_id>')
@login_required
def file_versions(file_id):
    file_entry = File.query.filter_by(id=file_id, user_id=current_user.id).first_or_404()
    group_id = file_entry.version_group
    versions = File.query.filter_by(user_id=current_user.id, version_group=group_id).order_by(File.version_number.desc()).all() if group_id else [file_entry]
    return render_template('versions.html', versions=versions, current_file=file_entry)

@app.route('/versions/restore/<int:file_id>', methods=['POST'])
@login_required
def restore_version(file_id):
    file_entry = File.query.filter_by(id=file_id, user_id=current_user.id).first_or_404()
    if not file_entry.version_group:
        flash('No version group found for this file.')
        return redirect(url_for('dashboard'))
    File.query.filter_by(user_id=current_user.id, version_group=file_entry.version_group).update({'is_latest': False})
    file_entry.is_latest = True
    db.session.commit()
    flash(f"Restored version v{file_entry.version_number} for '{file_entry.original_filename}'.")
    return redirect(url_for('dashboard'))

@app.route('/backup/download')
@login_required
def backup_download():
    mem = io.BytesIO()
    db_path = get_database_path()
    with zipfile.ZipFile(mem, mode='w', compression=zipfile.ZIP_DEFLATED) as zf:
        if os.path.exists(db_path):
            zf.write(db_path, arcname='securefilevault.db')
        uploads_dir = app.config['UPLOAD_FOLDER']
        for root, _, files in os.walk(uploads_dir):
            for name in files:
                full_path = os.path.join(root, name)
                arc = os.path.join('uploads', os.path.relpath(full_path, uploads_dir))
                zf.write(full_path, arcname=arc)
    mem.seek(0)
    return send_file(mem, as_attachment=True, download_name='securefilevault_backup.zip', mimetype='application/zip')

@app.route('/backup/restore', methods=['POST'])
@login_required
def backup_restore():
    if 'backup_file' not in request.files:
        flash('No backup file provided.')
        return redirect(url_for('dashboard'))
    backup = request.files['backup_file']
    if not backup.filename.lower().endswith('.zip'):
        flash('Please upload a .zip backup file.')
        return redirect(url_for('dashboard'))
    data = io.BytesIO(backup.read())
    with zipfile.ZipFile(data, 'r') as zf:
        if 'securefilevault.db' in zf.namelist():
            zf.extract('securefilevault.db', path=app.instance_path)
        for member in zf.namelist():
            if member.startswith('uploads/') and not member.endswith('/'):
                target = os.path.join(app.config['UPLOAD_FOLDER'], os.path.relpath(member, 'uploads'))
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with zf.open(member) as src, open(target, 'wb') as dst:
                    dst.write(src.read())
    flash('Backup restored. Please restart the app to ensure DB state is refreshed.')
    return redirect(url_for('dashboard'))

@app.route('/download_encrypted/<int:file_id>')
@login_required
def download_encrypted(file_id):
    file_entry = File.query.filter_by(id=file_id, user_id=current_user.id).first_or_404()
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], file_entry.stored_filename)
    return send_file(file_path, as_attachment=True, download_name=f"{file_entry.original_filename}.enc")

@app.route('/preview/<int:file_id>')
@login_required
def preview_file(file_id):
    file_entry = File.query.filter_by(id=file_id).first_or_404()
    is_owner = file_entry.user_id == current_user.id
    shared = None
    if not is_owner:
        shared = SharedFile.query.filter_by(file_id=file_id, shared_with_id=current_user.id, can_decrypt=True).first()
    if not is_owner and not shared:
        abort(403)
    private_pem = get_user_private_key()
    if not private_pem:
        return jsonify({'error': 'Session expired'}), 401
    try:
        key_blob = file_entry.encrypted_aes_key if is_owner else shared.recipient_encrypted_aes_key
        if not key_blob:
            return jsonify({'success': False, 'error': 'Share key missing. Ask owner to re-share with decrypt permission.'})
        aes_key = decrypt_aes_key_with_rsa(key_blob, private_pem)
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], file_entry.stored_filename)
        with open(file_path, 'rb') as f:
            ciphertext = f.read()
        encrypted_data = {'ciphertext': ciphertext, 'nonce': file_entry.nonce, 'tag': file_entry.tag, 'aes_key': aes_key}
        plaintext = decrypt_file_with_aes(encrypted_data)
        mime_type = mimetypes.guess_type(file_entry.original_filename)[0] or 'application/octet-stream'
        if mime_type.startswith('image/'):
            return jsonify({
                'success': True,
                'filename': file_entry.original_filename,
                'render_mode': 'image',
                'mime_type': mime_type,
                'content_b64': base64.b64encode(plaintext).decode()
            })
        if mime_type == 'application/pdf':
            return jsonify({
                'success': True,
                'filename': file_entry.original_filename,
                'render_mode': 'pdf',
                'mime_type': mime_type,
                'content_b64': base64.b64encode(plaintext).decode()
            })
        try:
            content = plaintext.decode('utf-8')
            return jsonify({'success': True, 'content': content, 'filename': file_entry.original_filename, 'render_mode': 'text'})
        except UnicodeDecodeError:
            preview_b64 = base64.b64encode(plaintext[:512]).decode()
            return jsonify({
                'success': True,
                'filename': file_entry.original_filename,
                'is_binary': True,
                'render_mode': 'binary',
                'content': (
                    'Binary file detected; text preview is not available.\n\n'
                    f'Base64 preview (first 512 bytes):\n{preview_b64}'
                )
            })
    except (ValueError, TypeError):
        return jsonify({'success': False, 'error': 'Unable to decrypt/preview file'})

@app.route('/reverify_all')
@login_required
def reverify_all():
    files = File.query.filter_by(user_id=current_user.id).all()
    results = []
    public_pem = current_user.public_key.encode()
    for f in files:
        valid = verify_signature(f.file_hash, f.signature, public_pem)
        results.append({'name': f.original_filename, 'valid': valid})
    return jsonify(results)

@app.route('/delete_file/<int:file_id>', methods=['POST'])
@login_required
def delete_file(file_id):
    file_entry = File.query.filter_by(id=file_id, user_id=current_user.id).first_or_404()
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], file_entry.stored_filename)
    if os.path.exists(file_path):
        os.remove(file_path)
    db.session.delete(file_entry)
    db.session.commit()
    log_action(current_user.id, f"Deleted file '{file_entry.original_filename}'")
    flash(f'File "{file_entry.original_filename}" deleted successfully.')
    return redirect(url_for('dashboard'))

@app.route('/encrypt_tool', methods=['GET', 'POST'])
@login_required
def encrypt_tool():
    if request.method == 'POST':
        if 'file' not in request.files:
            flash('No file selected')
            return redirect(url_for('encrypt_tool'))
        file = request.files['file']
        if file.filename == '':
            flash('No file selected')
            return redirect(url_for('encrypt_tool'))
        if not allowed_file(file.filename):
            flash('Unsupported file type')
            return redirect(url_for('encrypt_tool'))
        file_data = file.read()
        if not file_data:
            flash('Empty file not allowed')
            return redirect(url_for('encrypt_tool'))
        aes_result = encrypt_file_with_aes(file_data)
        public_pem = current_user.public_key.encode()
        encrypted_aes_key = encrypt_aes_key_with_rsa(aes_result['aes_key'], public_pem)
        # Pack: len(encrypted_aes_key) + encrypted_aes_key + nonce + tag + ciphertext
        packed = struct.pack('>I', len(encrypted_aes_key)) + encrypted_aes_key + aes_result['nonce'] + aes_result['tag'] + aes_result['ciphertext']
        return send_file(
            io.BytesIO(packed),
            as_attachment=True,
            download_name=f"{secure_filename(file.filename)}.secure",
            mimetype='application/octet-stream'
        )
    return render_template('encrypt_tool.html')

@app.route('/decrypt_tool', methods=['GET', 'POST'])
@login_required
def decrypt_tool():
    if request.method == 'POST':
        if 'file' not in request.files:
            flash('No file selected')
            return redirect(url_for('decrypt_tool'))
        file = request.files['file']
        if file.filename == '':
            flash('No file selected')
            return redirect(url_for('decrypt_tool'))
        if not file.filename.lower().endswith('.secure'):
            flash('Please upload a .secure file')
            return redirect(url_for('decrypt_tool'))
        data = file.read()
        if len(data) < 4:
            flash('Invalid encrypted file format')
            return redirect(url_for('decrypt_tool'))
        aes_key_len = struct.unpack('>I', data[:4])[0]
        if len(data) < 4 + aes_key_len + 12 + 16:
            flash('Invalid encrypted file format')
            return redirect(url_for('decrypt_tool'))
        idx = 4
        encrypted_aes_key = data[idx:idx+aes_key_len]
        idx += aes_key_len
        nonce = data[idx:idx+12]
        idx += 12
        tag = data[idx:idx+16]
        idx += 16
        ciphertext = data[idx:]

        private_pem = get_user_private_key()
        if private_pem is None:
            flash('Session expired. Please login again.')
            return redirect(url_for('login'))

        try:
            aes_key = decrypt_aes_key_with_rsa(encrypted_aes_key, private_pem)
            encrypted_data = {'ciphertext': ciphertext, 'nonce': nonce, 'tag': tag, 'aes_key': aes_key}
            plaintext = decrypt_file_with_aes(encrypted_data)
            return send_file(
                io.BytesIO(plaintext),
                as_attachment=True,
                download_name="decrypted_" + file.filename.replace('.secure', ''),
                mimetype='application/octet-stream'
            )
        except (ValueError, TypeError):
            flash('Decryption failed: invalid key or corrupted file')
            return redirect(url_for('decrypt_tool'))
    return render_template('decrypt_tool.html')

if __name__ == '__main__':
    app.run(debug=os.environ.get('FLASK_ENV') == 'development')