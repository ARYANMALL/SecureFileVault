from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from datetime import datetime

db = SQLAlchemy()

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=True)
    password_hash = db.Column(db.String(200), nullable=False)
    public_key = db.Column(db.Text, nullable=False)
    encrypted_private_key = db.Column(db.Text, nullable=False)
    failed_login_attempts = db.Column(db.Integer, default=0)
    lockout_until = db.Column(db.DateTime, nullable=True)
    files = db.relationship('File', backref='owner', lazy=True)
    shared_with_me = db.relationship('SharedFile', foreign_keys='SharedFile.shared_with_id', backref='granted_user', lazy=True)
    audit_logs = db.relationship('AuditLog', backref='user', lazy=True)
    notifications = db.relationship('Notification', backref='user', lazy=True, cascade='all, delete-orphan')

class File(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    original_filename = db.Column(db.String(255), nullable=False)
    version_group = db.Column(db.String(64), nullable=True)
    version_number = db.Column(db.Integer, default=1)
    is_latest = db.Column(db.Boolean, default=True)
    stored_filename = db.Column(db.String(255), nullable=False)
    file_hash = db.Column(db.String(64), nullable=False)
    signature = db.Column(db.LargeBinary, nullable=False)
    encrypted_aes_key = db.Column(db.LargeBinary, nullable=False)
    nonce = db.Column(db.LargeBinary, nullable=False)
    tag = db.Column(db.LargeBinary, nullable=False)
    upload_date = db.Column(db.DateTime, default=datetime.utcnow)
    download_count = db.Column(db.Integer, default=0)
    share_count = db.Column(db.Integer, default=0)
    last_downloaded_at = db.Column(db.DateTime, nullable=True)
    expiry_date = db.Column(db.DateTime, nullable=True)   # auto-delete after this
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    shared_files = db.relationship('SharedFile', backref='file', lazy=True, cascade='all, delete-orphan')

class SharedFile(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey('file.id'), nullable=False)
    shared_by_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)  # owner
    shared_with_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False) # recipient
    can_decrypt = db.Column(db.Boolean, default=True)
    recipient_encrypted_aes_key = db.Column(db.LargeBinary, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    action = db.Column(db.String(255), nullable=False)  # e.g., "Uploaded file X", "Decrypted file Y", "Shared file Z with W"
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    ip_address = db.Column(db.String(45))

class Notification(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    message = db.Column(db.String(255), nullable=False)
    kind = db.Column(db.String(30), default='info')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    read_at = db.Column(db.DateTime, nullable=True)