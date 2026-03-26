from flask import Flask, render_template, request, redirect, url_for, flash, session
import hashlib
import os
import json
import time
import jwt 
import datetime
from functools import wraps

app = Flask(__name__)
app.secret_key = "richmond_secure_key" 
DB_FILE = "database.json"

# --- HELPER FUNCTIONS ---
def load_db():
    if not os.path.exists(DB_FILE): return {}
    with open(DB_FILE, "r") as f: return json.load(f)

def save_db(data):
    with open(DB_FILE, "w") as f: json.dump(data, f, indent=4)

# --- TASK 3: ADMIN DECORATOR ---
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if session.get('role') != 'admin':
            flash("Unauthorized! Admin access only.", "danger")
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated_function

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        db = load_db()
        if username in db:
            flash("Username already exists!", "danger")
        elif len(password) < 8:
            flash("Password too short!", "warning")
        else:
            salt = os.urandom(16)
            hashed_pw = hashlib.pbkdf2_hmac('sha512', password.encode(), salt, 125000)
            
            # DEFAULT ROLE: Always 'user'. Admin must promote them later.
            db[username] = {
                "salt": salt.hex(), 
                "hash": hashed_pw.hex(),
                "role": "user" 
            }
            save_db(db)
            flash(f"Registered successfully! Please login.", "success")
            return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'attempts' not in session: session['attempts'] = 0
    if 'lock_until' not in session: session['lock_until'] = 0

    current_time = time.time()
    if current_time < session['lock_until']:
        remaining = int(session['lock_until'] - current_time)
        flash(f"Locked! Try again in {remaining}s.", "danger")
        return render_template('login.html')

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        db = load_db()

        if username in db:
            stored_salt = bytes.fromhex(db[username]['salt'])
            stored_hash = db[username]['hash']
            user_role = db[username].get('role', 'user') 

            check_hash = hashlib.pbkdf2_hmac('sha512', password.encode(), stored_salt, 125000).hex()

            if check_hash == stored_hash:
                session['attempts'] = 0
                session['username'] = username
                session['role'] = user_role 

                # --- TASK 2: JWT GENERATION ---
                token_payload = {
                    'user': username,
                    'role': user_role,
                    'exp': datetime.datetime.utcnow() + datetime.timedelta(minutes=30)
                }
                token = jwt.encode(token_payload, app.secret_key, algorithm='HS256')
                session['jwt_token'] = token 

                return redirect(url_for('dashboard'))
        
        session['attempts'] += 1
        if session['attempts'] >= 3:
            session['lock_until'] = time.time() + 60
            session['attempts'] = 0
            flash("Too many attempts! Locked for 1 minute.", "danger")
        else:
            flash(f"Invalid! {3 - session['attempts']} attempts left.", "danger")

    return render_template('login.html')

@app.route('/dashboard')
def dashboard():
    if 'username' not in session:
        return redirect(url_for('login'))
    return render_template('dashboard.html', 
                           username=session['username'], 
                           role=session['role'], 
                           token=session['jwt_token'])

# --- NEW TASK 3: ADMIN USER MANAGEMENT ---
@app.route('/admin/manage')
@admin_required
def manage_users():
    db = load_db()
    return render_template('admin_users.html', all_users=db)

# --- ACTION: PROMOTE/DEMOTE USER ---
@app.route('/admin/toggle_role/<target_user>')
@admin_required
def toggle_role(target_user):
    db = load_db()
    if target_user in db:
        # Prevent admin from demoting themselves (Safety first!)
        if target_user == session['username']:
            flash("You cannot change your own role!", "warning")
        else:
            current_role = db[target_user].get('role', 'user')
            db[target_user]['role'] = 'admin' if current_role == 'user' else 'user'
            save_db(db)
            flash(f"Role of {target_user} updated!", "success")
    return redirect(url_for('manage_users'))

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))

if __name__ == '__main__':
    app.run(debug=True)