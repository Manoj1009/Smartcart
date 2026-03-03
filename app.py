from flask import Flask, render_template, request, redirect, session, flash
from flask_mail import Mail, Message
import sqlite3
import bcrypt
import random
import config
import os
from werkzeug.utils import secure_filename
import razorpay
import traceback
from flask import make_response
from utils.pdf_generator import generate_pdf
import uuid
import datetime
from datetime import datetime as dt

app = Flask(__name__)
app.secret_key = config.SECRET_KEY

razorpay_client = razorpay.Client(
    auth=(config.RAZORPAY_KEY_ID, config.RAZORPAY_KEY_SECRET)
)

# ---------------- EMAIL CONFIG ----------------
app.config['MAIL_SERVER'] = config.MAIL_SERVER
app.config['MAIL_PORT'] = config.MAIL_PORT
app.config['MAIL_USE_TLS'] = config.MAIL_USE_TLS
app.config['MAIL_USERNAME'] = config.MAIL_USERNAME
app.config['MAIL_PASSWORD'] = config.MAIL_PASSWORD
mail = Mail(app)

# ---------------- JINJA FILTERS ----------------
@app.template_filter('date')
def format_date(value, format='%d %b %Y'):
    if value is None:
        return ""
    if isinstance(value, str):
        try:
            # Handle standard SQLite format: YYYY-MM-DD HH:MM:SS
            value = dt.strptime(value, '%Y-%m-%d %H:%M:%S')
        except ValueError:
            try:
                # Handle YYYY-MM-DD
                value = dt.strptime(value, '%Y-%m-%d')
            except ValueError:
                return value
    return value.strftime(format)

# ---------------- UPLOAD FOLDERS ----------------
PRODUCT_UPLOAD_FOLDER = 'static/uploads/product_images'
ADMIN_UPLOAD_FOLDER = 'static/uploads/admin_profiles'
USER_UPLOAD_FOLDER = 'static/uploads/user_profiles'

# Auto-create upload folders
for folder in [PRODUCT_UPLOAD_FOLDER, ADMIN_UPLOAD_FOLDER, USER_UPLOAD_FOLDER]:
    os.makedirs(folder, exist_ok=True)

app.config['PRODUCT_UPLOAD_FOLDER'] = PRODUCT_UPLOAD_FOLDER
app.config['ADMIN_UPLOAD_FOLDER'] = ADMIN_UPLOAD_FOLDER
app.config['USER_UPLOAD_FOLDER'] = USER_UPLOAD_FOLDER

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


# ---------------- DB CONNECTION ----------------
def get_db_connection():
    conn = sqlite3.connect(config.DB_PATH, detect_types=sqlite3.PARSE_DECLTYPES)
    conn.row_factory = sqlite3.Row  # This enables dictionary-like access to rows
    return conn


def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # admin table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS admin (
        admin_id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        profile_image TEXT,
        reset_token TEXT
    )
    ''')
    
    # users table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS users (
        user_id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        profile_image TEXT,
        phone TEXT,
        address TEXT,
        reset_token TEXT
    )
    ''')
    
    # products table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS products (
        product_id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        description TEXT,
        category TEXT,
        price REAL NOT NULL,
        image TEXT,
        admin_id INTEGER,
        stock INTEGER DEFAULT 0,
        is_active INTEGER DEFAULT 1,
        FOREIGN KEY (admin_id) REFERENCES admin (admin_id)
    )
    ''')
    
    # orders table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS orders (
        order_id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        admin_id INTEGER,
        razorpay_order_id TEXT,
        razorpay_payment_id TEXT,
        amount REAL NOT NULL,
        payment_status TEXT,
        address TEXT,
        city TEXT,
        pincode TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users (user_id),
        FOREIGN KEY (admin_id) REFERENCES admin (admin_id)
    )
    ''')
    
    # order_items table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS order_items (
        order_item_id INTEGER PRIMARY KEY AUTOINCREMENT,
        order_id INTEGER,
        product_id INTEGER,
        product_name TEXT,
        quantity INTEGER NOT NULL,
        price REAL NOT NULL,
        FOREIGN KEY (order_id) REFERENCES orders (order_id),
        FOREIGN KEY (product_id) REFERENCES products (product_id)
    )
    ''')
    
    conn.commit()
    conn.close()

# Initialize DB on startup
init_db()


# ================================================================
# ROUTE 1: HOME → redirect to user dashboard or login
# ================================================================
@app.route('/')
def index():
    if 'user_id' in session:
        return redirect('/user-dashboard')
    return redirect('/user-login')


# ================================================================
# ROUTE 2: ADMIN SIGNUP (send OTP)
# ================================================================
@app.route('/admin-signup', methods=['GET', 'POST'])
def admin_signup():
    if request.method == "GET":
        return render_template("admin/admin_signup.html")

    name = request.form['name']
    email = request.form['email']

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT admin_id FROM admin WHERE email=?", (email,))
    existing_admin = cursor.fetchone()
    cursor.close()
    conn.close()

    if existing_admin:
        flash("This email is already registered. Please login instead.", "danger")
        return redirect('/admin-signup')

    session['signup_name'] = name
    session['signup_email'] = email
    otp = random.randint(100000, 999999)
    session['otp'] = otp

    try:
        message = Message(
            subject="SmartCart Admin OTP",
            sender=config.MAIL_USERNAME,
            recipients=[email]
        )
        message.body = f"Your OTP for SmartCart Admin Registration is: {otp}"
        mail.send(message)
        flash("OTP sent to your email!", "success")
    except Exception as e:
        flash(f"Could not send email: {str(e)}", "danger")

    return redirect('/verify-otp')


# ================================================================
# ROUTE 3: VERIFY OTP
# ================================================================
@app.route('/verify-otp', methods=['GET'])
def verify_otp_get():
    return render_template("admin/verify_otp.html")


@app.route('/verify-otp', methods=['POST'])
def verify_otp_post():
    user_otp = request.form['otp']
    password = request.form['password']

    if str(session.get('otp')) != str(user_otp):
        flash("Invalid OTP. Try again!", "danger")
        return redirect('/verify-otp')

    hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO admin (name, email, password) VALUES (?, ?, ?)",
            (session['signup_name'], session['signup_email'], hashed_password)
        )
        conn.commit()
    except Exception as e:
        conn.rollback()
        flash(f"Error creating admin: {str(e)}", "danger")
        return redirect('/admin-signup')
    finally:
        cursor.close()
        conn.close()

    session.pop('otp', None)
    session.pop('signup_name', None)
    session.pop('signup_email', None)

    flash("Admin Registered Successfully!", "success")
    return redirect('/admin-login')


# ================================================================
# ROUTE 4: ADMIN LOGIN
# ================================================================
@app.route('/admin-login', methods=['GET', 'POST'])
def admin_login():
    if request.method == 'GET':
        return render_template("admin/admin_login.html")

    email = request.form['email']
    password = request.form['password']

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM admin WHERE email=?", (email,))
    admin = cursor.fetchone()
    cursor.close()
    conn.close()

    if admin is None:
        flash("Email not found! Please register first.", "danger")
        return redirect('/admin-login')

    stored_hashed_password = admin['password']
    if isinstance(stored_hashed_password, str):
        stored_hashed_password = stored_hashed_password.encode('utf-8')

    if not bcrypt.checkpw(password.encode('utf-8'), stored_hashed_password):
        flash("Incorrect password! Try again.", "danger")
        return redirect('/admin-login')

    session['admin_id'] = admin['admin_id']
    session['admin_name'] = admin['name']
    session['admin_email'] = admin['email']
    session['admin_profile_image'] = admin['profile_image']

    flash("Login Successful!", "success")
    return redirect('/admin-dashboard')


# ================================================================
# ROUTE 5: ADMIN DASHBOARD
# ================================================================
@app.route('/admin-dashboard')
def admin_dashboard():
    if 'admin_id' not in session:
        flash("Please login to access dashboard!", "danger")
        return redirect('/admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT COUNT(*) as cnt FROM products WHERE admin_id=?",(session['admin_id'],)
        )
    total_products = cursor.fetchone()['cnt']

    cursor.execute("SELECT COUNT(*) as cnt FROM orders WHERE admin_id=?",(session['admin_id'],))
    total_orders = cursor.fetchone()['cnt']

    cursor.execute("SELECT COUNT(*) as cnt FROM users")
    total_users = cursor.fetchone()['cnt']

    cursor.execute("SELECT COALESCE(SUM(amount), 0) as total FROM orders WHERE payment_status='paid'")
    total_revenue = cursor.fetchone()['total']

    cursor.execute("""
        SELECT o.*, u.name as user_name FROM orders o
        LEFT JOIN users u ON o.user_id = u.user_id
        WHERE o.admin_id=?
        ORDER BY o.created_at DESC LIMIT 5
    """,(session['admin_id'],))
    recent_orders = cursor.fetchall()

    cursor.execute("SELECT * FROM products WHERE admin_id=? ORDER BY product_id DESC LIMIT 8",(session['admin_id'],))
    recent_products = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template("admin/dashboard.html",admin_name=session['admin_name'],total_products=total_products,total_orders=total_orders,total_users=total_users,total_revenue=total_revenue,recent_orders=recent_orders,recent_products=recent_products)


# ================================================================
# ROUTE 6: ADMIN LOGOUT
# ================================================================
@app.route('/admin-logout')
def admin_logout():
    session.pop('admin_id', None)
    session.pop('admin_name', None)
    session.pop('admin_email', None)
    session.pop('admin_profile_image', None)
    flash("Logged out successfully.", "success")
    return redirect('/admin-login')


# ================================================================
# ROUTE 7 & 8: ADD PRODUCT
# ================================================================
# @app.route('/admin/add-item', methods=['GET'])
# def add_item_page():
#     if 'admin_id' not in session:
#         flash("Please login first!", "danger")
#         return redirect('/admin-login')
#     return render_template("admin/add_item.html")


@app.route('/admin/add-item', methods=['GET','POST'])
def add_item():
    if 'admin_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/admin-login')
    if request.method == 'GET':
        return render_template("admin/add_item.html")

    name = request.form['name']
    description = request.form['description']
    category = request.form['category']
    price = request.form['price']
    stock= request.form.get('stock',0)
    image_file = request.files['image']

    if not name or not description or not category or not price:
        flash("All fields are required!", "danger")
        return redirect('/admin/add-item')

    if image_file.filename == "":
        flash("Please upload a product image!", "danger")
        return redirect('/admin/add-item')

    if not allowed_file(image_file.filename):
        flash("Invalid file type! Please upload PNG, JPG, or GIF.", "danger")
        return redirect('/admin/add-item')

    # filename = secure_filename(image_file.filename)
    ext = image_file.filename.rsplit('.', 1)[1].lower()
    filename = f"{uuid.uuid4().hex}.{ext}"
    image_path = os.path.join(app.config['PRODUCT_UPLOAD_FOLDER'], filename)
    image_file.save(image_path)
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO products (name, description, category, price, image, admin_id, stock, is_active) VALUES (?, ?, ?, ?, ?, ?, ?, 1)",
            (name, description, category, price, filename, session['admin_id'], stock)
        )
        conn.commit()
        flash("Product added successfully!", "success")
    except Exception as e:
        conn.rollback()
        if os.path.exists(image_path):
         flash(f"Error adding product: {str(e)}", "danger")
    finally:
        cursor.close()
        conn.close()

    return redirect('/admin/add-item')
# ================================================================
# ROUTE 9: ITEM LIST (admin)
# ================================================================
@app.route('/admin/item-list')
def item_list():
    if 'admin_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/admin-login')

    search = request.args.get('search', '')
    category_filter = request.args.get('category', '')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT DISTINCT category FROM products ORDER BY category")
    categories = cursor.fetchall()

    query = "SELECT * FROM products WHERE admin_id=?"
    params = [session['admin_id']]

    if search:
        query += " AND name LIKE ?"
        params.append("%" + search + "%")
    
    if category_filter:
        query += " AND category = ?"
        params.append(category_filter)

    query += " ORDER BY product_id DESC"
    cursor.execute(query, params)
    products = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template("admin/item_list.html", products=products, categories=categories)
# ================================================================
# ROUTE 10: VIEW ITEM
# ================================================================
@app.route('/admin/view-item/<int:item_id>')
def view_item(item_id):
    if 'admin_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM products WHERE product_id = ? AND admin_id = ?", (item_id,session['admin_id']))
    product = cursor.fetchone()
    cursor.close()
    conn.close()

    if not product:
        flash("Product not found!", "danger")
        return redirect('/admin/item-list')

    return render_template("admin/view_item.html", product=product)
# ================================================================
# ROUTE 11 & 12: UPDATE ITEM
# ================================================================
@app.route('/admin/update-item/<int:item_id>', methods=['GET'])
def update_item_page(item_id):
    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM products WHERE product_id = ? AND admin_id = ?", (item_id,session['admin_id']))
    product = cursor.fetchone()
    cursor.close()
    conn.close()

    if not product:
        flash("Product not found!", "danger")
        return redirect('/admin/item-list')

    return render_template("admin/update_item.html", product=product)
@app.route('/admin/update-item/<int:item_id>', methods=['GET','POST'])
def update_item(item_id):
    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    name = request.form['name']
    description = request.form['description']
    category = request.form['category']
    price = request.form['price']
    new_image = request.files['image']
    stock = request.form['stock']
    is_active = request.form.get('is_active')

    # 🔥 AUTO HIDE LOGIC
    if int(stock) <= 0:
      is_active = 0
    else:
     is_active = 1 if is_active else 0

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM products WHERE product_id = ? AND admin_id = ?", (item_id,session['admin_id']))
    product = cursor.fetchone()

    if not product:
        cursor.close()
        conn.close()
        flash("Product not found!", "danger")
        return redirect('/admin/item-list')

    old_image_name = product['image']

    if new_image and new_image.filename != "" and allowed_file(new_image.filename):
        new_filename = secure_filename(new_image.filename)
        new_image_path = os.path.join(app.config['PRODUCT_UPLOAD_FOLDER'], new_filename)
        new_image.save(new_image_path)

        old_image_path = os.path.join(app.config['PRODUCT_UPLOAD_FOLDER'], old_image_name)
        if os.path.exists(old_image_path):
            os.remove(old_image_path)

        final_image_name = new_filename
    else:
        final_image_name = old_image_name

    try:
        cursor.execute("""
            UPDATE products
            SET name=?, description=?, category=?, price=?, image=?, stock=?, is_active=?
            WHERE product_id=?
        """, (name, description, category, price, final_image_name, stock, is_active, item_id))
        conn.commit()
        flash("Product updated successfully!", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Error updating product: {str(e)}", "danger")
    finally:
        cursor.close()
        conn.close()

    return redirect('/admin/item-list')


# ================================================================
# ROUTE 13: DELETE ITEM
# ================================================================
@app.route('/admin/delete-item/<int:item_id>', methods=['POST'])
def delete_item(item_id):
    if 'admin_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    try:
        # Check product belongs to this admin
        cursor.execute(
            "SELECT * FROM products WHERE product_id=? AND admin_id=?",
            (item_id, session['admin_id'])
        )
        product = cursor.fetchone()

        if not product:
            flash("Product not found or unauthorized!", "danger")
            return redirect('/admin/item-list')
        
        if product['image']:
         image_path = os.path.join(app.config['PRODUCT_UPLOAD_FOLDER'], product['image'])
        if os.path.exists(image_path):
         os.remove(image_path)



        # 🔥 Permanent Delete
        cursor.execute(
            "DELETE FROM products WHERE product_id=?",
            (item_id,)
        )
        conn.commit()

        flash("Product deleted permanently!", "success")

    except Exception as e:
        conn.rollback()
        flash("Error deleting product!", "danger")

    finally:
        cursor.close()
        conn.close()

    return redirect('/admin/item-list')
  

# ================================================================
# ROUTE 14 & 15: ADMIN PROFILE
# ================================================================
@app.route('/admin/profile', methods=['GET'])
def admin_profile():
    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM admin WHERE admin_id = ?", (session['admin_id'],))
    admin = cursor.fetchone()
    cursor.close()
    conn.close()

    return render_template("admin/admin_profile.html", admin=admin)


@app.route('/admin/profile', methods=['POST'])
def admin_profile_update():
    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    admin_id = session['admin_id']
    name = request.form['name']
    email = request.form['email']
    new_password = request.form.get('password', '')
    new_image = request.files.get('profile_image')

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM admin WHERE admin_id = ?", (admin_id,))
    admin = cursor.fetchone()
    old_image_name = admin['profile_image']

    hashed_password = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt()) if new_password else admin['password']

    if new_image and new_image.filename != "" and allowed_file(new_image.filename):
        new_filename = secure_filename(new_image.filename)
        image_path = os.path.join(app.config['ADMIN_UPLOAD_FOLDER'], new_filename)
        new_image.save(image_path)

        if old_image_name:
            old_path = os.path.join(app.config['ADMIN_UPLOAD_FOLDER'], old_image_name)
            if os.path.exists(old_path):
                os.remove(old_path)

        final_image_name = new_filename
    else:
        final_image_name = old_image_name

    try:
        cursor.execute("""
            UPDATE admin SET name=?, email=?, password=?, profile_image=? WHERE admin_id=?
        """, (name, email, hashed_password, final_image_name, admin_id))
        conn.commit()

        session['admin_name'] = name
        session['admin_email'] = email
        session['admin_profile_image'] = final_image_name

        flash("Profile updated successfully!", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Error updating profile: {str(e)}", "danger")
    finally:
        cursor.close()
        conn.close()

    return redirect('/admin/profile')


# ================================================================
# ROUTE: ADMIN ALL ORDERS
# ================================================================
@app.route('/admin/order/<int:order_id>')
def admin_order_detail(order_id):
    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT o.*, u.name as user_name, u.email as user_email
        FROM orders o
        LEFT JOIN users u ON o.user_id = u.user_id
        WHERE o.order_id=? AND o.admin_id=?
        # ORDER BY o.created_at DESC
    """,(order_id,session['admin_id'],))
    order = cursor.fetchone()
    if not order:
        flash("Order not found!","danger")
        return redirect('/admin/orders')
    cursor.execute("""
        SELECT oi.*, p.image 
        FROM order_items oi
        LEFT JOIN products p ON oi.product_id = p.product_id
        WHERE oi.order_id=?
    """, (order_id,))
    items = cursor.fetchall()
    cursor.close()
    conn.close()

    return render_template("admin/order_detail.html", order=order , items=items)

# ================================================================
# ROUTE 16: USER REGISTRATION
# ================================================================
@app.route('/user-register', methods=['GET', 'POST'])
def user_register():
    if request.method == 'GET':
        return render_template("user/user_register.html")

    name = request.form['name']
    email = request.form['email']
    password = request.form['password']

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE email=?", (email,))
    existing_user = cursor.fetchone()

    if existing_user:
        cursor.close()
        conn.close()
        flash("Email already registered! Please login.", "danger")
        return redirect('/user-register')

    hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

    try:
        cursor.execute(
            "INSERT INTO users (name, email, password) VALUES (?, ?, ?)",
            (name, email, hashed_password)
        )
        conn.commit()
        flash("Registration successful! Please login.", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Error during registration: {str(e)}", "danger")
    finally:
        cursor.close()
        conn.close()

    return redirect('/user-login')


# ================================================================
# ROUTE 17: USER LOGIN
# ================================================================
@app.route('/user-login', methods=['GET', 'POST'])
def user_login():
    if request.method == 'GET':
        return render_template("user/user_login.html")

    email = request.form['email']
    password = request.form['password']

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE email=?", (email,))
    user = cursor.fetchone()
    cursor.close()
    conn.close()

    if not user:
        flash("Email not found! Please register.", "danger")
        return redirect('/user-login')

    stored_password = user['password']
    if isinstance(stored_password, str):
        stored_password = stored_password.encode('utf-8')

    if not bcrypt.checkpw(password.encode('utf-8'), stored_password):
        flash("Incorrect password!", "danger")
        return redirect('/user-login')

    session['user_id'] = user['user_id']
    session['user_name'] = user['name']
    session['user_email'] = user['email']
    session['user_profile_image'] = user['profile_image']

    flash("Login successful!", "success")
    return redirect('/user-dashboard')


# ================================================================
# ROUTE 18: USER DASHBOARD
# ================================================================
@app.route('/user-dashboard')
def user_dashboard():
    if 'user_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/user-login')

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM products WHERE is_active = 1 AND stock > 0 ORDER BY product_id DESC LIMIT 8")
    featured_products = cursor.fetchall()
    cursor.close()
    conn.close()
    cart=session.get('cart', [])
    return render_template("user/user_home.html",user_name=session['user_name'],featured_products=featured_products,cart=cart)
# ================================================================
# ROUTE 19: USER LOGOUT
# ================================================================
@app.route('/user-logout')
def user_logout():
    session.pop('user_id', None)
    session.pop('user_name', None)
    session.pop('user_email', None)
    session.pop('user_profile_image', None)
    session.pop('cart', None)
    flash("Logged out successfully!", "success")
    return redirect('/user-login')


# ================================================================
# ROUTE 20: USER PRODUCTS
# ================================================================
@app.route('/user/products')
def user_products():
    if 'user_id' not in session:
        flash("Please login to view products!", "danger")
        return redirect('/user-login')

    search = request.args.get('search', '')
    category_filter = request.args.get('category', '')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT DISTINCT category FROM products ORDER BY category")
    categories = cursor.fetchall()

    # 🔥 DATA RECOVERY PATCH: Ensure existing products with stock are active
    cursor.execute("UPDATE products SET is_active = 1 WHERE is_active IS NULL OR (is_active = 0 AND stock > 0)")
    conn.commit()

    query = "SELECT * FROM products WHERE is_active = 1 AND stock > 0"
    params = []

    if search:
        query += " AND (name LIKE ? OR description LIKE ?)"
        params.append("%" + search + "%")
        params.append("%" + search + "%")

    if category_filter:
        query += " AND category = ?"
        params.append(category_filter)

    query += " ORDER BY product_id DESC"
    cursor.execute(query, params)
    products = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template("user/user_products.html", products=products, categories=categories)


# ================================================================
# ROUTE 21: USER PRODUCT DETAILS
# ================================================================
@app.route('/user/product/<int:product_id>')
def user_product_details(product_id):
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM products WHERE product_id = ?", (product_id,))
    product = cursor.fetchone()
    cursor.close()
    conn.close()

    if not product:
        flash("Product not found!", "danger")
        return redirect('/user/products')

    return render_template("user/product_details.html", product=product)


# ================================================================
# ROUTE 22: ADD TO CART
# ================================================================
@app.route('/user/add-to-cart/<int:product_id>')
def add_to_cart(product_id):
    if 'user_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/user-login')

    if 'cart' not in session:
        session['cart'] = {}

    cart = session['cart']

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM products WHERE product_id=?", (product_id,))
    product = cursor.fetchone()
    cursor.close()
    conn.close()

    if not product:
        flash("Product not found.", "danger")
        return redirect('/user/products')

    if product['stock'] <= 0 or product['is_active'] == 0:
        flash("Product is out of stock!", "danger")
        return redirect('/user/products')

    pid = str(product_id)

    if pid in cart:
        cart[pid]['quantity'] += 1
    else:
        cart[pid] = {
            'name': product['name'],
            'price': float(product['price']),
            'image': product['image'],
            'quantity': 1
        }

    session['cart'] = cart
    session.modified = True

    flash("Item added to cart!", "success")
    return redirect('/user/cart')


# ================================================================
# ROUTE 23: VIEW CART
# ================================================================
@app.route('/user/cart')
def view_cart():
    if 'user_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/user-login')

    cart = session.get('cart', {})
    grand_total = sum(item['price'] * item['quantity'] for item in cart.values())

    return render_template("user/cart.html", cart=cart, grand_total=grand_total)


# ================================================================
# ROUTE 24 & 25: INCREASE / DECREASE QUANTITY
# ================================================================
@app.route('/user/cart/increase/<pid>')
def increase_quantity(pid):
    cart = session.get('cart', {})
    if pid in cart:
        cart[pid]['quantity'] += 1
    session['cart'] = cart
    session.modified = True
    return redirect('/user/cart')


@app.route('/user/cart/decrease/<pid>')
def decrease_quantity(pid):
    cart = session.get('cart', {})
    if pid in cart:
        cart[pid]['quantity'] -= 1
        if cart[pid]['quantity'] <= 0:
            cart.pop(pid)
    session['cart'] = cart
    session.modified = True
    return redirect('/user/cart')


# ================================================================
# ROUTE 26: REMOVE FROM CART
# ================================================================
@app.route('/user/cart/remove/<pid>')
def remove_from_cart(pid):
    cart = session.get('cart', {})
    if pid in cart:
        cart.pop(pid)
    session['cart'] = cart
    session.modified = True
    flash("Item removed!", "success")
    return redirect('/user/cart')


# ================================================================
# ROUTE 27: CREATE RAZORPAY ORDER
# ================================================================
@app.route('/user/pay', methods=['POST'])
def user_pay():
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    cart = session.get('cart', {})
    if not cart:
        flash("Your cart is empty!", "danger")
        return redirect('/user/products')
        
    # ✅ 1. Get address from cart form
    address = request.form.get('address')
    city = request.form.get('city')
    pincode = request.form.get('pincode')

    # ✅ 2. Validate
    if not address or not city or not pincode:
        flash("Please enter complete shipping details!", "danger")
        return redirect('/user/cart')

    # ✅ 3. Store temporarily in session
    session['shipping_address'] = address
    session['shipping_city'] = city
    session['shipping_pincode'] = pincode


    total_amount = sum(item['price'] * item['quantity'] for item in cart.values())
    razorpay_amount = int(total_amount * 100)

    razorpay_order = razorpay_client.order.create({
        "amount": razorpay_amount,
        "currency": "INR",
        "payment_capture": "1"
    })

    session['razorpay_order_id'] = razorpay_order['id']

    return render_template(
        "user/payment.html",
        amount=total_amount,
        key_id=config.RAZORPAY_KEY_ID,
        order_id=razorpay_order['id']
    )


# ================================================================
# ROUTE 28: VERIFY PAYMENT
# ================================================================
@app.route('/verify-payment', methods=['POST'])
def verify_payment():
    if 'user_id' not in session:
        flash("Please login to complete the payment.", "danger")
        return redirect('/user-login')

    razorpay_payment_id = request.form.get('razorpay_payment_id')
    razorpay_order_id = request.form.get('razorpay_order_id')
    razorpay_signature = request.form.get('razorpay_signature')

    if not (razorpay_payment_id and razorpay_order_id and razorpay_signature):
        flash("Payment verification failed (missing data).", "danger")
        return redirect('/user/cart')

    payload = {
        'razorpay_order_id': razorpay_order_id,
        'razorpay_payment_id': razorpay_payment_id,
        'razorpay_signature': razorpay_signature
    }

    try:
        razorpay_client.utility.verify_payment_signature(payload)
    except Exception as e:
        app.logger.error("Razorpay verification failed: %s", str(e))
        flash("Payment verification failed. Please contact support.", "danger")
        return redirect('/user/cart')

    user_id = session['user_id']
    cart = session.get('cart', {})

    if not cart:
        flash("Cart is empty. Cannot create order.", "danger")
        return redirect('/user/products')

    total_amount = sum(item['price'] * item['quantity'] for item in cart.values())

    conn = get_db_connection()
    cursor = conn.cursor()
    # Get admin_id from first product in cart
    first_pid = int(list(cart.keys())[0])
    cursor.execute("SELECT admin_id FROM products WHERE product_id=?", (first_pid,))
    admin_data = cursor.fetchone()
    admin_id = admin_data['admin_id']

    try:
        cursor.execute("""
            INSERT INTO orders (user_id, admin_id, razorpay_order_id, razorpay_payment_id, amount, payment_status, address, city, pincode)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (user_id, admin_id, razorpay_order_id, razorpay_payment_id, total_amount, 'paid',session.get('shipping_address',None),session.get('shipping_city',None),session.get('shipping_pincode',None)))

        order_db_id = cursor.lastrowid

        for pid_str, item in cart.items():
            product_id = int(pid_str)
            cursor.execute("""
                INSERT INTO order_items (order_id, product_id, product_name, quantity, price)
                VALUES (?, ?, ?, ?, ?)
            """, (order_db_id, product_id, item['name'], item['quantity'], item['price']))
            cursor.execute("""UPDATE products SET stock = stock - ? WHERE product_id = ? """, (item['quantity'], product_id))
        conn.commit()
        session.pop('cart', None)
        session.pop('razorpay_order_id', None)

        flash("Payment successful and order placed!", "success")
        return redirect(f"/user/order-success/{order_db_id}")

    except Exception as e:
        conn.rollback()
        app.logger.error("Order storage failed: %s\n%s", str(e), traceback.format_exc())
        flash("There was an error saving your order. Contact support.", "danger")
        return redirect('/user/cart')
    finally:
        cursor.close()
        conn.close()


# ================================================================
# ROUTE 29: ORDER SUCCESS
# ================================================================
@app.route('/user/order-success/<int:order_db_id>')
def order_success(order_db_id):
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM orders WHERE order_id=? AND user_id=?", (order_db_id, session['user_id']))
    order = cursor.fetchone()

    cursor.execute("SELECT * FROM order_items WHERE order_id=?", (order_db_id,))
    items = cursor.fetchall()

    cursor.close()
    conn.close()

    if not order:
        flash("Order not found.", "danger")
        return redirect('/user/products')

    return render_template("user/order_success.html", order=order, items=items)


# ================================================================
# ROUTE 30: MY ORDERS
# ================================================================
@app.route('/user/my-orders')
def my_orders():
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM orders WHERE user_id=? ORDER BY created_at DESC", (session['user_id'],))
    orders = cursor.fetchall()
    cursor.close()
    conn.close()

    return render_template("user/my_orders.html", orders=orders)


# ================================================================
# ROUTE 31: DOWNLOAD INVOICE PDF (with customer details)
# ================================================================
@app.route("/user/download-invoice/<int:order_id>")
def download_invoice(order_id):
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    # Fetch order
    cursor.execute("SELECT * FROM orders WHERE order_id=? AND user_id=?",
                   (order_id, session['user_id']))
    order = cursor.fetchone()

    # Fetch order items
    cursor.execute("SELECT * FROM order_items WHERE order_id=?", (order_id,))
    items = cursor.fetchall()

    # Fetch customer details
    cursor.execute("SELECT * FROM users WHERE user_id=?", (session['user_id'],))
    customer = cursor.fetchone()

    cursor.close()
    conn.close()

    if not order:
        flash("Order not found.", "danger")
        return redirect('/user/my-orders')

    # Render invoice HTML with customer details
    html = render_template("user/invoice.html", order=order, items=items, customer=customer)

    pdf = generate_pdf(html)
    if not pdf:
        flash("Error generating PDF", "danger")
        return redirect('/user/my-orders')

    response = make_response(pdf.getvalue())
    response.headers['Content-Type'] = 'application/pdf'
    response.headers['Content-Disposition'] = f"attachment; filename=invoice_{order_id}.pdf"

    return response


# ================================================================
# ROUTE: USER PROFILE
# ================================================================
@app.route('/user/profile', methods=['GET'])
def user_profile():
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE user_id = ?", (session['user_id'],))
    user = cursor.fetchone()
    cursor.close()
    conn.close()

    return render_template("user/user_profile.html", user=user)


@app.route('/user/profile', methods=['POST'])
def user_profile_update():
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    user_id = session['user_id']
    name = request.form['name']
    email = request.form['email']
    phone = request.form.get('phone', '')
    address = request.form.get('address', '')
    new_password = request.form.get('password', '')
    new_image = request.files.get('profile_image')

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE user_id = ?", (user_id,))
    user = cursor.fetchone()
    old_image_name = user['profile_image']

    hashed_password = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt()) if new_password else user['password']

    if new_image and new_image.filename != "" and allowed_file(new_image.filename):
        new_filename = secure_filename(new_image.filename)
        image_path = os.path.join(app.config['USER_UPLOAD_FOLDER'], new_filename)
        new_image.save(image_path)

        if old_image_name:
            old_path = os.path.join(app.config['USER_UPLOAD_FOLDER'], old_image_name)
            if os.path.exists(old_path):
                os.remove(old_path)

        final_image_name = new_filename
    else:
        final_image_name = old_image_name

    try:
        cursor.execute("""
            UPDATE users SET name=?, email=?, password=?, phone=?, address=?, profile_image=?
            WHERE user_id=?
        """, (name, email, hashed_password, phone, address, final_image_name, user_id))
        conn.commit()

        session['user_name'] = name
        session['user_email'] = email
        session['user_profile_image'] = final_image_name

        flash("Profile updated successfully!", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Error updating profile: {str(e)}", "danger")
    finally:
        cursor.close()
        conn.close()

    return redirect('/user/profile')


# ================================================================
# ROUTE 32 & 33: ADMIN FORGOT / RESET PASSWORD
# ================================================================
@app.route('/admin-forgot-password', methods=['GET', 'POST'])
def admin_forgot_password():
    if request.method == 'GET':
        return render_template("admin/admin_forgot_password.html")

    email = request.form['email']
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM admin WHERE email=?", (email,))
    admin = cursor.fetchone()

    if not admin:
        flash("Email not found!", "danger")
        return redirect('/admin-forgot-password')

    token = os.urandom(24).hex()
    cursor.execute("UPDATE admin SET reset_token=? WHERE email=?", (token, email))
    conn.commit()
    cursor.close()
    conn.close()

    reset_link = f"http://127.0.0.1:5000/admin-reset-password/{token}"
    try:
        message = Message(
            subject="Admin Password Reset - SmartCart",
            sender=config.MAIL_USERNAME,
            recipients=[email]
        )
        message.body = f"Click here to reset your password:\n{reset_link}"
        mail.send(message)
        flash("Reset link sent to your email!", "success")
    except Exception as e:
        flash(f"Could not send email: {str(e)}", "danger")

    return redirect('/admin-login')


@app.route('/admin-reset-password/<token>', methods=['GET', 'POST'])
def admin_reset_password(token):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM admin WHERE reset_token=?", (token,))
    admin = cursor.fetchone()

    if not admin:
        flash("Invalid or expired token!", "danger")
        return redirect('/admin-login')

    if request.method == 'POST':
        new_password = request.form['password']
        hashed_password = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt())
        cursor.execute("""
            UPDATE admin SET password=?, reset_token=NULL WHERE admin_id=?
        """, (hashed_password, admin['admin_id']))
        conn.commit()
        cursor.close()
        conn.close()
        flash("Password reset successful!", "success")
        return redirect('/admin-login')

    cursor.close()
    conn.close()
    return render_template("admin/admin_reset_password.html")


# ================================================================
# ROUTE 34 & 35: USER FORGOT / RESET PASSWORD
# ================================================================
@app.route('/user-forgot-password', methods=['GET', 'POST'])
def user_forgot_password():
    if request.method == 'GET':
        return render_template("user/user_forgot_password.html")

    email = request.form['email']
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE email=?", (email,))
    user = cursor.fetchone()

    if not user:
        flash("Email not found!", "danger")
        return redirect('/user-forgot-password')

    token = os.urandom(24).hex()
    cursor.execute("UPDATE users SET reset_token=? WHERE email=?", (token, email))
    conn.commit()
    cursor.close()
    conn.close()

    reset_link = f"http://127.0.0.1:5000/user-reset-password/{token}"
    try:
        message = Message(
            subject="Password Reset - SmartCart",
            sender=config.MAIL_USERNAME,
            recipients=[email]
        )
        message.body = f"Click here to reset your password:\n{reset_link}"
        mail.send(message)
        flash("Reset link sent!", "success")
    except Exception as e:
        flash(f"Could not send email: {str(e)}", "danger")

    return redirect('/user-login')


@app.route('/user-reset-password/<token>', methods=['GET', 'POST'])
def user_reset_password(token):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE reset_token=?", (token,))
    user = cursor.fetchone()

    if not user:
        flash("Invalid or expired token!", "danger")
        return redirect('/user-login')

    if request.method == 'POST':
        new_password = request.form['password']
        hashed_password = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt())
        cursor.execute("""
            UPDATE users SET password=?, reset_token=NULL WHERE user_id=?
        """, (hashed_password, user['user_id']))
        conn.commit()
        cursor.close()
        conn.close()
        flash("Password reset successful!", "success")
        return redirect('/user-login')

    cursor.close()
    conn.close()
    return render_template("user/user_reset_password.html")
# ================================================================
# ROUTE 36:toggle_staus
# ================================================================

@app.route('/admin/toggle-status/<int:item_id>', methods=['POST'])
def toggle_item_status(item_id):
    if 'admin_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    try:
        # Get current status
        cursor.execute(
            "SELECT is_active FROM products WHERE product_id=? AND admin_id=?",
            (item_id, session['admin_id'])
        )
        product = cursor.fetchone()

        if not product:
            flash("Product not found or unauthorized!", "danger")
            return redirect('/admin/item-list')

        # Flip the status
        new_status = 0 if product['is_active'] else 1

        cursor.execute(
            "UPDATE products SET is_active=? WHERE product_id=?",
            (new_status, item_id)
        )
        conn.commit()

        status_text = "visible" if new_status else "hidden"
        flash(f"Product is now {status_text}!", "success")

    except Exception as e:
        conn.rollback()
        flash(f"Error updating status: {str(e)}", "danger")

    finally:
        cursor.close()
        conn.close()

    return redirect('/admin/item-list')

# ================================================================
# RUN APP
# ================================================================
if __name__ == '__main__':
    app.run(debug=True)