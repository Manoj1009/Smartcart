# config.py
# ------------------------------------
# This file holds all configurations
# like Secret Key, Database connection
# details, Email settings, Razorpay keys etc.
# ------------------------------------

SECRET_KEY = "abc@123"   # used for sessions

# SQLite Database Configuration
DB_PATH = "database.sqlite"
# Email SMTP Settings
MAIL_SERVER = 'smtp.gmail.com'
MAIL_PORT = 587
MAIL_USE_TLS = True
MAIL_USERNAME = 'manojsmay03@gmail.com'
MAIL_PASSWORD = 'wshdstcbkdrrdfwt'  # Gmail App Password


RAZORPAY_KEY_ID = "rzp_test_SFybng6sjVW0zY"
RAZORPAY_KEY_SECRET = "BO4Ib6Fj1d6aA1wki15M5a4f"
