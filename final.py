# =========================
# AgriSmart – Full Working Streamlit App
# OTP (WhatsApp via Twilio) + Firebase Auth + Profile + Dashboard
# =========================

import streamlit as st
from datetime import datetime, timedelta, timezone
import firebase_admin
from firebase_admin import credentials, firestore, auth
import hashlib
import re
import time
import os
from dotenv import load_dotenv
import json
import secrets
import string
import bcrypt
import logging
from functools import wraps
import random

# ---------------- LOGGING ----------------
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ---------------- ENV ----------------
load_dotenv()

# ---------------- TWILIO ----------------
try:
    from twilio.rest import Client as TwilioClient
except ImportError:
    TwilioClient = None

TWILIO_WHATSAPP_FROM = os.getenv("TWILIO_WHATSAPP_FROM")
if TwilioClient:
    twilio_client = TwilioClient(
        os.getenv("TWILIO_ACCOUNT_SID"),
        os.getenv("TWILIO_AUTH_TOKEN"),
    )
else:
    twilio_client = None

# ---------------- FIREBASE ----------------
@st.cache_resource
def initialize_firebase():
    """Initialize Firebase with proper error handling and caching."""
    try:
        firebase_creds = os.getenv("FIREBASE_CREDS")
        if not firebase_creds:
            raise ValueError("FIREBASE_CREDS not found in environment variables")

        cred_dict = json.loads(firebase_creds)
        if "private_key" in cred_dict:
            cred_dict["private_key"] = cred_dict["private_key"].replace("\\n", "\n")

        cred = credentials.Certificate(cred_dict)

        if not firebase_admin._apps:
            firebase_admin.initialize_app(cred)

        db = firestore.client()
        return db, True

    except json.JSONDecodeError as e:
        logger.error(f"Invalid JSON in Firebase credentials: {e}")
        return None, False
    except Exception as e:
        logger.error(f"Firebase initialization error: {e}")
        return None, False


db, firebase_connected = initialize_firebase()

if firebase_connected:
    st.success("Firebase Connected Successfully!")
else:
    st.error("Failed to connect to Firebase. Some features may not work.")

# ---------------- SECURITY HELPERS ----------------
def sanitize_input(text: str) -> str:
    """Sanitize user input to prevent injection attacks."""
    if not isinstance(text, str):
        return ""
    dangerous_chars = ['<', '>', '"', "'", '&', '\\', '/', '`']
    for char in dangerous_chars:
        text = text.replace(char, '')
    return text.strip()


def sanitize_mobile(mobile: str) -> str:
    """Normalize Indian mobile number (strip non-digits, remove 91 prefix)."""
    mobile = re.sub(r"\D", "", mobile or "")
    if mobile.startswith("91") and len(mobile) == 12:
        mobile = mobile[2:]
    return mobile


def hash_password(password: str) -> str:
    """Hash password using bcrypt for better security."""
    try:
        salt = bcrypt.gensalt()
        return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')
    except Exception:
        return hashlib.sha256(password.encode()).hexdigest()


def verify_password(password: str, hashed: str) -> bool:
    """Verify password against hash."""
    try:
        return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))
    except Exception:
        return hashlib.sha256(password.encode()).hexdigest() == hashed


def validate_mobile(mobile: str) -> bool:
    """Validate Indian mobile number format."""
    mobile = sanitize_mobile(mobile)
    return bool(re.match(r"^[6-9]\d{9}$", mobile))


def validate_password(password: str) -> tuple[bool, str]:
    """Validate password strength."""
    if len(password) < 6:
        return False, "Password must be at least 6 characters long"
    if len(password) > 128:
        return False, "Password too long"
    return True, ""

# ---------------- RATE LIMITER ----------------
def rate_limiter(max_attempts: int = 5, time_window: int = 300):
    """Decorator for rate limiting function calls based on mobile in session."""
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            key = f"{func.__name__}_{st.session_state.get('mobile_number', 'unknown')}"
            current_time = time.time()

            if 'rate_limits' not in st.session_state:
                st.session_state.rate_limits = {}

            if key not in st.session_state.rate_limits:
                st.session_state.rate_limits[key] = []

            st.session_state.rate_limits[key] = [
                t for t in st.session_state.rate_limits[key]
                if current_time - t < time_window
            ]

            if len(st.session_state.rate_limits[key]) >= max_attempts:
                raise Exception("Rate limit exceeded. Please try again later.")

            st.session_state.rate_limits[key].append(current_time)
            return func(*args, **kwargs)
        return wrapper
    return decorator

# ---------------- OTP HELPERS (UPDATED) ----------------
def generate_secure_otp(length: int = 6) -> str:
    """Generate cryptographically secure OTP."""
    return ''.join(secrets.choice(string.digits) for _ in range(length))


def generate_otp() -> str:
    """For compatibility, use secure OTP."""
    return generate_secure_otp(6)


def hash_otp(otp: str) -> str:
    """Hash OTP without binding to mobile for simpler verification."""
    return hashlib.sha256(otp.encode()).hexdigest()


def send_otp_via_whatsapp(mobile: str, otp: str) -> bool:
    """Send OTP via WhatsApp using Twilio."""
    mobile = sanitize_mobile(mobile)
    if not twilio_client or not TWILIO_WHATSAPP_FROM:
        logger.error("Twilio client/credentials not configured.")
        st.error("WhatsApp service is not configured. Please contact the administrator.")
        return False
    try:
        twilio_client.messages.create(
            from_=TWILIO_WHATSAPP_FROM,
            to=f"whatsapp:+91{mobile}",
            body=f"🌾 AgriSmart OTP: {otp}\nValid for 10 minutes",
        )
        logger.info(f"OTP WhatsApp message sent to whatsapp:+91{mobile}")
        return True
    except Exception as e:
        logger.error(f"Error sending OTP via WhatsApp: {e}")
        st.error("Failed to send OTP via WhatsApp. Please try again later.")
        return False


def store_otp(mobile: str, purpose: str, otp: str) -> None:
    """Store OTP data in Firestore."""
    if not db:
        logger.error("Database not available for OTP storage")
        return
    try:
        mobile = sanitize_mobile(mobile)
        db.collection("otp_verifications").add({
            "mobile": mobile,
            "purpose": purpose,
            "otp_hash": hash_otp(otp),
            "verified": False,
            "created_at": firestore.SERVER_TIMESTAMP,
            "expires_at": datetime.now(timezone.utc) + timedelta(minutes=10),
        })
    except Exception as e:
        logger.error(f"OTP store error: {e}")


def verify_otp(mobile: str, purpose: str, user_otp: str) -> tuple[bool, str]:
    """Verify OTP (latest unverified OTP for mobile+purpose)."""
    if not db:
        return False, "Database not available"
    try:
        mobile = sanitize_mobile(mobile)
        docs = (
            db.collection("otp_verifications")
            .where("mobile", "==", mobile)
            .where("purpose", "==", purpose)
            .where("verified", "==", False)
            .stream()
        )
        docs = list(docs)
        if not docs:
            return False, "OTP not found"

        # pick latest by created_at
        def get_created_at(d):
            data = d.to_dict()
            return data.get("created_at") or datetime.min

        doc = max(docs, key=get_created_at)
        data = doc.to_dict()

        expires_at = data.get("expires_at")
        if isinstance(expires_at, datetime):
            if datetime.now(timezone.utc) > expires_at:
                return False, "OTP expired"
        else:
            return False, "OTP invalid"

        if hash_otp(user_otp) != data["otp_hash"]:
            return False, "Invalid OTP"

        doc.reference.update({"verified": True})
        return True, "Verified"
    except Exception as e:
        logger.error(f"OTP verify error: {e}")
        return False, "Verification error"


@rate_limiter(max_attempts=3, time_window=300)
def send_reset_otp(mobile: str) -> bool:
    """Generate and send reset OTP to the user's mobile number via WhatsApp."""
    try:
        mobile = sanitize_mobile(mobile)
        if not validate_mobile(mobile):
            return False
        otp = generate_otp()
        store_otp(mobile, "reset", otp)
        if not send_otp_via_whatsapp(mobile, otp):
            return False
        st.session_state.otp_sent = True
        st.session_state.otp_expiry = datetime.now(timezone.utc) + timedelta(minutes=10)
        return True
    except Exception as e:
        logger.error(f"Send OTP error: {e}")
        st.error("Failed to send OTP. Please try again.")
        return False

# ---------------- USER HELPERS ----------------
def create_firebase_user(mobile: str, password: str) -> str | None:
    """Create user in Firebase Authentication."""
    try:
        mobile = sanitize_mobile(mobile)
        email = f"{mobile}@agrismart.com"
        user_record = auth.create_user(
            email=email,
            password=password,
            phone_number=f"+91{mobile}",
            display_name=f"Farmer {mobile}",
            disabled=False,
        )
        return user_record.uid
    except Exception as e:
        logger.error(f"Firebase Auth create_user error: {e}")
        st.error("Failed to create Firebase user. Please try again.")
        return None


def create_user_account(mobile: str, password: str) -> bool:
    """Create new user account (Firestore + Firebase Auth)."""
    if not db:
        st.error("Database not available")
        return False
    try:
        mobile = sanitize_mobile(mobile)

        if not validate_mobile(mobile):
            return False

        is_valid_password, error_msg = validate_password(password)
        if not is_valid_password:
            st.error(error_msg)
            return False

        firebase_uid = create_firebase_user(mobile, password)
        if firebase_uid:
            user_data = {
                "mobile": mobile,
                "password": hash_password(password),
                "firebase_uid": firebase_uid,
                "created_at": datetime.now(timezone.utc),
                "profile_completed": False,
                "last_login": datetime.now(timezone.utc),
                "account_status": "active"
            }
            db.collection("farmers").document(mobile).set(user_data)
            st.session_state.firebase_uid = firebase_uid
            return True
        return False
    except Exception as e:
        logger.error(f"Account creation error: {e}")
        st.error("Failed to create account. Please try again.")
        return False


def authenticate_firebase_user(mobile: str, password: str) -> dict | None:
    """Authenticate user using Firestore-stored credentials."""
    if not db:
        return None
    try:
        mobile = sanitize_mobile(mobile)
        doc_ref = db.collection("farmers").document(mobile)
        doc = doc_ref.get()

        if not doc.exists:
            return None

        user_data = doc.to_dict()
        stored_hash = user_data.get("password")

        if stored_hash and verify_password(password, stored_hash):
            doc_ref.update({"last_login": datetime.now(timezone.utc)})
            return user_data

        return None
    except Exception as e:
        logger.error(f"Authentication error: {e}")
        st.error("An error occurred during authentication.")
        return None


def update_user_profile(mobile: str, profile_data: dict) -> bool:
    """Update user profile information."""
    if not db:
        return False
    try:
        mobile = sanitize_mobile(mobile)
        sanitized_data = {}
        for key, value in profile_data.items():
            if isinstance(value, str):
                sanitized_data[key] = sanitize_input(value)
            else:
                sanitized_data[key] = value

        sanitized_data.update({
            "profile_completed": True,
            "updated_at": datetime.now(timezone.utc)
        })

        doc_ref = db.collection("farmers").document(mobile)
        doc_ref.update(sanitized_data)
        return True
    except Exception as e:
        logger.error(f"Profile update error: {e}")
        return False


def update_user_password(mobile: str, new_password: str) -> bool:
    """Update user password securely."""
    if not db:
        return False
    try:
        mobile = sanitize_mobile(mobile)
        is_valid, error_msg = validate_password(new_password)
        if not is_valid:
            st.error(error_msg)
            return False

        hashed_password = hash_password(new_password)

        db.collection("farmers").document(mobile).update({
            "password": hashed_password,
            "password_reset_at": datetime.now(timezone.utc)
        })
        return True
    except Exception as e:
        logger.error(f"Password update error: {e}")
        return False


def check_user_exists(mobile: str) -> bool:
    """Check if a user exists in Firestore."""
    if not db:
        return False
    try:
        mobile = sanitize_mobile(mobile)
        doc = db.collection("farmers").document(mobile).get()
        return doc.exists
    except Exception as e:
        logger.error(f"User existence check error: {e}")
        return False

# ---------------- SESSION STATE ----------------
def initialize_session_state():
    """Initialize session state with secure defaults."""
    defaults = {
        "current_screen": "splash",
        "language": "English",
        "mobile_number": "",
        "user_logged_in": False,
        "user_data": {},
        "login_attempts": 0,
        "registration_step": 1,
        "show_confetti": False,
        "firebase_uid": "",
        "verification_id": "",
        "otp_sent": False,
        "temp_mobile": "",
        "temp_password": "",
        "reset_password_mode": False,
        "reset_mobile": "",
        "otp_verified": False,
        "otp_attempts": 0,
        "otp_expiry": None,
        "rate_limits": {},
        "session_start_time": datetime.now(timezone.utc),
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value

# ---------------- TRANSLATIONS ----------------
translations = {
    "English": {
        "app_name": "AgriSmart",
        "tagline": "Smart Agriculture Solutions for Modern Farmers",
        "select_language": "Select Your Language",
        "continue": "Continue",
        "get_started": "Get Started",
        "login": "Login",
        "signup": "Sign Up",
        "mobile_number": "Mobile Number",
        "password": "Password",
        "confirm_password": "Confirm Password",
        "enter_mobile": "Enter your mobile number",
        "enter_password": "Enter your password",
        "create_password": "Create a secure password",
        "confirm_password_text": "Confirm your password",
        "login_button": "Login Now",
        "signup_button": "Create Account",
        "registration": "Complete Your Profile",
        "farmer_name": "Farmer Name",
        "land_size": "Land Size (acres)",
        "soil_type": "Soil Type",
        "previous_crop": "Previous Crop (Optional)",
        "complete_profile": "Complete Profile",
        "welcome": "Welcome to AgriSmart!",
        "welcome_back": "Welcome back",
        "season_detected": "Current Season",
        "invalid_mobile": "Please enter a valid 10-digit mobile number",
        "invalid_password": "Password must be at least 6 characters long",
        "passwords_dont_match": "Passwords don't match",
        "fill_required": "Please fill all required fields",
        "login_failed": "Invalid mobile number or password",
        "account_exists": "Account already exists. Please login instead.",
        "account_created": "Account Created Successfully!",
        "profile_updated": "Profile Updated Successfully!",
        "logout": "Logout",
        "dashboard": "Dashboard",
        "my_profile": "My Profile",
        "max_attempts": "Too many failed attempts. Please try again later.",
        "creating_account": "Creating your account...",
        "logging_in": "Logging you in...",
        "updating_profile": "Updating your profile...",
        "success_message": "Congratulations! You're all set!",
        "forgot_password": "Forgot Password?",
        "reset_password": "Reset Password",
        "forgot_password_title": "Reset Your Password",
        "forgot_password_desc": "Enter your mobile number to receive a password reset code",
        "send_reset_code": "Send Reset Code",
        "reset_code_sent": "Reset code sent to your mobile",
        "enter_otp": "Enter the 6-digit OTP",
        "verify_otp": "Verify OTP",
        "resend_otp": "Resend OTP",
        "otp_invalid": "Invalid OTP. Please try again.",
        "otp_expired": "OTP has expired. Please request a new one.",
        "otp_verified": "Mobile number verified successfully!",
        "otp_placeholder": "Enter 6-digit code",
        "otp_attempts_exceeded": "Too many incorrect attempts. Please try again later.",
        "new_password": "New Password",
        "confirm_new_password": "Confirm New Password",
        "reset_password_button": "Reset Password",
        "password_reset_success": "Password reset successful! Please login.",
        "back_to_login": "← Back to Login",
    },
    "മലയാളം": {
        "app_name": "അഗ്രിസ്മാർട്ട്",
        "tagline": "ആധുനിക കർഷകർക്കുള്ള സ്മാർട്ട് കൃഷി പരിഹാരങ്ങൾ",
        "select_language": "നിങ്ങളുടെ ഭാഷ തിരഞ്ഞെടുക്കുക",
        "continue": "തുടരുക",
        "get_started": "ആരംഭിക്കുക",
        "login": "ലോഗിൻ",
        "signup": "സൈൻ അപ്പ്",
        "mobile_number": "മൊബൈൽ നമ്പർ",
        "password": "പാസ്‌വേഡ്",
        "confirm_password": "പാസ്‌വേഡ് സ്ഥിരീകരിക്കുക",
        "enter_mobile": "മൊബൈൽ നമ്പർ നൽകുക",
        "enter_password": "പാസ്‌വേഡ് നൽകുക",
        "create_password": "സുരക്ഷിത പാസ്‌വേഡ് സൃഷ്ടിക്കുക",
        "confirm_password_text": "പാസ്‌വേഡ് സ്ഥിരീകരിക്കുക",
        "login_button": "ഇപ്പോൾ ലോഗിൻ ചെയ്യുക",
        "signup_button": "അക്കൗണ്ട് സൃഷ്ടിക്കുക",
        "registration": "നിങ്ങളുടെ പ്രൊഫൈൽ പൂർത്തിയാക്കുക",
        "farmer_name": "കർഷകന്റെ പേര്",
        "land_size": "ഭൂമിയുടെ വലിപ്പം (എക്കറുകൾ)",
        "soil_type": "മണ്ണിന്റെ തരം",
        "previous_crop": "മുൻപത്തെ വിള (ഐച്ഛികം)",
        "complete_profile": "പ്രൊഫൈൽ പൂർത്തിയാക്കുക",
        "welcome": "അഗ്രിസ്മാർട്ടിലേക്ക് സ്വാഗതം!",
        "welcome_back": "തിരികെ സ്വാഗതം",
        "season_detected": "നിലവിലെ കാലാവസ്ഥ",
        "invalid_mobile": "സാധുവായ 10-അക്ക മൊബൈൽ നമ്പർ നൽകുക",
        "invalid_password": "പാസ്‌വേഡിൽ കുറഞ്ഞത് 6 അക്ഷരങ്ങൾ ഉണ്ടായിരിക്കണം",
        "passwords_dont_match": "പാസ്‌വേഡുകൾ പൊരുത്തപ്പെടുന്നില്ല",
        "fill_required": "എല്ലാ ആവശ്യമായ ഫീൽഡുകളും പൂരിപ്പിക്കുക",
        "login_failed": "തെറ്റായ മൊബൈൽ നമ്പർ അല്ലെങ്കിൽ പാസ്‌വേഡ്",
        "account_exists": "അക്കൗണ്ട് നിലവിലുണ്ട്. ലോഗിൻ ചെയ്യുക.",
        "account_created": "അക്കൗണ്ട് വിജയകരമായി സൃഷ്ടിച്ചു!",
        "profile_updated": "പ്രൊഫൈൽ വിജയകരമായി അപ്ഡേറ്റ് ചെയ്തു!",
        "logout": "ലോഗൗട്ട്",
        "dashboard": "ഡാഷ്ബോർഡ്",
        "my_profile": "എന്റെ പ്രൊഫൈൽ",
        "max_attempts": "വളരെയധികം തെറ്റായ ശ്രമങ്ങൾ. പിന്നീട് വീണ്ടും ശ്രമിക്കുക.",
        "creating_account": "അക്കൗണ്ട് സൃഷ്ടിക്കുന്നു...",
        "logging_in": "ലോഗിൻ ചെയ്യുന്നു...",
        "updating_profile": "പ്രൊഫൈൽ അപ്ഡേറ്റ് ചെയ്യുന്നു...",
        "success_message": "അഭിനന്ദനങ്ങൾ! എല്ലാം തയ്യാറാണ്!",
        "forgot_password": "പാസ്‌വേഡ് മറന്നോ?",
        "reset_password": "പാസ്‌വേഡ് പുനഃസജ്ജമാക്കുക",
        "forgot_password_title": "നിങ്ങളുടെ പാസ്‌വേഡ് പുനഃസജ്ജമാക്കുക",
        "forgot_password_desc": "പാസ്‌വേഡ് റീസെറ്റ് കോഡ് ലഭിക്കാൻ മൊബൈൽ നമ്പർ നൽകുക",
        "send_reset_code": "റീസെറ്റ് കോഡ് അയയ്ക്കുക",
        "reset_code_sent": "നിങ്ങളുടെ മൊബൈലിലേക്ക് റീസെറ്റ് കോഡ് അയച്ചു",
        "enter_otp": "6-അക്ക OTP നൽകുക",
        "verify_otp": "OTP സ്ഥിരീകരിക്കുക",
        "resend_otp": "OTP വീണ്ടും അയയ്ക്കുക",
        "otp_invalid": "തെറ്റായ OTP. വീണ്ടും ശ്രമിക്കുക.",
        "otp_expired": "OTP കാലാവധി കഴിഞ്ഞു. പുതിയത് ആവശ്യപ്പെടുക.",
        "otp_verified": "മൊബൈൽ നമ്പർ വിജയകരമായി സ്ഥിരീകരിച്ചു!",
        "otp_placeholder": "6-അക്ക കോഡ് നൽകുക",
        "otp_attempts_exceeded": "വളരെയധികം തെറ്റായ ശ്രമങ്ങൾ. പിന്നീട് വീണ്ടും ശ്രമിക്കുക.",
        "new_password": "പുതിയ പാസ്‌വേഡ്",
        "confirm_new_password": "പുതിയ പാസ്‌വേഡ് സ്ഥിരീകരിക്കുക",
        "reset_password_button": "പാസ്‌വേഡ് പുനഃസജ്ജമാക്കുക",
        "password_reset_success": "പാസ്‌വേഡ് റീസെറ്റ് വിജയകരം! ലോഗിൻ ചെയ്യുക.",
        "back_to_login": "← ലോഗിനിലേക്ക് മടങ്ങുക",
    },
}

def get_text(key):
    return translations.get(st.session_state.language, translations["English"]).get(key, key)

# ---------------- UTILITIES ----------------
def detect_season():
    current_month = datetime.now(timezone.utc).month
    if current_month in [12, 1, 2]:
        return "Winter (Rabi Season)"
    elif current_month in [6, 7, 8, 9]:
        return "Monsoon (Kharif Season)"
    else:
        return "Summer (Zaid Season)"


def show_loading_animation(message: str):
    progress_bar = st.progress(0)
    status_text = st.empty()
    for i in range(100):
        progress_bar.progress(i + 1)
        status_text.text(f"{message} {i + 1}%")
        time.sleep(0.005)
    status_text.text("Complete!")
    time.sleep(0.5)
    progress_bar.empty()
    status_text.empty()


def show_success_animation():
    st.balloons()
    st.markdown("""
    <div style="text-align: center; padding: 2rem;">
      <div style="font-size: 3rem; color: #28a745; margin: 1rem 0;">
          ✅ Success!
      </div>
    </div>
    """, unsafe_allow_html=True)


def calculate_password_strength(password: str) -> int:
    score = 0
    if len(password) >= 6: score += 1
    if len(password) >= 8: score += 1
    if re.search(r'[A-Z]', password): score += 1
    if re.search(r'[0-9]', password): score += 1
    if re.search(r'[!@#$%^&*(),.?":{}|<>]', password): score += 1
    return score

# ---------------- SCREENS ----------------
def splash_screen():
    st.markdown("""
    <div style="text-align: center; padding: 3rem; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); border-radius: 15px; margin: 2rem 0;">
        <div style="animation: fadeIn 2s;">
            <h1 style="color: white; font-size: 4rem; margin-bottom: 1rem; text-shadow: 2px 2px 4px rgba(0,0,0,0.3);">
                🌾 AgriSmart
            </h1>
            <p style="font-size: 1.5rem; color: #f8f9fa; margin-bottom: 2rem; text-shadow: 1px 1px 2px rgba(0,0,0,0.3);">
                Smart Agriculture Solutions for Modern Farmers
            </p>
            <div style="font-size: 3rem; margin: 2rem 0;">
                🚜🌱🌾
            </div>
        </div>
    </div>
    <style>
    @keyframes fadeIn { 
        from { opacity: 0; transform: translateY(-20px); } 
        to { opacity: 1; transform: translateY(0); } 
    }
    </style>
    """, unsafe_allow_html=True)

    col1, col2, col3 = st.columns([1, 2, 1])
    with col2:
        st.markdown("### 🌍 " + get_text("select_language"))
        language = st.selectbox(
            "",
            options=["English", "മലയാളം"],
            index=0,
            key="language_selector"
        )

        if st.button(get_text("get_started"), use_container_width=True, type="primary"):
            st.session_state.language = language
            st.session_state.current_screen = "auth"
            st.rerun()


def auth_screen():
    st.markdown(f"""
    <div style="text-align: center; margin-bottom: 2rem;">
        <h1 style="color: #2E7D32; text-shadow: 2px 2px 4px rgba(0,0,0,0.1);">🌾 {get_text("app_name")}</h1>
        <p style="color: #666; font-size: 1.1rem;">{get_text("tagline")}</p>
    </div>
    """, unsafe_allow_html=True)

    col1, col2, col3 = st.columns([1, 2, 1])
    with col2:
        login_tab, signup_tab = st.tabs([f"🔑 {get_text('login')}", f"🆕 {get_text('signup')}"])

        with login_tab:
            enhanced_login_form()

        with signup_tab:
            enhanced_signup_form()


def enhanced_login_form():
    st.markdown("### 👋 " + get_text("welcome_back"))

    if st.session_state.login_attempts >= 5:
        st.error(get_text("max_attempts"))
        st.info("Please wait 5 minutes before trying again")
        return

    with st.form("login_form", clear_on_submit=True):
        mobile = st.text_input(
            "📱 " + get_text("mobile_number"),
            placeholder=get_text("enter_mobile"),
            max_chars=10
        )
        password = st.text_input(
            "🔒 " + get_text("password"),
            type="password",
            placeholder=get_text("enter_password")
        )

        login_button = st.form_submit_button(
            get_text("login_button"),
            use_container_width=True,
            type="primary"
        )

        if login_button:
            if not validate_mobile(mobile):
                st.error("❌ " + get_text("invalid_mobile"))
                return

            if len(password) < 6:
                st.error("❌ " + get_text("invalid_password"))
                return

            try:
                with st.spinner(get_text("logging_in")):
                    user_data = authenticate_firebase_user(mobile, password)
                    if user_data:
                        st.success("✅ Login Successful!")
                        st.session_state.user_logged_in = True
                        st.session_state.mobile_number = sanitize_mobile(mobile)
                        st.session_state.user_data = user_data
                        st.session_state.login_attempts = 0

                        show_success_animation()

                        if user_data.get("profile_completed", False):
                            st.session_state.current_screen = "dashboard"
                        else:
                            st.session_state.current_screen = "registration"
                        st.rerun()
                    else:
                        st.session_state.login_attempts += 1
                        st.error("❌ " + get_text("login_failed"))
                        remaining = 5 - st.session_state.login_attempts
                        if remaining > 0:
                            st.warning(f"⚠️ {remaining} attempts remaining")

            except Exception as e:
                logger.error(f"Login error: {e}")
                st.error("An error occurred during login. Please try again.")

    st.markdown("")
    if st.button("🔑 " + get_text("forgot_password"), type="secondary"):
        st.session_state.current_screen = "forgot_password"
        st.rerun()


def enhanced_signup_form():
    st.markdown("### 🎯 " + get_text("signup"))

    with st.form("signup_form", clear_on_submit=True):
        mobile = st.text_input(
            "📱 " + get_text("mobile_number"),
            placeholder=get_text("enter_mobile"),
            max_chars=10,
            help="This will be your username"
        )
        password = st.text_input(
            "🔒 " + get_text("password"),
            type="password",
            placeholder=get_text("create_password")
        )
        confirm_password = st.text_input(
            "🔐 " + get_text("confirm_password"),
            type="password",
            placeholder=get_text("confirm_password_text")
        )

        if password:
            strength = calculate_password_strength(password)
            color = "#dc3545" if strength < 3 else "#ffc107" if strength < 5 else "#28a745"
            st.markdown(f"""
            <div style="margin: 10px 0;">
                <small>Password Strength: </small>
                <div style="background: #e9ecef; height: 8px; border-radius: 4px;">
                    <div style="background: {color}; height: 8px; width: {strength * 20}%; border-radius: 4px; transition: width 0.3s;"></div>
                </div>
            </div>
            """, unsafe_allow_html=True)

        signup_button = st.form_submit_button(
            get_text("signup_button"),
            use_container_width=True,
            type="primary"
        )

        if signup_button:
            if not validate_mobile(mobile):
                st.error("❌ " + get_text("invalid_mobile"))
                return

            if len(password) < 6:
                st.error("❌ " + get_text("invalid_password"))
                return

            if password != confirm_password:
                st.error("❌ " + get_text("passwords_dont_match"))
                return

            if check_user_exists(mobile):
                st.error("❌ " + get_text("account_exists"))
                return

            try:
                with st.spinner(get_text("creating_account")):
                    show_loading_animation("Creating your account")
                    if create_user_account(mobile, password):
                        st.success("🎉 " + get_text("account_created"))
                        st.session_state.user_logged_in = True
                        st.session_state.mobile_number = sanitize_mobile(mobile)
                        st.session_state.temp_mobile = mobile
                        st.session_state.temp_password = password

                        show_success_animation()
                        st.info("👨‍🌾 Let's complete your farmer profile!")
                        st.session_state.current_screen = "registration"
                        st.rerun()

            except Exception as e:
                logger.error(f"Signup error: {e}")
                st.error("Failed to create account. Please try again.")


def forgot_password_screen():
    st.markdown(f"### 🔑 {get_text('forgot_password_title')}")
    st.markdown(get_text("forgot_password_desc"))

    with st.form("forgot_form"):
        mobile = st.text_input(
            "📱 " + get_text("mobile_number"),
            placeholder=get_text("enter_mobile"),
            max_chars=10
        )
        submit = st.form_submit_button(get_text("send_reset_code"))

        if submit:
            if not validate_mobile(mobile):
                st.error("❌ " + get_text("invalid_mobile"))
                return

            st.success("✅ If this number is registered, a reset code has been sent.")

            if check_user_exists(mobile):
                st.session_state.reset_mobile = sanitize_mobile(mobile)
                st.session_state.reset_password_mode = True
                if send_reset_otp(mobile):
                    st.session_state.current_screen = "otp_verification"
                    st.rerun()

    if st.button("← " + get_text("back_to_login")):
        st.session_state.current_screen = "auth"
        st.rerun()


def otp_verification_screen():
    mobile = st.session_state.get("reset_mobile", "")
    if not mobile:
        st.info("No reset flow in progress. Redirecting...")
        st.session_state.current_screen = "auth"
        st.rerun()

    st.markdown("### 📱 " + get_text("verify_otp"))

    if st.session_state.get("otp_expiry"):
        remaining = (st.session_state.otp_expiry - datetime.now(timezone.utc)).total_seconds()
        if remaining > 0:
            mins = int(remaining // 60)
            secs = int(remaining % 60)
            st.info(f"⏱️ Expires in {mins:02d}:{secs:02d}")
        else:
            st.error(get_text("otp_expired"))

    with st.form("otp_form"):
        code = st.text_input(
            "🔢 " + get_text("enter_otp"),
            placeholder=get_text("otp_placeholder"),
            max_chars=6
        )

        col1, col2 = st.columns([1, 1])
        with col1:
            verify_btn = st.form_submit_button(
                get_text("verify_otp"),
                type="primary",
                use_container_width=True
            )
        with col2:
            resend = st.form_submit_button(
                get_text("resend_otp"),
                use_container_width=True
            )

        if verify_btn:
            if len(code) != 6 or not code.isdigit():
                st.error("❌ Enter a 6-digit code")
                return

            ok, msg = verify_otp(mobile, "reset", code)
            if ok:
                st.success(get_text("otp_verified"))
                st.session_state.otp_verified = True
                st.session_state.current_screen = "reset_password"
                st.rerun()
            else:
                st.session_state.otp_attempts = st.session_state.get("otp_attempts", 0) + 1
                if st.session_state.otp_attempts >= 3:
                    st.error(get_text("otp_attempts_exceeded"))
                else:
                    if msg == "OTP expired":
                        st.error(get_text("otp_expired"))
                    else:
                        st.error(get_text("otp_invalid"))

        if resend:
            try:
                if send_reset_otp(mobile):
                    st.success("✅ New code sent")
            except Exception as e:
                st.error("Failed to resend code. Please try again later.")

    if st.button("← " + get_text("back_to_login")):
        st.session_state.current_screen = "auth"
        st.rerun()


def password_reset_screen():
    if not st.session_state.get("otp_verified"):
        st.info("OTP not verified. Redirecting...")
        st.session_state.current_screen = "auth"
        st.rerun()

    st.markdown(f"### 🔄 {get_text('reset_password')}")

    with st.form("reset_pw_form"):
        new_pw = st.text_input(
            "🔒 " + get_text("new_password"),
            type="password",
            placeholder=get_text("create_password")
        )
        confirm = st.text_input(
            "🔐 " + get_text("confirm_new_password"),
            type="password",
            placeholder=get_text("confirm_password_text")
        )

        submit = st.form_submit_button(
            get_text("reset_password_button"),
            type="primary",
            use_container_width=True
        )

        if submit:
            if len(new_pw) < 6:
                st.error("❌ " + get_text("invalid_password"))
                return

            if new_pw != confirm:
                st.error("❌ " + get_text("passwords_dont_match"))
                return

            with st.spinner("Updating password..."):
                if update_user_password(st.session_state.get("reset_mobile", ""), new_pw):
                    st.success(get_text("password_reset_success"))

                    st.session_state.reset_password_mode = False
                    st.session_state.reset_mobile = ""
                    st.session_state.otp_verified = False
                    st.session_state.otp_sent = False
                    st.session_state.otp_attempts = 0

                    show_success_animation()
                    st.session_state.current_screen = "auth"
                    st.rerun()
                else:
                    st.error("❌ Failed to update password. Try again.")

    if st.button("← " + get_text("back_to_login")):
        st.session_state.current_screen = "auth"
        st.rerun()


def registration_screen():
    st.markdown(f"""
    <div style="text-align: center; margin-bottom: 2rem;">
        <h1 style="color: #2E7D32;">🌾 {get_text("app_name")}</h1>
        <h3 style="color: #666;">👨‍🌾 {get_text("registration")}</h3>
    </div>
    """, unsafe_allow_html=True)

    current_season = detect_season()
    st.info(f"🌱 **{get_text('season_detected')}:** {current_season}")

    progress = st.progress(0.7, text="Profile completion: 70%")

    with st.form("profile_form"):
        col1, col2 = st.columns(2)

        with col1:
            farmer_name = st.text_input(
                "👤 " + get_text("farmer_name"),
                value=st.session_state.user_data.get("name", ""),
                help="Enter your full name"
            )
            land_size = st.number_input(
                "🚜 " + get_text("land_size"),
                min_value=0.1,
                max_value=1000.0,
                step=0.1,
                format="%.1f",
                value=st.session_state.user_data.get("land_size", 1.0),
                help="Total land area you cultivate"
            )

        with col2:
            soil_types = ["Clay", "Sandy", "Loamy", "Silt", "Peaty", "Chalky"]
            soil_type = st.selectbox(
                "🏔️ " + get_text("soil_type"),
                soil_types,
                index=soil_types.index(st.session_state.user_data.get("soil_type", "Loamy")),
                help="Select your predominant soil type"
            )

            kerala_crops = [
                "Coconut", "Rubber", "Tea", "Coffee", "Arecanut",
                "Rice (Paddy)", "Banana", "Plantain", "Cassava (Tapioca)",
                "Black Pepper", "Cardamom", "Clove", "Nutmeg",
                "Jackfruit", "Mango", "Pineapple", "Papaya",
                "Sugarcane", "Cocoa", "Cashew"
            ]
            previous_crop = st.selectbox(
                "🌾 " + get_text("previous_crop"),
                ["None"] + sorted(kerala_crops),
                help="What did you grow last season?"
            )

        st.markdown("---")
        submit_button = st.form_submit_button(
            f"✅ {get_text('complete_profile')}",
            use_container_width=True,
            type="primary"
        )

        if submit_button:
            if farmer_name and land_size > 0:
                progress.progress(1.0, text="Profile completion: 100%")

                with st.spinner(get_text("updating_profile")):
                    show_loading_animation("Setting up your profile")

                    profile_data = {
                        "name": farmer_name,
                        "land_size": land_size,
                        "soil_type": soil_type,
                        "previous_crop": previous_crop if previous_crop != "None" else None,
                        "season": current_season,
                        "registration_completed_at": datetime.now(timezone.utc)
                    }

                    if update_user_profile(st.session_state.mobile_number, profile_data):
                        st.success("🎊 " + get_text("profile_updated"))
                        st.session_state.user_data.update(profile_data)
                        show_success_animation()
                        st.session_state.current_screen = "dashboard"
                        st.rerun()
                    else:
                        st.error("Failed to update profile. Please try again.")
            else:
                st.error("❌ " + get_text("fill_required"))


def dashboard_screen():
    col1, col2 = st.columns([4, 1])
    with col1:
        st.markdown(f"""
        <h1 style="color: #2E7D32; margin-bottom: 0;">
            🌾 {get_text('app_name')} - {get_text('dashboard')}
        </h1>
        """, unsafe_allow_html=True)
    with col2:
        if st.button("🚪 " + get_text("logout"), type="secondary", use_container_width=True):
            logout()

    user_name = st.session_state.user_data.get("name", "Farmer")
    st.markdown(f"""
    <div style="background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                padding: 2rem; border-radius: 15px; margin: 1rem 0; text-align: center;">
        <h2 style="color: white; margin-bottom: 1rem;">
            🌟 {get_text('welcome_back')}, {user_name}! 👋
        </h2>
        <p style="color: #f8f9fa; font-size: 1.1rem;">
            Ready to make your farming smarter today?
        </p>
    </div>
    """, unsafe_allow_html=True)

    current_season = detect_season()
    st.markdown("### 📊 Your Farm Overview")

    col1, col2, col3 = st.columns(3)
    with col1:
        st.markdown(f"""
        <div style="background: linear-gradient(135deg, #28a745, #20c997); 
                    padding: 1.5rem; border-radius: 10px; text-align: center; color: white;">
            <div style="font-size: 2rem; margin-bottom: 0.5rem;">🌱</div>
            <h4 style="margin: 0; color: white;">Current Season</h4>
            <p style="margin: 0.5rem 0 0 0; font-size: 1.1rem;">{current_season}</p>
            <small style="opacity: 0.8;">Active Now</small>
        </div>
        """, unsafe_allow_html=True)

    with col2:
        land_size = st.session_state.user_data.get('land_size', 0)
        st.markdown(f"""
        <div style="background: linear-gradient(135deg, #fd7e14, #ffc107); 
                    padding: 1.5rem; border-radius: 10px; text-align: center; color: white;">
            <div style="font-size: 2rem; margin-bottom: 0.5rem;">🚜</div>
            <h4 style="margin: 0; color: white;">Land Size</h4>
            <p style="margin: 0.5rem 0 0 0; font-size: 1.1rem;">{land_size} acres</p>
            <small style="opacity: 0.8;">Registered</small>
        </div>
        """, unsafe_allow_html=True)

    with col3:
        soil_type = st.session_state.user_data.get('soil_type', 'Unknown')
        st.markdown(f"""
        <div style="background: linear-gradient(135deg, #6f42c1, #e83e8c); 
                    padding: 1.5rem; border-radius: 10px; text-align: center; color: white;">
            <div style="font-size: 2rem; margin-bottom: 0.5rem;">🌾</div>
            <h4 style="margin: 0; color: white;">Soil Type</h4>
            <p style="margin: 0.5rem 0 0 0; font-size: 1.1rem;">{soil_type}</p>
            <small style="opacity: 0.8;">Identified</small>
        </div>
        """, unsafe_allow_html=True)

    st.markdown("### 🚀 Quick Actions")
    col1, col2, col3, col4 = st.columns(4)

    with col1:
        if st.button("🌡️\nWeather", use_container_width=True):
            st.info("🌤️ Weather feature coming soon!")
    with col2:
        if st.button("💧\nIrrigation", use_container_width=True):
            st.info("💦 Irrigation management coming soon!")
    with col3:
        if st.button("🌱\nCrop Guide", use_container_width=True):
            st.info("📚 Crop recommendations coming soon!")
    with col4:
        if st.button("📱\nSupport", use_container_width=True):
            st.info("🎧 24/7 Support: +91-1800-AGRI-HELP")

    st.markdown("### 👤 " + get_text("my_profile"))
    with st.expander("📋 View Profile Details", expanded=False):
        profile_data = {
            "👤 Name": st.session_state.user_data.get("name"),
            "📱 Mobile": st.session_state.mobile_number,
            "🚜 Land Size": f"{st.session_state.user_data.get('land_size')} acres",
            "🌾 Soil Type": st.session_state.user_data.get('soil_type'),
            "🌱 Previous Crop": st.session_state.user_data.get('previous_crop', 'None'),
            "🗓️ Current Season": current_season,
            "📅 Member Since": str(st.session_state.user_data.get('created_at', 'N/A'))[:10]
        }

        for key, value in profile_data.items():
            st.markdown(f"**{key}:** {value}")

    st.markdown("---")
    st.markdown("""
    <div style="text-align: center; color: #6c757d; padding: 2rem 0;">
        <p>🌾 <strong>AgriSmart</strong> - Empowering Farmers with Technology</p>
        <p><small>Made with ❤️ for Indian Farmers | Version 2.1</small></p>
    </div>
    """, unsafe_allow_html=True)


def logout():
    if st.session_state.get('user_logged_in', False):
        st.info("👋 Logging out...")

        keys_to_clear = [
            "user_logged_in", "mobile_number", "user_data",
            "firebase_uid", "registration_step", "temp_mobile", "temp_password",
            "reset_password_mode", "reset_mobile", "otp_verified", "otp_sent",
            "otp_attempts", "otp_expiry", "rate_limits"
        ]

        for key in keys_to_clear:
            if key in st.session_state:
                del st.session_state[key]

        st.session_state.current_screen = "splash"
        st.success("✅ Logged out successfully!")
        st.rerun()

# ---------------- MAIN ----------------
def main():
    st.set_page_config(
        page_title="AgriSmart - Smart Agriculture App",
        page_icon="🌾",
        layout="centered",
        initial_sidebar_state="collapsed"
    )

    st.markdown("""
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
    
    .stApp { 
        font-family: 'Inter', sans-serif; 
        background: linear-gradient(135deg, #f5f7fa 0%, #c3cfe2 100%); 
        min-height: 100vh; 
    }
    
    .stButton > button {
        border-radius: 8px;
        border: none;
        padding: 0.5rem 1rem;
        font-weight: 500;
        transition: all 0.3s ease;
    }
    
    .stTextInput > div > div > input {
        border-radius: 8px;
        border: 2px solid #e1e5e9;
        padding: 0.75rem;
    }
    
    .stTextInput > div > div > input:focus {
        border-color: #2E7D32;
        box-shadow: 0 0 0 2px rgba(46, 125, 50, 0.1);
    }
    </style>
    """, unsafe_allow_html=True)

    initialize_session_state()

    session_start = st.session_state.get("session_start_time")
    if session_start and (datetime.now(timezone.utc) - session_start).total_seconds() > 86400:
        st.warning("Session expired. Please login again.")
        logout()
        return

    try:
        if st.session_state.current_screen == "splash":
            splash_screen()
        elif st.session_state.current_screen == "auth":
            auth_screen()
        elif st.session_state.current_screen == "forgot_password":
            forgot_password_screen()
        elif st.session_state.current_screen == "otp_verification":
            otp_verification_screen()
        elif st.session_state.current_screen == "reset_password":
            password_reset_screen()
        elif st.session_state.current_screen == "registration":
            if st.session_state.user_logged_in:
                registration_screen()
            else:
                st.session_state.current_screen = "auth"
                st.rerun()
        elif st.session_state.current_screen == "dashboard":
            if st.session_state.user_logged_in:
                dashboard_screen()
            else:
                st.session_state.current_screen = "auth"
                st.rerun()
        else:
            st.session_state.current_screen = "splash"
            st.rerun()

    except Exception as e:
        logger.error(f"Screen routing error: {e}")
        st.error("An error occurred. Please refresh the page.")

    if st.checkbox("🐛 Developer Mode", help="Show debug information"):
        with st.sidebar:
            st.markdown("### 🔍 Debug Information")
            debug_info = {
                "Current Screen": st.session_state.current_screen,
                "Language": st.session_state.language,
                "User Logged In": st.session_state.user_logged_in,
                "Mobile Number": st.session_state.mobile_number,
                "Firebase UID": st.session_state.get('firebase_uid', 'None'),
                "Database Status": "✅ Connected" if db else "❌ Disconnected",
                "Session Keys": len(st.session_state.keys()),
                "Session Age": str(datetime.now(timezone.utc) - st.session_state.get("session_start_time", datetime.now(timezone.utc)))[:8]
            }

            for key, value in debug_info.items():
                st.text(f"{key}: {value}")

            st.markdown("---")
            if st.button("🔄 Reset Application", type="secondary", use_container_width=True):
                for key in list(st.session_state.keys()):
                    del st.session_state[key]
                st.success("✅ Application reset!")
                st.rerun()


if __name__ == "__main__":
    main()
