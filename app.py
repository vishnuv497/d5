from flask import Flask, request, jsonify
from flask_pymongo import PyMongo
from flask_cors import CORS
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from bson.objectid import ObjectId
from datetime import datetime, timedelta
import bcrypt
import os
import random
import smtplib
from email.mime.text import MIMEText
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
CORS(app)

app.config["MONGO_URI"] = os.getenv("MONGO_URI")
app.config["JWT_SECRET_KEY"] = os.getenv("JWT_SECRET_KEY")
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(days=7)

mongo = PyMongo(app)
jwt = JWTManager(app)

users_collection = mongo.db.users
otp_collection = mongo.db.otps

# Email Config
MAIL_SERVER = os.getenv("MAIL_SERVER")
MAIL_PORT = int(os.getenv("MAIL_PORT", 587))
MAIL_USERNAME = os.getenv("MAIL_USERNAME")
MAIL_PASSWORD = os.getenv("MAIL_PASSWORD")

def send_email(to_email, subject, body):
    msg = MIMEText(body)
    msg["Subject"] = subject
    msg["From"] = MAIL_USERNAME
    msg["To"] = to_email
    try:
        server = smtplib.SMTP(MAIL_SERVER, MAIL_PORT)
        server.starttls()
        server.login(MAIL_USERNAME, MAIL_PASSWORD)
        server.sendmail(MAIL_USERNAME, [to_email], msg.as_string())
        server.quit()
        return True
    except Exception as e:
        print(f"Email send error: {e}")
        return False

@app.route("/api/signup", methods=["POST"])
def signup():
    data = request.json
    name = data.get("name")
    email = data.get("email")
    password = data.get("password")

    if users_collection.find_one({"email": email}):
        return jsonify({"error": "Email already exists"}), 400

    hashed_pw = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
    user = {
        "name": name,
        "email": email,
        "password": hashed_pw,
        "email_verified": False
    }
    user_id = users_collection.insert_one(user).inserted_id

    otp_code = str(random.randint(100000, 999999))
    otp_collection.insert_one({
        "user_id": user_id,
        "otp": otp_code,
        "expires_at": datetime.utcnow() + timedelta(minutes=10)
    })

    send_email(email, "Your Email Verification OTP", f"Hi {name}, your OTP is: {otp_code}")
    return jsonify({"message": "User registered. Verify email via OTP."}), 201

@app.route("/api/verify-otp", methods=["POST"])
def verify_otp():
    data = request.json
    email = data.get("email")
    otp = data.get("otp")

    user = users_collection.find_one({"email": email})
    if not user:
        return jsonify({"error": "User not found"}), 404

    otp_record = otp_collection.find_one({"user_id": user["_id"], "otp": otp})
    if not otp_record:
        return jsonify({"error": "Invalid OTP"}), 400

    if datetime.utcnow() > otp_record["expires_at"]:
        return jsonify({"error": "OTP expired"}), 400

    users_collection.update_one({"_id": user["_id"]}, {"$set": {"email_verified": True}})
    otp_collection.delete_many({"user_id": user["_id"]})

    return jsonify({"message": "Email verified successfully"}), 200

@app.route("/api/login", methods=["POST"])
def login():
    data = request.json
    email = data.get("email")
    password = data.get("password")

    user = users_collection.find_one({"email": email})
    if not user:
        return jsonify({"error": "Invalid credentials"}), 401

    if not user.get("email_verified", False):
        return jsonify({"error": "Email not verified"}), 403

    if not bcrypt.checkpw(password.encode("utf-8"), user["password"]):
        return jsonify({"error": "Invalid credentials"}), 401

    token = create_access_token(identity=str(user["_id"]))
    return jsonify({
        "token": token,
        "user": {
            "id": str(user["_id"]),
            "name": user["name"],
            "email": user["email"]
        }
    })
@app.route("/api/resend-otp", methods=["POST"])
def resend_otp():
    data = request.json
    email = data.get("email")

    if not email:
        return jsonify({"error": "Email is required"}), 400

    user = users_collection.find_one({"email": email})
    if not user:
        return jsonify({"error": "User not found"}), 404

    if user.get("email_verified", False):
        return jsonify({"error": "Email already verified"}), 400

    otp_code = str(random.randint(100000, 999999))

    otp_collection.update_one(
        {"user_id": user["_id"]},
        {
            "$set": {
                "otp": otp_code,
                "expires_at": datetime.utcnow() + timedelta(minutes=10)
            }
        },
        upsert=True
    )

    # Replace with your send_email function
    success = send_email(email, "Your OTP Code", f"Your OTP is: {otp_code}")
    if not success:
        return jsonify({"error": "Failed to send OTP"}), 500

    return jsonify({"message": "OTP resent successfully"}), 200

if __name__ == "__main__":
    app.run(debug=True)
