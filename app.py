from flask import Flask, request, jsonify ,session ,url_for
from datetime import datetime, timedelta
from flask_bcrypt import Bcrypt
# from mysql.connector import connection
from mysql.connector import pooling
from flask_session import Session
from flask_cors import CORS
from otp import genotp
from cmail import send_mail
import re
import os
import uuid
import traceback
from werkzeug.utils import secure_filename
from flask import send_from_directory
import razorpay
from dotenv import load_dotenv
from decimal import Decimal
from werkzeug.middleware.proxy_fix import ProxyFix




app = Flask(__name__)

app.wsgi_app = ProxyFix(
    app.wsgi_app,
    x_for=1,
    x_proto=1,
    x_host=1,
    x_prefix=1
)

# Razorpay configuration
load_dotenv()

# Environment configuration
IS_PRODUCTION = os.getenv("APP_ENV", "development").lower() == "production"

RAZORPAY_KEY_ID = os.getenv("RAZORPAY_KEY_ID")
RAZORPAY_KEY_SECRET = os.getenv("RAZORPAY_KEY_SECRET")

if not RAZORPAY_KEY_ID or not RAZORPAY_KEY_SECRET:
    raise RuntimeError("Razorpay credentials are missing")

client = razorpay.Client(
    auth=(RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET)
)



# Secret key
FLASK_SECRET_KEY = os.getenv("FLASK_SECRET_KEY")

if not FLASK_SECRET_KEY:
    raise RuntimeError("FLASK_SECRET_KEY environment variable is missing")

app.secret_key = 'Movix@2026'



# Static folders
static_path = os.path.join(app.root_path, 'static', 'movie_posters')
os.makedirs(static_path, exist_ok=True)

# Session configuration
app.config['PREFERRED_URL_SCHEME'] = 'https' if IS_PRODUCTION else 'http'
app.config['SESSION_TYPE'] = 'filesystem'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=1)

app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'None' if IS_PRODUCTION else 'Lax'
app.config['SESSION_COOKIE_SECURE'] = IS_PRODUCTION

app.config['UPLOAD_FOLDER'] = os.path.join(
    app.root_path, 'static', 'uploads'
)

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

@app.route('/uploads/<path:filename>')
def uploaded_movie(filename):
    return send_from_directory(
        app.config['UPLOAD_FOLDER'],
        filename
    )

Session(app)


# it communication b/w React and backend

CORS(app, supports_credentials=True, origins=["https://movixmovix-movie-booking.vercel.app"])



bcrypt = Bcrypt(app)

MYSQL_PASSWORD = os.getenv("MYSQL_PASSWORD")

if not MYSQL_PASSWORD:
    raise RuntimeError(
        "MYSQL_PASSWORD environment variable is not set. "
        "Set it before starting the Flask application."
    )


mydb_pool = pooling.MySQLConnectionPool(
    pool_name="movix_pool",
    pool_size=5,
    pool_reset_session=True,
    host=os.getenv("MYSQL_HOST", "localhost"),
    user=os.getenv("MYSQL_USER", "root"),
    password=MYSQL_PASSWORD,
    database=os.getenv("MYSQL_DATABASE", "movix")
)



ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'webp'}

def allowed_file(filename):
    return (
        '.' in filename and
        filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS
    )

# Admin register 

@app.route('/admin/create', methods=['POST'])
def admincreate():
    mydb = None
    cursor = None
    try:
        mydb = mydb_pool.get_connection()
        data = request.get_json()
        if not data:
            return jsonify({"status": "failed", "message": "No input data given"}), 400

        username = (data.get('username') or '').strip()
        if not username:
            return jsonify({"status": "failed", "message": "Username is required"}), 400

        useremail = (data.get('useremail') or '').strip().lower()
        if not useremail:
            return jsonify({"status": "failed", "message": "Email is required"}), 400

        pattern = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
        if not pattern.match(useremail):
            return jsonify({"status": "failed", "message": "Invalid Email"}), 400

        userpassword = data.get('userpassword') or ''
        if not userpassword.strip():
            return jsonify({"status": "failed", "message": "Password is required"}), 400

        if len(userpassword) < 8:
            return jsonify({"status": "failed", "message": "Password must contain at least 8 characters"}), 400

        useraddress = (data.get('useraddress') or '').strip()
        if not useraddress:
            return jsonify({"status": "failed", "message": "Address is required"}), 400

        hash_password = bcrypt.generate_password_hash(userpassword).decode('utf-8')
        cursor = mydb.cursor()
        cursor.execute(
            'SELECT adminid, account_status, otp_expiry_time FROM admindata WHERE admin_useremail=%s',
            [useremail]
        )
        admin_storeddata = cursor.fetchone()

        if admin_storeddata:
            if admin_storeddata[1] == 'active':
                return jsonify({"status": "failed", "message": "Admin already exists"}), 409

            if admin_storeddata[2] and admin_storeddata[2] > datetime.now():
                return jsonify({
                    "status": "success",
                    "useremail": useremail,
                    "message": "OTP already sent. Please verify your email."
                }), 200

        server_otp = genotp()
        otp_expiry_time = datetime.now() + timedelta(minutes=5)

        if admin_storeddata:
            cursor.execute("""
                UPDATE admindata
                SET admin_username=%s, admin_userpassword=%s,
                    admin_useraddress=%s, otp=%s,
                    otp_expiry_time=%s, account_status='inactive'
                WHERE admin_useremail=%s
            """, [
                username, hash_password, useraddress,
                server_otp, otp_expiry_time, useremail
            ])
        else:
            cursor.execute("""
                INSERT INTO admindata
                (adminid, admin_username, admin_useremail,
                 admin_userpassword, admin_useraddress,
                 otp, otp_expiry_time, account_status)
                VALUES (UUID_TO_BIN(UUID()), %s, %s, %s, %s, %s, %s, 'inactive')
            """, [
                username, useremail, hash_password, useraddress,
                server_otp, otp_expiry_time
            ])

        mydb.commit()

        subject = 'MOVIX Admin Registration OTP'
        body = f'Your MOVIX Admin registration OTP is {server_otp}. It expires in 5 minutes.'
        send_mail(to=useremail, subject=subject, body=body)

        return jsonify({
            "status": "success",
            "useremail": useremail,
            "message": "OTP has been sent to your email"
        }), 200

    except Exception as e:
        if mydb is not None:
            mydb.rollback()
        print("Error in admin registration:", str(e))
        return jsonify({"status": "failed", "message": "Admin registration failed"}), 500

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception as cursor_error:
                print("Error closing MySQL cursor:", cursor_error)

        if mydb is not None:
            try:
                mydb.close()  # Return the connection to the pool.
            except Exception as close_error:
                print("Error returning MySQL connection to pool:", close_error)

# Admin otpverify

@app.route('/admin/otpverify', methods=['POST'])
def admin_otpverify():
    mydb = None
    cursor = None
    try:
        mydb = mydb_pool.get_connection()
        data = request.get_json()
        if not data:
            return jsonify({"status": "failed", "message": "No input data was given"}), 400

        user_otp = (data.get('otp') or '').strip()
        useremail = (data.get('userEmail') or '').strip().lower()

        if not useremail or not user_otp:
            return jsonify({"status": "failed", "message": "Email and OTP are required"}), 400
        cursor = mydb.cursor()
        cursor.execute("""
            SELECT adminid, account_status, otp_expiry_time, otp
            FROM admindata
            WHERE admin_useremail=%s
        """, [useremail])

        admin_storeddata = cursor.fetchone()

        if not admin_storeddata:
            return jsonify({"status": "failed", "message": "No admin found"}), 404

        if admin_storeddata[1] == 'active':
            return jsonify({"status": "failed", "message": "Admin already verified"}), 409

        if not admin_storeddata[2] or admin_storeddata[2] <= datetime.now():
            return jsonify({"status": "failed", "message": "OTP expired. Please register again."}), 401

        if not admin_storeddata[3] or admin_storeddata[3] != user_otp:
            return jsonify({"status": "failed", "message": "Invalid OTP"}), 400

        cursor.execute("""
            UPDATE admindata
            SET otp=NULL, otp_expiry_time=NULL, account_status='active'
            WHERE admin_useremail=%s
        """, [useremail])

        mydb.commit()

        return jsonify({
            "status": "success",
            "message": "Admin OTP verification successful"
        }), 200

    except Exception as e:
        if mydb is not None:
            mydb.rollback()
        print("Error in admin OTP verification:", str(e))
        return jsonify({"status": "failed", "message": "OTP verification failed"}), 500

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception as cursor_error:
                print("Error closing MySQL cursor:", cursor_error)

        if mydb is not None:
            try:
                mydb.close()  # Return the connection to the pool.
            except Exception as close_error:
                print("Error returning MySQL connection to pool:", close_error)


# Admin login 

@app.route('/admin/login', methods=['POST'])
def adminlogin():
    mydb = None
    cursor = None
    try:
        mydb = mydb_pool.get_connection()
        data = request.get_json()
        if not data:
            return jsonify({"status": "failed", "message": "No input data was given"}), 400

        login_useremail = (data.get('email') or '').strip().lower()
        if not login_useremail:
            return jsonify({"status": "failed", "message": "Email required"}), 400

        login_userpassword = data.get('password') or ''
        if not login_userpassword:
            return jsonify({"status": "failed", "message": "Password required"}), 400
        cursor = mydb.cursor()
        cursor.execute("""
            SELECT BIN_TO_UUID(adminid), account_status,
                   admin_userpassword, admin_username
            FROM admindata
            WHERE admin_useremail=%s
        """, [login_useremail])

        admin_storeddata = cursor.fetchone()

        if not admin_storeddata:
            return jsonify({"status": "failed", "message": "No admin account found"}), 404

        if admin_storeddata[1] != 'active':
            return jsonify({
                "status": "failed",
                "message": "Admin account is not verified. Please verify your email."
            }), 401

        if bcrypt.check_password_hash(admin_storeddata[2], login_userpassword):
            session.permanent = True
            session['adminid'] = admin_storeddata[0]
            session['adminname'] = admin_storeddata[3]
            session['admin_email'] = login_useremail

            return jsonify({
                "status": "success",
                "adminid": session.get('adminid'),
                "adminemail": session.get('admin_email'),
                "adminname": session.get('adminname'),
                "message": "Admin login successful"
            }), 200

        return jsonify({"status": "failed", "message": "Invalid password"}), 401

    except Exception as e:
        print("Error in admin login:", str(e))
        return jsonify({"status": "failed", "message": "Login verification failed"}), 500

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception as cursor_error:
                print("Error closing MySQL cursor:", cursor_error)

        if mydb is not None:
            try:
                mydb.close()  # Return the connection to the pool.
            except Exception as close_error:
                print("Error returning MySQL connection to pool:", close_error)

@app.route('/admin/dashboard', methods=['GET'])
def admin_dashboard():
    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Please login as admin"
        }), 401

    return jsonify({
        "status": "success",
        "message": "Admin dashboard route working"
    }), 200


@app.route('/admin/logout', methods=['POST'])
def admin_logout():
    try:
        session.pop('adminid', None)
        session.pop('adminname', None)
        session.pop('admin_email', None)

        return jsonify({
            "status": "success",
            "message": "Admin logged out successfully"
        }), 200

    except Exception as e:
        print("Admin logout error:", e)
        return jsonify({
            "status": "failed",
            "message": "Unable to logout"
        }), 500

# Admin can add movies
@app.route('/admin/movies/add', methods=['POST'])
def add_movie():
    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Please login as admin"
        }), 401
    
    mydb = None
    cursor = None
    poster_path = None

    try:
        mydb = mydb_pool.get_connection()
        title = request.form.get('movie_title', '').strip()
        description = request.form.get('description', '').strip()
        genre = request.form.get('genre', '').strip()
        rating = request.form.get('rating', '0').strip()
        language = request.form.get('language', '').strip()
        duration = request.form.get('duration', '').strip()
        release_date = request.form.get('release_date', '').strip()
        status = request.form.get('status', 'upcoming').strip()

        if not all([title, genre, language, duration, release_date]):
            return jsonify({
                "status": "failed",
                "message": "Please provide all required fields"
            }), 400

        if not duration.isdigit() or int(duration) <= 0:
            return jsonify({
                "status": "failed",
                "message": "Invalid movie duration"
            }), 400

        if status not in ['now_showing', 'upcoming', 'inactive']:
            return jsonify({
                "status": "failed",
                "message": "Invalid movie status"
            }), 400

        try:
            datetime.strptime(release_date, '%Y-%m-%d')
        except ValueError:
            return jsonify({
                "status": "failed",
                "message": "Release date must be YYYY-MM-DD"
            }), 400
        try :
            rating = float(rating)

            if not 0 <= rating <= 10:
                return jsonify({
                        "status": "failed",
                        "message": "Rating must be between 0 and 10"
                    }), 400

        except (ValueError, TypeError):
                return jsonify({
                    "status": "failed",
                    "message": "Invalid movie rating"
                }), 400

        poster = request.files.get('poster')
        filename = None

        if poster and poster.filename:
            if not allowed_file(poster.filename):
                return jsonify({
                    "status": "failed",
                    "message": "Invalid poster format"
                }), 400

            ext = poster.filename.rsplit('.', 1)[1].lower()
            filename = f"{uuid.uuid4().hex}.{ext}"

            os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
            poster_path = os.path.join(
                app.config['UPLOAD_FOLDER'], filename
            )
            poster.save(poster_path)
        cursor = mydb.cursor()

        cursor.execute("""
            INSERT INTO movies
            (movie_title, description, genre, language,
            duration, release_date, poster, status, rating)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
        """, (
            title, description, genre, language,
            int(duration), release_date, filename, status, rating
        ))

        mydb.commit()

        return jsonify({
            "status": "success",
            "message": "Movie added successfully",
            "movie_id": cursor.lastrowid
        }), 201

    except Exception as e:
        if mydb is not None:
            mydb.rollback()
        if poster_path and os.path.exists(poster_path):
            os.remove(poster_path)

        print("Add movie error:", e)

        return jsonify({
            "status": "failed",
            "message": "Unable to add movie"
        }), 500

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception as cursor_error:
                print("Error closing MySQL cursor:", cursor_error)

        if mydb is not None:
            try:
                mydb.close()  # Return the connection to the pool.
            except Exception as close_error:
                print("Error returning MySQL connection to pool:", close_error)

# What movies is add can see by admin 

@app.route('/admin/movies', methods=['GET'])
def get_admin_movies():
    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Please login as admin"
        }), 401

    mydb = None
    db = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        db = mydb
        cursor = db.cursor(dictionary=True)
        cursor.execute("""
            SELECT
                movie_id,
                movie_title,
                description,
                genre,
                language,
                duration,
                release_date,
                poster,
                status,
                rating
            FROM movies
            ORDER BY movie_id DESC
        """)
        movies = cursor.fetchall()

        for movie in movies:
            if movie.get('release_date'):
                movie['release_date'] = movie['release_date'].strftime('%Y-%m-%d')

            if movie.get('poster'):
                movie['poster_url'] = url_for(
                    'static',
                    filename=f"uploads/{movie['poster']}",
                    _external=True
                )
            else:
                movie['poster_url'] = None

        return jsonify({
            "status": "success",
            "total_movies": len(movies),
            "movies": movies
        }), 200

    except Exception as e:
        print("Get movies error:", str(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to fetch movies"
        }), 500

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception as cursor_error:
                print("Error closing MySQL cursor:", cursor_error)

        if mydb is not None:
            try:
                mydb.close()  # Return the connection to the pool.
            except Exception as close_error:
                print("Error returning MySQL connection to pool:", close_error)


# Updating the movies details
@app.route('/admin/movies/update/<int:movie_id>', methods=['PUT'])
def update_movie(movie_id):
    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Please login as admin"
        }), 401

    mydb = None
    cursor = None
    new_poster_path = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor(dictionary=True)

        cursor.execute(
            "SELECT poster FROM movies WHERE movie_id = %s",
            (movie_id,)
        )
        existing_movie = cursor.fetchone()

        if not existing_movie:
            return jsonify({
                "status": "failed",
                "message": "Movie not found"
            }), 404

        movie_title = request.form.get('movie_title')
        description = request.form.get('description')
        genre = request.form.get('genre')
        rating = request.form.get('rating', '0').strip()
        language = request.form.get('language')
        duration = request.form.get('duration')
        release_date = request.form.get('release_date')
        status = request.form.get('status')

        if not all([movie_title, genre, language, duration, release_date, status]):
            return jsonify({
                "status": "failed",
                "message": "Please fill all required fields"
            }), 400

        if not duration.isdigit() or int(duration) <= 0:
            return jsonify({
                "status": "failed",
                "message": "Invalid duration"
            }), 400

        if status not in ['now_showing', 'upcoming', 'inactive']:
            return jsonify({
                "status": "failed",
                "message": "Invalid movie status"
            }), 400
        
        try:
            rating = float(rating)

            if not 0 <= rating <= 10:
                return jsonify({
                    "status": "failed",
                    "message": "Rating must be between 0 and 10"
                }), 400

        except (ValueError, TypeError):
            return jsonify({
                "status": "failed",
                "message": "Invalid movie rating"
            }), 400
        
        poster = existing_movie['poster']
        poster_file = request.files.get('poster')

        if poster_file and poster_file.filename:
            if not allowed_file(poster_file.filename):
                return jsonify({
                    "status": "failed",
                    "message": "Invalid poster format"
                }), 400

            new_filename = f"{uuid.uuid4().hex}.{poster_file.filename.rsplit('.', 1)[1].lower()}"
            new_poster_path = os.path.join(
                app.config['UPLOAD_FOLDER'],
                new_filename
            )
            poster_file.save(new_poster_path)
            poster = new_filename

            cursor.execute("""
                UPDATE movies
                SET movie_title = %s,
                    description = %s,
                    genre = %s,
                    language = %s,
                    duration = %s,
                    release_date = %s,
                    poster = %s,
                    status = %s,
                    rating = %s
                WHERE movie_id = %s
            """, (
                movie_title,
                description,
                genre,
                language,
                int(duration),
                release_date,
                poster,
                status,
                rating,
                movie_id
            ))

        mydb.commit()

        return jsonify({
            "status": "success",
            "message": "Movie updated successfully"
        }), 200

    except Exception as e:
        if mydb is not None:
            mydb.rollback()
        if new_poster_path and os.path.exists(new_poster_path):
            os.remove(new_poster_path)

        print("Update movie error:", str(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to update movie"
        }), 500

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception as cursor_error:
                print("Error closing MySQL cursor:", cursor_error)

        if mydb is not None:
            try:
                mydb.close()  # Return the connection to the pool.
            except Exception as close_error:
                print("Error returning MySQL connection to pool:", close_error)

# Admin can detele the movies


@app.route('/admin/movies/delete/<int:movie_id>', methods=['DELETE'])
def delete_movie(movie_id):
    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Please login as admin"
        }), 401

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor(dictionary=True)

        cursor.execute(
            "SELECT poster FROM movies WHERE movie_id = %s",
            (movie_id,)
        )
        movie = cursor.fetchone()

        if not movie:
            return jsonify({
                "status": "failed",
                "message": "Movie not found"
            }), 404

        cursor.execute(
            "DELETE FROM movies WHERE movie_id = %s",
            (movie_id,)
        )

        mydb.commit()

        poster = movie.get('poster')

        if poster:
            poster_path = os.path.join(
                app.config['UPLOAD_FOLDER'],
                poster
            )

            if os.path.exists(poster_path):
                os.remove(poster_path)

        return jsonify({
            "status": "success",
            "message": "Movie deleted successfully"
        }), 200

    except Exception as e:
        try:
            if mydb is not None:
                mydb.rollback()
        except Exception as rollback_error:
            print("Rollback error:", rollback_error)

        print("Delete movie error:", str(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to delete movie"
        }), 500

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception as cursor_error:
                print("Error closing MySQL cursor:", cursor_error)

        if mydb is not None:
            try:
                mydb.close()  # Return the connection to the pool.
            except Exception as close_error:
                print("Error returning MySQL connection to pool:", close_error)

# Add threatre 

@app.route('/admin/theatres/add', methods=['POST'])
def add_theatre():
    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Please login as admin"
        }), 401

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        data = request.get_json()

        if not data:
            return jsonify({
                "status": "failed",
                "message": "Invalid request data"
            }), 400

        theatre_name = data.get('theatre_name', '').strip()
        theatre_address = data.get('theatre_address', '').strip()

        if not theatre_name or not theatre_address:
            return jsonify({
                "status": "failed",
                "message": "Theatre name and address are required"
            }), 400
        cursor = mydb.cursor()

        cursor.execute("""
            INSERT INTO theatres (theatre_name, theatre_address)
            VALUES (%s, %s)
        """, (theatre_name, theatre_address))

        mydb.commit()

        theatre_id = cursor.lastrowid

        return jsonify({
            "status": "success",
            "message": "Theatre added successfully",
            "theatre_id": theatre_id
        }), 201

    except Exception as e:
        if mydb is not None:
            mydb.rollback()
        print("Add theatre error:", str(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to add theatre"
        }), 500

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception as cursor_error:
                print("Error closing MySQL cursor:", cursor_error)

        if mydb is not None:
            try:
                mydb.close()  # Return the connection to the pool.
            except Exception as close_error:
                print("Error returning MySQL connection to pool:", close_error)


# Get route of the theatres
@app.route('/admin/theatres', methods=['GET'])
def get_all_theatres():
    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Please login as admin"
        }), 401

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor(dictionary=True)

        cursor.execute("""
            SELECT theatre_id, theatre_name, theatre_address
            FROM theatres
            ORDER BY theatre_id DESC
        """)

        theatres = cursor.fetchall()

        return jsonify({
            "status": "success",
            "total_theatres": len(theatres),
            "theatres": theatres
        }), 200

    except Exception as e:
        print("Get theatres error:", str(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to fetch theatres"
        }), 500

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception as cursor_error:
                print("Error closing MySQL cursor:", cursor_error)

        if mydb is not None:
            try:
                mydb.close()  # Return the connection to the pool.
            except Exception as close_error:
                print("Error returning MySQL connection to pool:", close_error)


# Update the threatres
@app.route('/admin/theatres/update/<int:theatre_id>', methods=['PUT'])
def update_theatre(theatre_id):
    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Please login as admin"
        }), 401

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        data = request.get_json()

        if not data:
            return jsonify({
                "status": "failed",
                "message": "Invalid request data"
            }), 400

        theatre_name = data.get('theatre_name', '').strip()
        theatre_address = data.get('theatre_address', '').strip()

        if not theatre_name or not theatre_address:
            return jsonify({
                "status": "failed",
                "message": "Theatre name and address are required"
            }), 400
        cursor = mydb.cursor()

        cursor.execute(
            "SELECT theatre_id FROM theatres WHERE theatre_id = %s",
            (theatre_id,)
        )

        if not cursor.fetchone():
            return jsonify({
                "status": "failed",
                "message": "Theatre not found"
            }), 404

        cursor.execute("""
            UPDATE theatres
            SET theatre_name = %s, theatre_address = %s
            WHERE theatre_id = %s
        """, (theatre_name, theatre_address, theatre_id))

        mydb.commit()

        return jsonify({
            "status": "success",
            "message": "Theatre updated successfully"
        }), 200

    except Exception as e:
        if mydb is not None:
            mydb.rollback()
        print("Update theatre error:", str(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to update theatre"
        }), 500

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception as cursor_error:
                print("Error closing MySQL cursor:", cursor_error)

        if mydb is not None:
            try:
                mydb.close()  # Return the connection to the pool.
            except Exception as close_error:
                print("Error returning MySQL connection to pool:", close_error)

# Delete Theatres

@app.route('/admin/theatres/delete/<int:theatre_id>', methods=['DELETE'])
def delete_theatre(theatre_id):
    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Please login as admin"
        }), 401

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor()

        cursor.execute(
            "SELECT theatre_id FROM theatres WHERE theatre_id = %s",
            (theatre_id,)
        )

        theatre = cursor.fetchone()

        if not theatre:
            return jsonify({
                "status": "failed",
                "message": "Theatre not found"
            }), 404

        cursor.execute(
            "DELETE FROM theatres WHERE theatre_id = %s",
            (theatre_id,)
        )

        mydb.commit()

        return jsonify({
            "status": "success",
            "message": "Theatre deleted successfully"
        }), 200

    except Exception as e:
        if mydb is not None:
            mydb.rollback()
        print("Delete theatre error:", str(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to delete theatre"
        }), 500

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception as cursor_error:
                print("Error closing MySQL cursor:", cursor_error)

        if mydb is not None:
            try:
                mydb.close()  # Return the connection to the pool.
            except Exception as close_error:
                print("Error returning MySQL connection to pool:", close_error)


# Management of the Screens

@app.route('/admin/screens/add', methods=['POST'])
def add_screen():
    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Please login as admin"
        }), 401

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        data = request.get_json()

        if not data:
            return jsonify({
                "status": "failed",
                "message": "Invalid request data"
            }), 400

        theatre_id = data.get('theatre_id')
        screen_name = data.get('screen_name', '').strip()
        total_seats = data.get('total_seats')

        if not theatre_id or not screen_name or total_seats is None:
            return jsonify({
                "status": "failed",
                "message": "All fields are required"
            }), 400

        try:
            theatre_id = int(theatre_id)
            total_seats = int(total_seats)
        except (ValueError, TypeError):
            return jsonify({
                "status": "failed",
                "message": "Invalid theatre ID or seat capacity"
            }), 400

        if theatre_id <= 0 or total_seats <= 0:
            return jsonify({
                "status": "failed",
                "message": "Theatre ID and total seats must be positive"
            }), 400
        cursor = mydb.cursor()

        cursor.execute(
            "SELECT theatre_id FROM theatres WHERE theatre_id = %s",
            (theatre_id,)
        )

        if not cursor.fetchone():
            return jsonify({
                "status": "failed",
                "message": "Theatre not found"
            }), 404

        cursor.execute("""
            INSERT INTO screens (theatre_id, screen_name, total_seats)
            VALUES (%s, %s, %s)
        """, (theatre_id, screen_name, total_seats))

        mydb.commit()

        return jsonify({
            "status": "success",
            "message": "Screen added successfully",
            "screen_id": cursor.lastrowid
        }), 201

    except Exception as e:
        if mydb is not None:
            mydb.rollback()
        print("Add screen error:", str(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to add screen"
        }), 500

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception as cursor_error:
                print("Error closing MySQL cursor:", cursor_error)

        if mydb is not None:
            try:
                mydb.close()  # Return the connection to the pool.
            except Exception as close_error:
                print("Error returning MySQL connection to pool:", close_error)


# Admin screens get route
@app.route('/admin/screens', methods=['GET'])
def get_all_screens():
    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Please login as admin"
        }), 401

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                s.screen_id,
                s.theatre_id,
                s.screen_name,
                s.total_seats,
                t.theatre_name,
                t.theatre_address
            FROM screens s
            JOIN theatres t ON s.theatre_id = t.theatre_id
            ORDER BY s.screen_id DESC
        """)

        screens = cursor.fetchall()

        return jsonify({
            "status": "success",
            "total_screens": len(screens),
            "screens": screens
        }), 200

    except Exception as e:
        print("Get screens error:", repr(e))
        import traceback
        traceback.print_exc()

        return jsonify({
            "status": "failed",
            "message": "Unable to fetch screens"
        }), 500

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception as cursor_error:
                print("Error closing MySQL cursor:", cursor_error)

        if mydb is not None:
            try:
                mydb.close()  # Return the connection to the pool.
            except Exception as close_error:
                print("Error returning MySQL connection to pool:", close_error)


# Update screens

@app.route('/admin/screens/update/<int:screen_id>', methods=['PUT'])
def update_screen(screen_id):
    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Please login as admin"
        }), 401

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        data = request.get_json()

        if not data:
            return jsonify({
                "status": "failed",
                "message": "Invalid request data"
            }), 400

        theatre_id = data.get('theatre_id')
        screen_name = data.get('screen_name', '').strip()
        total_seats = data.get('total_seats')

        if not theatre_id or not screen_name or total_seats is None:
            return jsonify({
                "status": "failed",
                "message": "All fields are required"
            }), 400

        try:
            theatre_id = int(theatre_id)
            total_seats = int(total_seats)
        except (ValueError, TypeError):
            return jsonify({
                "status": "failed",
                "message": "Invalid theatre ID or seat capacity"
            }), 400

        if theatre_id <= 0 or total_seats <= 0:
            return jsonify({
                "status": "failed",
                "message": "Theatre ID and total seats must be positive"
            }), 400
        cursor = mydb.cursor()

        cursor.execute(
            "SELECT screen_id FROM screens WHERE screen_id = %s",
            (screen_id,)
        )

        if not cursor.fetchone():
            return jsonify({
                "status": "failed",
                "message": "Screen not found"
            }), 404

        cursor.execute(
            "SELECT theatre_id FROM theatres WHERE theatre_id = %s",
            (theatre_id,)
        )

        if not cursor.fetchone():
            return jsonify({
                "status": "failed",
                "message": "Theatre not found"
            }), 404

        cursor.execute("""
            UPDATE screens
            SET theatre_id = %s,
                screen_name = %s,
                total_seats = %s
            WHERE screen_id = %s
        """, (theatre_id, screen_name, total_seats, screen_id))

        mydb.commit()

        return jsonify({
            "status": "success",
            "message": "Screen updated successfully"
        }), 200

    except Exception as e:
        if mydb is not None:
            mydb.rollback()
        print("Update screen error:", str(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to update screen"
        }), 500

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception as cursor_error:
                print("Error closing MySQL cursor:", cursor_error)

        if mydb is not None:
            try:
                mydb.close()  # Return the connection to the pool.
            except Exception as close_error:
                print("Error returning MySQL connection to pool:", close_error)

# Delete screens

@app.route('/admin/screens/delete/<int:screen_id>', methods=['DELETE'])
def delete_screen(screen_id):
    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Please login as admin"
        }), 401

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor()

        cursor.execute(
            "SELECT screen_id FROM screens WHERE screen_id = %s",
            (screen_id,)
        )

        screen = cursor.fetchone()

        if not screen:
            return jsonify({
                "status": "failed",
                "message": "Screen not found"
            }), 404

        cursor.execute(
            "DELETE FROM screens WHERE screen_id = %s",
            (screen_id,)
        )

        mydb.commit()

        return jsonify({
            "status": "success",
            "message": "Screen deleted successfully"
        }), 200

    except Exception as e:
        if mydb is not None:
            mydb.rollback()
        print("Delete screen error:", str(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to delete screen"
        }), 500

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception as cursor_error:
                print("Error closing MySQL cursor:", cursor_error)

        if mydb is not None:
            try:
                mydb.close()  # Return the connection to the pool.
            except Exception as close_error:
                print("Error returning MySQL connection to pool:", close_error)


# Shows


@app.route('/admin/shows/add', methods=['POST'])
def add_show():

    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Please login as admin"
        }), 401

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor(dictionary=True)

        data = request.get_json()

        if not data:
            return jsonify({
                "status": "failed",
                "message": "Invalid request data"
            }), 400

        movie_id = data.get('movie_id')
        screen_id = data.get('screen_id')
        show_date = data.get('show_date')
        show_time = data.get('show_time')
        ticket_price = data.get('ticket_price')

        if any(value is None or str(value).strip() == "" for value in [
            movie_id, screen_id, show_date, show_time, ticket_price
        ]):
            return jsonify({
                "status": "failed",
                "message": "All fields are required"
            }), 400

        try:
            from datetime import datetime
            from decimal import Decimal, InvalidOperation

            movie_id = int(movie_id)
            screen_id = int(screen_id)

            parsed_date = datetime.strptime(
                show_date, "%Y-%m-%d"
            ).date()

            parsed_time = datetime.strptime(
                show_time, "%H:%M"
            ).time()

            ticket_price = Decimal(str(ticket_price))

        except (ValueError, TypeError, InvalidOperation):
            return jsonify({
                "status": "failed",
                "message": "Invalid movie, screen, date, time or price"
            }), 400

        if movie_id <= 0 or screen_id <= 0:
            return jsonify({
                "status": "failed",
                "message": "Invalid movie or screen ID"
            }), 400

        if not ticket_price.is_finite() or ticket_price <= 0:
            return jsonify({
                "status": "failed",
                "message": "Ticket price must be greater than zero"
            }), 400

        # CHECK MOVIE
        cursor.execute("""
            SELECT movie_id, status
            FROM movies
            WHERE movie_id = %s
        """, (movie_id,))

        movie = cursor.fetchone()

        if not movie:
            return jsonify({
                "status": "failed",
                "message": "Movie not found"
            }), 404

        if movie['status'] != 'now_showing':
            return jsonify({
                "status": "failed",
                "message": "Only now showing movies can be scheduled"
            }), 400

        # CHECK SCREEN AND GET THEATRE
        cursor.execute("""
            SELECT screen_id, theatre_id
            FROM screens
            WHERE screen_id = %s
        """, (screen_id,))

        screen = cursor.fetchone()

        if not screen:
            return jsonify({
                "status": "failed",
                "message": "Screen not found"
            }), 404

        # CHECK DUPLICATE SHOW
        cursor.execute("""
            SELECT show_id
            FROM movie_shows
            WHERE screen_id = %s
              AND show_date = %s
              AND show_time = %s
        """, (screen_id, parsed_date, parsed_time))

        if cursor.fetchone():
            return jsonify({
                "status": "failed",
                "message": "A show is already scheduled for this screen at this date and time"
            }), 409

        # INSERT INTO MOVIE_SHOWS
        cursor.execute("""
            INSERT INTO movie_shows (
                movie_id,
                screen_id,
                show_date,
                show_time,
                ticket_price,
                show_status
            )
            VALUES (%s, %s, %s, %s, %s, 'active')
        """, (
            movie_id,
            screen_id,
            parsed_date,
            parsed_time,
            ticket_price
        ))

        mydb.commit()

        return jsonify({
            "status": "success",
            "message": "Show added successfully",
            "show_id": cursor.lastrowid,
            "theatre_id": screen['theatre_id']
        }), 201

    except Exception as e:
        if mydb:
            mydb.rollback()

        print("Add show error:", repr(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to add show"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if mydb and mydb.is_connected():
            mydb.close()


# Show get route

# Get all shows

@app.route('/admin/shows', methods=['GET'])
def get_all_shows():

    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Please login as admin"
        }), 401

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                ms.show_id,
                ms.movie_id,
                m.movie_title,
                t.theatre_id,
                t.theatre_name,
                t.theatre_address,
                ms.screen_id,
                s.screen_name,
                s.total_seats,
                ms.show_date,
                ms.show_time,
                ms.ticket_price,
                ms.show_status
            FROM movie_shows ms
            JOIN movies m
                ON ms.movie_id = m.movie_id
            JOIN screens s
                ON ms.screen_id = s.screen_id
            JOIN theatres t
                ON s.theatre_id = t.theatre_id
            ORDER BY ms.show_date DESC, ms.show_time DESC
        """)

        shows = cursor.fetchall()

        for show in shows:
            if show.get('show_date'):
                show['show_date'] = show['show_date'].strftime('%Y-%m-%d')

            if show.get('show_time'):
                show['show_time'] = str(show['show_time'])

        return jsonify({
            "status": "success",
            "total_shows": len(shows),
            "shows": shows
        }), 200

    except Exception as e:
        print("Get shows error:", repr(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to fetch shows"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if mydb and mydb.is_connected():
            mydb.close()

# Update the show details

@app.route('/admin/shows/update/<int:show_id>', methods=['PUT'])
def update_show(show_id):

    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Please login as admin"
        }), 401

    data = request.get_json()

    movie_id = data.get('movie_id')
    theatre_id = data.get('theatre_id')
    screen_id = data.get('screen_id')
    show_date = data.get('show_date')
    show_time = data.get('show_time')
    ticket_price = data.get('ticket_price')

    if not all([movie_id, theatre_id, screen_id,
                show_date, show_time, ticket_price]):
        return jsonify({
            "status": "failed",
            "message": "All fields are required"
        }), 400

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor(dictionary=True)

        cursor.execute(
            "SELECT show_id FROM shows WHERE show_id = %s",
            (show_id,)
        )

        if not cursor.fetchone():
            return jsonify({
                "status": "failed",
                "message": "Show not found"
            }), 404

        cursor.execute("""
            UPDATE shows
            SET movie_id = %s,
                theatre_id = %s,
                screen_id = %s,
                show_date = %s,
                show_time = %s,
                ticket_price = %s
            WHERE show_id = %s
        """, (
            movie_id,
            theatre_id,
            screen_id,
            show_date,
            show_time,
            ticket_price,
            show_id
        ))

        mydb.commit()

        return jsonify({
            "status": "success",
            "message": "Show updated successfully"
        }), 200

    except Exception as e:
        if mydb:
            try:
                mydb.rollback()
            except Exception:
                pass

        print("Update show error:", repr(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to update show"
        }), 500

    finally:
        if cursor:
            cursor.close()

        # if mydb and mydb.is_connected():
        #     mydb.close()

# Delete show details route

@app.route('/admin/shows/delete/<int:show_id>', methods=['DELETE'])
def delete_show(show_id):

    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Please login as admin"
        }), 401

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor()

        cursor.execute(
            "SELECT show_id FROM shows WHERE show_id = %s",
            (show_id,)
        )

        if not cursor.fetchone():
            return jsonify({
                "status": "failed",
                "message": "Show not found"
            }), 404

        cursor.execute(
            "DELETE FROM shows WHERE show_id = %s",
            (show_id,)
        )

        mydb.commit()

        return jsonify({
            "status": "success",
            "message": "Show deleted successfully"
        }), 200

    except Exception as e:
        if mydb:
            try:
                mydb.rollback()
            except Exception:
                pass

        print("Delete show error:", repr(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to delete show"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if mydb and mydb.is_connected():
            mydb.close()


# User booking details see by admin 
@app.route('/admin/bookings', methods=['GET'])
def admin_view_bookings():

    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Admin login required"
        }), 401

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                b.booking_id,
                BIN_TO_UUID(b.userid) AS userid,

                u.username,
                u.useremail,
                u.userphone,

                b.show_id,
                m.movie_title,

                t.theatre_name,
                s.screen_name,

                DATE_FORMAT(ms.show_date, '%Y-%m-%d') AS show_date,
                TIME_FORMAT(ms.show_time, '%H:%i:%s') AS show_time,

                b.total_seats,
                b.total_amount,
                b.booking_status,

                b.razorpay_order_id,
                b.razorpay_payment_id,

                DATE_FORMAT(
                    b.booked_at, '%Y-%m-%d %H:%i:%s'
                ) AS booked_at,

                (
                    SELECT GROUP_CONCAT(
                        bs.seat_number
                        ORDER BY bs.seat_number
                        SEPARATOR ', '
                    )
                    FROM booking_seats bs
                    WHERE bs.booking_id = b.booking_id
                      AND bs.seat_status = 'booked'
                ) AS seat_numbers

            FROM bookings b

            JOIN users u
                ON b.userid = u.userid

            JOIN movie_shows ms
                ON b.show_id = ms.show_id

            JOIN movies m
                ON ms.movie_id = m.movie_id

            JOIN screens s
                ON ms.screen_id = s.screen_id

            JOIN theatres t
                ON s.theatre_id = t.theatre_id

            WHERE b.booking_status = 'confirmed'

            ORDER BY b.booked_at DESC
        """)

        bookings = cursor.fetchall()

        for booking in bookings:
            booking['total_amount'] = float(
                booking['total_amount']
            )

        return jsonify({
            "status": "success",
            "total_bookings": len(bookings),
            "bookings": bookings
        }), 200

    except Exception as e:
        print("Admin bookings error:", repr(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to fetch bookings"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if mydb:
            mydb.close()




# User Routes
# User register route
@app.route('/user/register', methods=['POST'])
def user_register():
    mydb = None
    cursor = None
    try:
        mydb = mydb_pool.get_connection()
        data = request.get_json()
        if not data:
            return jsonify({"status": "failed", "message": "No input data given"}), 400

        # Get user details
        username = data.get('username', '').strip()
        useremail = data.get('useremail', '').strip().lower()
        userpassword = data.get('userpassword', '')

        # Validate inputs
        if not username:
            return jsonify({"status": "failed", "message": "Username is required"}), 400
        if not useremail:
            return jsonify({"status": "failed", "message": "Email is required"}), 400

        email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        if not re.match(email_pattern, useremail):
            return jsonify({"status": "failed", "message": "Invalid email address"}), 400
        if not userpassword or len(userpassword) < 8:
            return jsonify({"status": "failed", "message": "Password must contain at least 8 characters"}), 400

        # Hash password and generate OTP
        hash_password = bcrypt.generate_password_hash(userpassword).decode('utf-8')
        server_otp = str(genotp())
        otp_expiry_time = datetime.now() + timedelta(minutes=5)

        # Check existing user
        cursor = mydb.cursor()
        cursor.execute("SELECT account_status, otp_expiry_time FROM users WHERE useremail = %s", [useremail])
        user_storeddata = cursor.fetchone()

        if user_storeddata:
            if user_storeddata[0] == 'active':
                return jsonify({"status": "failed", "message": "User already exists"}), 409

            if user_storeddata[1] and user_storeddata[1] > datetime.now():
                session.permanent = True
                session['register_email'] = useremail
                session['register_status'] = 'pending'
                return jsonify({"status": "success", "message": "OTP already sent. Please verify your email."}), 200

            # Update inactive user
            cursor.execute(
                "UPDATE users SET username=%s, userpassword=%s, otp=%s, otp_expiry_time=%s, account_status='inactive' WHERE useremail=%s",
                [username, hash_password, server_otp, otp_expiry_time, useremail]
            )
        else:
            # Insert new user
            cursor.execute(
                "INSERT INTO users(userid, username, useremail, userpassword, otp, otp_expiry_time, account_status) VALUES(UUID_TO_BIN(UUID()), %s, %s, %s, %s, %s, 'inactive')",
                [username, useremail, hash_password, server_otp, otp_expiry_time]
            )

        mydb.commit()

        # Send OTP email
        subject = "Movix Account Registration OTP"
        body = f"Hello {username},\n\nWelcome to Movix!\n\nYour OTP is: {server_otp}\n\nThis OTP expires in 5 minutes.\n\nDo not share this OTP with anyone."
        send_mail(to=useremail, subject=subject, body=body)

        # Create registration session
        session.permanent = True
        session['register_email'] = useremail
        session['register_status'] = 'pending'

        return jsonify({"status": "success", "useremail": useremail, "message": "Registration successful. OTP sent to your email."}), 200

    except Exception as e:
        if mydb is not None:
            mydb.rollback()
        print("Error in user registration:", str(e))
        return jsonify({"status": "failed", "message": "Registration failed"}), 500

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception as cursor_error:
                print("Error closing MySQL cursor:", cursor_error)

        if mydb is not None:
            try:
                mydb.close()  # Return the connection to the pool.
            except Exception as close_error:
                print("Error returning MySQL connection to pool:", close_error)

# User otpverify route
@app.route('/user/otpverify', methods=['POST'])
def user_otpverify():
    mydb = None
    cursor = None
    try:
        mydb = mydb_pool.get_connection()
        data = request.get_json()
        if not data:
            return jsonify({"status": "failed", "message": "No input data given"}), 400

        user_otp = data.get('otp', '').strip()
        useremail = session.get('register_email')

        # Check registration session
        if not useremail or session.get('register_status') != 'pending':
            return jsonify({"status": "failed", "message": "Registration session expired. Please register again."}), 401

        if not user_otp:
            return jsonify({"status": "failed", "message": "OTP is required"}), 400

        # Check user details
        cursor = mydb.cursor()
        cursor.execute("SELECT account_status, otp, otp_expiry_time FROM users WHERE useremail=%s", [useremail])
        user_storeddata = cursor.fetchone()

        if not user_storeddata:
            return jsonify({"status": "failed", "message": "User not found"}), 404

        if user_storeddata[0] == 'active':
            return jsonify({"status": "failed", "message": "Account already verified"}), 409

        # Check OTP expiry
        if not user_storeddata[2] or user_storeddata[2] <= datetime.now():
            return jsonify({"status": "failed", "message": "OTP expired. Please register again."}), 401

        # Verify OTP
        if user_storeddata[1] != user_otp:
            return jsonify({"status": "failed", "message": "Invalid OTP"}), 400

        # Activate user account
        cursor.execute("UPDATE users SET otp=NULL, otp_expiry_time=NULL, account_status='active' WHERE useremail=%s", [useremail])
        mydb.commit()

        # Clear registration session
        session.pop('register_email', None)
        session.pop('register_status', None)

        return jsonify({"status": "success", "message": "Email verified successfully. Your account is now active."}), 200

    except Exception as e:
        if mydb is not None:
            mydb.rollback()
        print("Error in OTP verification:", str(e))
        return jsonify({"status": "failed", "message": "OTP verification failed"}), 500

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception as cursor_error:
                print("Error closing MySQL cursor:", cursor_error)

        if mydb is not None:
            try:
                mydb.close()  # Return the connection to the pool.
            except Exception as close_error:
                print("Error returning MySQL connection to pool:", close_error)


# user login route
@app.route('/user/login', methods=['POST'])
def userlogin():
    mydb = None
    cursor = None
    try:
        mydb = mydb_pool.get_connection()
        data = request.get_json()
        if not data:
            return jsonify({"status": "failed", "message": "No input data was given"}), 400

        login_useremail = data.get('email', '').strip().lower()
        if not login_useremail:
            return jsonify({"status": "failed", "message": "Email required"}), 401

        login_userpassword = data.get('password', '')
        if not login_userpassword:
            return jsonify({"status": "failed", "message": "Password required"}), 401
        cursor = mydb.cursor()
        cursor.execute(
            "SELECT BIN_TO_UUID(userid), account_status, userpassword, username FROM users WHERE useremail=%s",
            [login_useremail]
        )
        user_storeddata = cursor.fetchone()

        if not user_storeddata:
            return jsonify({"status": "failed", "message": "No account found"}), 404

        if user_storeddata[1] == 'inactive':
            return jsonify({"status": "failed", "message": "Email not verified. Please verify your account."}), 401

        if user_storeddata[1] == 'active':
            if bcrypt.check_password_hash(user_storeddata[2], login_userpassword):
                session.permanent = True
                session['userid'] = user_storeddata[0]
                session['username'] = user_storeddata[3]
                session['useremail'] = login_useremail

                return jsonify({
                    "status": "success",
                    "userid": session.get('userid'),
                    "username": session.get('username'),
                    "useremail": session.get('useremail'),
                    "message": "Login Successful"
                }), 200
            else:
                return jsonify({"status": "failed", "message": "Invalid password"}), 401

    except Exception as e:
        print("Error in user login:", str(e))
        return jsonify({"status": "failed", "message": "Login verification failed"}), 500

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception as cursor_error:
                print("Error closing MySQL cursor:", cursor_error)

        if mydb is not None:
            try:
                mydb.close()  # Return the connection to the pool.
            except Exception as close_error:
                print("Error returning MySQL connection to pool:", close_error)


# User can what movies are avaiable theatre

@app.route('/user/movies', methods=['GET'])
def user_movies():

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                movie_id,
                movie_title,
                description,
                genre,
                language,
                duration,
                release_date,
                poster,
                rating,
                status
            FROM movies
            WHERE status IN ('now_showing', 'upcoming')
            ORDER BY created_at DESC
        """)

        movies = cursor.fetchall()

        for movie in movies:
            if movie.get('release_date'):
                movie['release_date'] = movie['release_date'].strftime('%Y-%m-%d')

        return jsonify({
            "status": "success",
            "total_movies": len(movies),
            "movies": movies
        }), 200

    except Exception as e:
        print("User movies error:", repr(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to fetch movies"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if mydb and mydb.is_connected():
            mydb.close()


# Movie details user side

@app.route('/user/movies/<int:movie_id>/shows', methods=['GET'])
def user_movie_shows(movie_id):

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor(dictionary=True)

        cursor.execute("""
                SELECT
                    ms.show_id,
                    ms.movie_id,
                    m.movie_title,
                    m.rating,
                    t.theatre_id,
                    t.theatre_name,
                    t.theatre_address,
                    s.screen_id,
                    s.screen_name,
                    s.total_seats,
                    ms.show_date,
                    ms.show_time,
                    ms.ticket_price
                FROM movie_shows ms
                JOIN movies m ON ms.movie_id = m.movie_id
                JOIN screens s ON ms.screen_id = s.screen_id
                JOIN theatres t ON s.theatre_id = t.theatre_id
                WHERE ms.movie_id = %s
                AND ms.show_status = 'active'
                AND ms.show_date >= CURDATE()
                ORDER BY ms.show_date, ms.show_time
            """, (movie_id,))

        shows = cursor.fetchall()

        for show in shows:
                if show.get('show_date'):
                    show['show_date'] = show['show_date'].strftime('%Y-%m-%d')

                if show.get('show_time'):
                    show['show_time'] = str(show['show_time'])

        return jsonify({
                "status": "success",
                "total_shows": len(shows),
                "shows": shows
            }), 200

    except Exception as e:
        print("Movie theatres error:", repr(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to fetch theatres"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if mydb and mydb.is_connected():
            mydb.close()


# Show seats 
@app.route('/user/shows/<int:show_id>/seats', methods=['GET'])
def get_show_seats(show_id):

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                ms.show_id,
                ms.show_date,
                ms.show_time,
                ms.ticket_price,
                s.screen_id,
                s.screen_name,
                s.total_seats,
                t.theatre_name,
                m.movie_title
            FROM movie_shows ms
            JOIN screens s ON ms.screen_id = s.screen_id
            JOIN theatres t ON s.theatre_id = t.theatre_id
            JOIN movies m ON ms.movie_id = m.movie_id
            WHERE ms.show_id = %s
              AND ms.show_status = 'active'
              AND ms.show_date >= CURDATE()
        """, (show_id,))

        show = cursor.fetchone()

        if not show:
            return jsonify({
                "status": "failed",
                "message": "Show not found or unavailable"
            }), 404

        # Generate seats using 5 seats rows where possible.
        # Seat names: A1, A2 ... B1, B2 ...
        total_seats = show['total_seats']
        seats_per_row = 10

        for index in range(total_seats):
            row_name = chr(65 + (index // seats_per_row))
            seat_number = f"{row_name}{(index % seats_per_row) + 1}"

            cursor.execute("""
                INSERT IGNORE INTO show_seats
                    (show_id, seat_number, seat_status)
                VALUES (%s, %s, 'available')
            """, (show_id, seat_number))

        mydb.commit()

        cursor.execute("""
            SELECT seat_id, seat_number, seat_status
            FROM show_seats
            WHERE show_id = %s
            ORDER BY seat_id
        """, (show_id,))

        seats = cursor.fetchall()

        if show.get('show_date'):
            show['show_date'] = show['show_date'].strftime('%Y-%m-%d')

        if show.get('show_time'):
            show['show_time'] = str(show['show_time'])

        return jsonify({
            "status": "success",
            "show": show,
            "total_seats": len(seats),
            "seats": seats
        }), 200

    except Exception as e:
        if mydb:
            mydb.rollback()

        print("Get seats error:", repr(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to fetch seats"
        }), 500

    finally:
        if cursor:
            cursor.close()
        if mydb and mydb.is_connected():
            mydb.close()



@app.route('/user/bookings/initiate-payment', methods=['POST'])
def initiate_movie_payment():

    if not session.get('userid'):
        return jsonify({
            "status": "failed",
            "message": "Please login first"
        }), 401

    mydb = None
    cursor = None

    try:
        data = request.get_json()

        if not data:
            return jsonify({
                "status": "failed",
                "message": "Invalid request data"
            }), 400

        show_id = data.get('show_id')
        seat_numbers = data.get('seat_numbers')

        if not show_id or not isinstance(show_id, int) or show_id <= 0:
            return jsonify({
                "status": "failed",
                "message": "Invalid show ID"
            }), 400

        if (
            not isinstance(seat_numbers, list)
            or not seat_numbers
            or not all(isinstance(s, str) and s.strip() for s in seat_numbers)
            or len(set(seat_numbers)) != len(seat_numbers)
        ):
            return jsonify({
                "status": "failed",
                "message": "Please select valid, unique seats"
            }), 400

        seat_numbers = [s.strip().upper() for s in seat_numbers]

        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor(dictionary=True)

        # Lock the show row to serialize booking attempts for this show.
        cursor.execute("""
            SELECT
                ms.show_id,
                ms.ticket_price,
                ms.show_date,
                ms.show_status
            FROM movie_shows ms
            WHERE ms.show_id = %s
            FOR UPDATE
        """, (show_id,))

        show = cursor.fetchone()

        if not show or show['show_status'] != 'active':
            mydb.rollback()
            return jsonify({
                "status": "failed",
                "message": "Show is not available"
            }), 404

        if show['show_date'] < datetime.now().date():
            mydb.rollback()
            return jsonify({
                "status": "failed",
                "message": "Show date has passed"
            }), 400

        # Release expired seat reservations.
        cursor.execute("""
            UPDATE show_seats
            SET seat_status = 'available',
                reserved_until = NULL,
                reserved_booking_id = NULL
            WHERE show_id = %s
            AND seat_status = 'reserved'
            AND reserved_until <= NOW()
        """, (show_id,))

        placeholders = ','.join(['%s'] * len(seat_numbers))

        # Lock the selected seats.
        cursor.execute(f"""
            SELECT seat_number, seat_status
            FROM show_seats
            WHERE show_id = %s
              AND seat_number IN ({placeholders})
            FOR UPDATE
        """, [show_id] + seat_numbers)

        selected_seats = cursor.fetchall()

        if len(selected_seats) != len(seat_numbers):
            mydb.rollback()
            return jsonify({
                "status": "failed",
                "message": "One or more selected seats are invalid"
            }), 400

        unavailable = [
            seat['seat_number']
            for seat in selected_seats
            if seat['seat_status'] != 'available'
        ]

        if unavailable:
            mydb.rollback()
            return jsonify({
                "status": "failed",
                "message": "Some seats are no longer available",
                "unavailable_seats": unavailable
            }), 409

        # Calculate ticket amount from the database.
        ticket_price = Decimal(str(show['ticket_price']))
        total_amount = ticket_price * len(seat_numbers)
        amount_in_paise = int(total_amount * 100)

        # Create Razorpay payment reference.
        receipt = f"MOVIX-{uuid.uuid4().hex[:20]}"

        razorpay_order = client.order.create({
            "amount": amount_in_paise,
            "currency": "INR",
            "receipt": receipt
        })

        # Create a pending movie booking.
        cursor.execute("""
            INSERT INTO bookings
            (
                userid,
                show_id,
                total_seats,
                total_amount,
                booking_status,
                razorpay_order_id,
                refund_status
            )
            VALUES (
                UUID_TO_BIN(%s),
                %s, %s, %s, 'pending', %s, 'not_applicable'
            )
        """, (
            session['userid'],
            show_id,
            len(seat_numbers),
            total_amount,
            razorpay_order['id']
        ))

        booking_id = cursor.lastrowid

        # Save selected seats against this booking.
        for seat_number in seat_numbers:
            cursor.execute("""
                INSERT INTO booking_seats
                (
                    booking_id,
                    show_id,
                    seat_number,
                    seat_price,
                    seat_status
                )
                VALUES (%s, %s, %s, %s, 'pending')
            """, (
                booking_id,
                show_id,
                seat_number,
                ticket_price
            ))

# Temporarily reserve selected seats for 10 minutes.
        cursor.execute(f"""
            UPDATE show_seats
            SET seat_status = 'reserved',
                reserved_until = DATE_ADD(NOW(), INTERVAL 10 MINUTE),
                reserved_booking_id = %s
            WHERE show_id = %s
            AND seat_number IN ({placeholders})
            AND seat_status = 'available'
        """, [booking_id, show_id] + seat_numbers)

        if cursor.rowcount != len(seat_numbers):
            mydb.rollback()
            return jsonify({
                "status": "failed",
                "message": "Unable to reserve all selected seats"
            }), 409

        mydb.commit()

        return jsonify({
            "status": "success",
            "message": "Movie booking payment initiated",
            "booking_id": booking_id,
            "razorpay_order_id": razorpay_order['id'],
            "razorpay_key_id": RAZORPAY_KEY_ID,
            "amount": amount_in_paise,
            "currency": "INR",
            "total_seats": len(seat_numbers),
            "seat_numbers": seat_numbers,
            "total_amount": float(total_amount)
        }), 200

    except Exception as e:
        if mydb:
            mydb.rollback()

        print("Movie payment initiation error:", repr(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to initiate movie booking payment"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if mydb:
            mydb.close()



# Verify payment

@app.route('/user/bookings/verify-payment', methods=['POST'])
def verify_movie_payment():

    if not session.get('userid'):
        return jsonify({
            "status": "failed",
            "message": "Please login first"
        }), 401

    mydb = None
    cursor = None

    try:
        data = request.get_json()

        if not data:
            return jsonify({
                "status": "failed",
                "message": "Invalid payment data"
            }), 400

        razorpay_order_id = data.get('razorpay_order_id')
        razorpay_payment_id = data.get('razorpay_payment_id')
        razorpay_signature = data.get('razorpay_signature')

        if not all([
            razorpay_order_id,
            razorpay_payment_id,
            razorpay_signature
        ]):
            return jsonify({
                "status": "failed",
                "message": "Payment details are missing"
            }), 400

        # 1. Verify Razorpay signature
        try:
            client.utility.verify_payment_signature({
                'razorpay_order_id': razorpay_order_id,
                'razorpay_payment_id': razorpay_payment_id,
                'razorpay_signature': razorpay_signature
            })
        except razorpay.errors.SignatureVerificationError:
            return jsonify({
                "status": "failed",
                "message": "Invalid payment signature"
            }), 400

        # 2. Fetch payment from Razorpay
        payment = client.payment.fetch(razorpay_payment_id)

        if payment.get('order_id') != razorpay_order_id:
            return jsonify({
                "status": "failed",
                "message": "Payment order mismatch"
            }), 400

        if payment.get('status') != 'captured':
            return jsonify({
                "status": "failed",
                "message": "Payment is not captured yet"
            }), 409

        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor(dictionary=True)

        # 3. Find and lock booking
        cursor.execute("""
            SELECT
                booking_id,
                show_id,
                total_seats,
                total_amount,
                booking_status,
                razorpay_payment_id
            FROM bookings
            WHERE razorpay_order_id = %s
              AND userid = UUID_TO_BIN(%s)
            FOR UPDATE
        """, (
            razorpay_order_id,
            session['userid']
        ))

        booking = cursor.fetchone()

        if not booking:
            mydb.rollback()
            return jsonify({
                "status": "failed",
                "message": "Movie booking not found"
            }), 404

        booking_id = booking['booking_id']

        # 4. Validate amount
        expected_amount = int(
            Decimal(str(booking['total_amount'])) * 100
        )

        if payment.get('amount') != expected_amount:
            mydb.rollback()
            return jsonify({
                "status": "failed",
                "message": "Payment amount mismatch"
            }), 400

        # 5. Save payment history if it does not exist
        def save_payment_history():
            cursor.execute("""
                SELECT payment_history_id
                FROM payment_history
                WHERE razorpay_payment_id = %s
                FOR UPDATE
            """, (razorpay_payment_id,))

            existing_payment = cursor.fetchone()

            if not existing_payment:
                cursor.execute("""
                    INSERT INTO payment_history (
                        userid,
                        booking_id,
                        razorpay_order_id,
                        razorpay_payment_id,
                        payment_amount,
                        currency,
                        payment_method,
                        payment_status,
                        payment_date
                    )
                    VALUES (
                        UUID_TO_BIN(%s),
                        %s, %s, %s, %s, %s, %s, %s, NOW()
                    )
                """, (
                    session['userid'],
                    booking_id,
                    razorpay_order_id,
                    razorpay_payment_id,
                    booking['total_amount'],
                    payment.get('currency', 'INR').upper(),
                    payment.get('method') or 'razorpay',
                    'captured'
                ))

        # 6. Handle repeated verification safely
        if booking['booking_status'] == 'confirmed':

            if booking.get('razorpay_payment_id') == razorpay_payment_id:
                save_payment_history()
                mydb.commit()

                return jsonify({
                    "status": "success",
                    "message": "Booking already confirmed",
                    "booking_id": booking_id
                }), 200

            mydb.rollback()
            return jsonify({
                "status": "failed",
                "message": "Booking already processed"
            }), 409

        if booking['booking_status'] != 'pending':
            mydb.rollback()
            return jsonify({
                "status": "failed",
                "message": "Booking is not pending"
            }), 409

        # 7. Get pending booking seats
        cursor.execute("""
            SELECT seat_number
            FROM booking_seats
            WHERE booking_id = %s
              AND seat_status = 'pending'
            FOR UPDATE
        """, (booking_id,))

        booking_seats = cursor.fetchall()

        if len(booking_seats) != booking['total_seats']:
            mydb.rollback()
            return jsonify({
                "status": "failed",
                "message": "Booking seat details do not match"
            }), 409

        seat_numbers = [
            seat['seat_number'] for seat in booking_seats
        ]

        placeholders = ','.join(['%s'] * len(seat_numbers))

        # 8. Validate reserved seats
        cursor.execute(f"""
            SELECT seat_number
            FROM show_seats
            WHERE show_id = %s
              AND seat_number IN ({placeholders})
              AND seat_status = 'reserved'
              AND reserved_booking_id = %s
              AND reserved_until > NOW()
            FOR UPDATE
        """, [
            booking['show_id']
        ] + seat_numbers + [booking_id])

        reserved_seats = cursor.fetchall()

        if len(reserved_seats) != len(seat_numbers):
            mydb.rollback()
            return jsonify({
                "status": "failed",
                "message": "Seat reservation expired or unavailable. Payment requires reconciliation."
            }), 409

        # 9. Confirm booking
        cursor.execute("""
            UPDATE bookings
            SET booking_status = 'confirmed',
                razorpay_payment_id = %s
            WHERE booking_id = %s
              AND booking_status = 'pending'
        """, (
            razorpay_payment_id,
            booking_id
        ))

        if cursor.rowcount != 1:
            mydb.rollback()
            return jsonify({
                "status": "failed",
                "message": "Unable to confirm booking"
            }), 409

        # 10. Update booking seats
        cursor.execute("""
            UPDATE booking_seats
            SET seat_status = 'booked'
            WHERE booking_id = %s
              AND seat_status = 'pending'
        """, (booking_id,))

        if cursor.rowcount != len(seat_numbers):
            mydb.rollback()
            return jsonify({
                "status": "failed",
                "message": "Unable to update booking seats"
            }), 409

        # 11. Update show seats
        cursor.execute(f"""
            UPDATE show_seats
            SET seat_status = 'booked',
                reserved_until = NULL,
                reserved_booking_id = NULL
            WHERE show_id = %s
              AND seat_number IN ({placeholders})
              AND seat_status = 'reserved'
              AND reserved_booking_id = %s
              AND reserved_until > NOW()
        """, [
            booking['show_id']
        ] + seat_numbers + [booking_id])

        if cursor.rowcount != len(seat_numbers):
            mydb.rollback()
            return jsonify({
                "status": "failed",
                "message": "Unable to confirm all reserved seats"
            }), 409

        # 12. Insert payment history
        save_payment_history()

        # 13. Commit all changes
        mydb.commit()

        return jsonify({
            "status": "success",
            "message": "Movie tickets booked successfully",
            "booking_id": booking_id,
            "payment_id": razorpay_payment_id,
            "total_seats": booking['total_seats'],
            "seat_numbers": seat_numbers,
            "total_amount": float(booking['total_amount']),
            "booking_status": "confirmed"
        }), 200

    except Exception as e:
        if mydb:
            mydb.rollback()

        print("Movie payment verification error:", repr(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to verify movie payment"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if mydb:
            mydb.close()




@app.route('/user/payment-history', methods=['GET'])
def get_payment_history():

    if not session.get('userid'):
        return jsonify({
            "status": "failed",
            "message": "Please login first"
        }), 401

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                ph.booking_id,
                ph.razorpay_order_id,
                ph.razorpay_payment_id,
                ph.payment_amount,
                ph.currency,
                ph.payment_method,
                ph.payment_status,
                ph.payment_date,
                m.movie_title,
                m.poster,
                t.theatre_name,
                sc.screen_name,
                ms.show_date,
                ms.show_time

            FROM payment_history ph

            JOIN bookings b
                ON ph.booking_id = b.booking_id

            JOIN movie_shows ms
                ON b.show_id = ms.show_id

            JOIN movies m
                ON ms.movie_id = m.movie_id

            JOIN screens sc
                ON ms.screen_id = sc.screen_id

            JOIN theatres t
                ON sc.theatre_id = t.theatre_id

            WHERE ph.userid = UUID_TO_BIN(%s)

            ORDER BY ph.payment_date DESC
        """, (session['userid'],))

        payments = cursor.fetchall()

        # Convert MySQL values into JSON-friendly values
        for payment in payments:

            payment['payment_amount'] = float(
                payment['payment_amount'] or 0
            )

            for key in payment:
                if payment[key] is not None:
                    payment[key] = str(payment[key])

            payment['payment_amount'] = float(
                payment['payment_amount']
            )

        return jsonify({
            "status": "success",
            "total_payments": len(payments),
            "payments": payments
        }), 200

    except Exception as e:
        print("Payment history error:", repr(e))

        return jsonify({
            "status": "failed",
            "message": str(e)
        }), 500

    finally:
        if cursor:
            cursor.close()

        if mydb:
            mydb.close()



# Get logged-in user's movie bookings and payment details

@app.route('/user/bookings', methods=['GET'])
def get_user_bookings():

    if not session.get('userid'):
        return jsonify({
            "status": "failed",
            "message": "Please login first"
        }), 401

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                b.booking_id,
                b.total_seats,
                b.total_amount,
                b.booking_status,
                b.booked_at,

                m.movie_title,
                m.poster,
                m.language,

                t.theatre_name,
                t.theatre_address,

                sc.screen_name,

                ms.show_date,
                ms.show_time,

                GROUP_CONCAT(
                    bs.seat_number
                    ORDER BY bs.seat_number
                    SEPARATOR ', '
                ) AS seat_numbers

            FROM bookings b

            JOIN movie_shows ms
                ON b.show_id = ms.show_id

            JOIN movies m
                ON ms.movie_id = m.movie_id

            JOIN screens sc
                ON ms.screen_id = sc.screen_id

            JOIN theatres t
                ON sc.theatre_id = t.theatre_id

            LEFT JOIN booking_seats bs
                ON b.booking_id = bs.booking_id
                AND bs.seat_status = 'booked'

            WHERE b.userid = UUID_TO_BIN(%s)

            GROUP BY b.booking_id

            ORDER BY b.booked_at DESC

        """, (session['userid'],))

        bookings = cursor.fetchall()

        for booking in bookings:
            booking['booking_id'] = str(booking['booking_id'])
            booking['total_amount'] = float(booking['total_amount'] or 0)
            booking['show_date'] = str(booking['show_date'])
            booking['show_time'] = str(booking['show_time'])

        return jsonify({
            "status": "success",
            "total_bookings": len(bookings),
            "bookings": bookings
        }), 200

    except Exception as e:
        print("Bookings error:", e)

        return jsonify({
            "status": "failed",
            "message": "Unable to fetch bookings"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if mydb:
            mydb.close()



@app.route('/user/bookings/<int:booking_id>/cancel', methods=['POST'])
def cancel_movie_booking(booking_id):

    if not session.get('userid'):
        return jsonify({
            "status": "failed",
            "message": "Please login first"
        }), 401

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor(dictionary=True)

        # Get booking details
        cursor.execute("""
            SELECT
                b.booking_id,
                b.show_id,
                b.total_amount,
                b.booking_status,
                b.razorpay_payment_id,
                ms.show_date,
                ms.show_time
            FROM bookings b
            JOIN movie_shows ms ON b.show_id = ms.show_id
            WHERE b.booking_id = %s
              AND b.userid = UUID_TO_BIN(%s)
        """, (booking_id, session['userid']))

        booking = cursor.fetchone()

        if not booking:
            return jsonify({
                "status": "failed",
                "message": "Booking not found"
            }), 404

        if booking['booking_status'] != 'confirmed':
            return jsonify({
                "status": "failed",
                "message": "Only confirmed bookings can be cancelled"
            }), 400

        if not booking['razorpay_payment_id']:
            return jsonify({
                "status": "failed",
                "message": "Payment ID not found"
            }), 400

        # Check show date and time
        cursor.execute("""
            SELECT TIMESTAMP(%s, %s) > NOW() AS can_cancel
        """, (booking['show_date'], booking['show_time']))

        if not cursor.fetchone()['can_cancel']:
            return jsonify({
                "status": "failed",
                "message": "Show has already started. Cancellation not allowed."
            }), 400

        # Request Razorpay refund
        refund_amount = int(
            Decimal(str(booking['total_amount'])) * 100
        )

        refund = client.payment.refund(
            booking['razorpay_payment_id'],
            {"amount": refund_amount}
        )

        refund_id = refund.get('id')

# Get Razorpay refund status
        razorpay_status = refund.get('status', 'created')
        if razorpay_status == 'created':
            refund_status = 'pending'
        elif razorpay_status == 'processed':
            refund_status = 'processed'
        elif razorpay_status == 'failed':
            refund_status = 'failed'
        else:
            refund_status = 'pending'

        # Update booking
        cursor.execute("""
            UPDATE bookings
            SET booking_status = 'cancelled',
                refund_status = %s,
                refund_id = %s,
                cancelled_at = NOW()
            WHERE booking_id = %s
        """, (refund_status, refund_id, booking_id))

        # Update booking seats
        cursor.execute("""
            UPDATE booking_seats
            SET seat_status = 'cancelled'
            WHERE booking_id = %s
        """, (booking_id,))

        # Release seats
        cursor.execute("""
            UPDATE show_seats ss
            JOIN booking_seats bs
              ON ss.show_id = bs.show_id
             AND ss.seat_number = bs.seat_number
            SET ss.seat_status = 'available',
                ss.reserved_until = NULL
            WHERE bs.booking_id = %s
        """, (booking_id,))

        mydb.commit()

        return jsonify({
            "status": "success",
            "message": "Booking cancelled successfully",
            "booking_id": booking_id,
            "refund_id": refund_id,
            "refund_status": refund_status
        }), 200

    except Exception as e:
        if mydb:
            mydb.rollback()

        print("Cancellation error:", repr(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to cancel booking"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if mydb:
            mydb.close()


@app.route('/ticket/verify/<int:booking_id>', methods=['GET'])
def verify_digital_ticket(booking_id):

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                b.booking_id,
                b.booking_status,
                b.total_amount,
                b.total_seats,
                ms.show_date,
                ms.show_time,
                GROUP_CONCAT(bs.seat_number) AS seat_numbers
            FROM bookings b
            JOIN movie_shows ms ON ms.show_id = b.show_id
            LEFT JOIN booking_seats bs
                ON bs.booking_id = b.booking_id
            WHERE b.booking_id = %s
            GROUP BY
                b.booking_id,
                b.booking_status,
                b.total_amount,
                b.total_seats,
                ms.show_date,
                ms.show_time
        """, (booking_id,))

        ticket = cursor.fetchone()

        if not ticket:
            return jsonify({
                "status": "failed",
                "message": "Ticket not found"
            }), 404

        if ticket['booking_status'] != 'confirmed':
            return jsonify({
                "status": "failed",
                "message": "Ticket is not valid",
                "booking_status": ticket['booking_status']
            }), 400

        return jsonify({
            "status": "success",
            "message": "Valid MOVIX ticket",
            "ticket": {
                "booking_id": ticket['booking_id'],
                "booking_status": ticket['booking_status'],
                "show_date": str(ticket['show_date']),
                "show_time": str(ticket['show_time']),
                "seat_numbers": ticket['seat_numbers'],
                "total_seats": ticket['total_seats'],
                "total_amount": float(ticket['total_amount'])
            }
        }), 200

    except Exception as e:
        print("Ticket verification error:", repr(e))
        return jsonify({
            "status": "failed",
            "message": "Unable to verify ticket"
        }), 500

    finally:
        if cursor:
            cursor.close()
        if mydb:
            mydb.close()

print("\n========== REGISTERED ROUTES ==========")

for rule in app.url_map.iter_rules():
    print(rule, rule.methods)

print("=======================================")



@app.route('/admin/bookings/pending', methods=['GET'])
def admin_pending_bookings():

    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Please login as admin"
        }), 401

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                b.booking_id,
                b.show_id,
                b.total_seats,
                b.total_amount,
                b.booking_status,
                b.razorpay_order_id,
                ms.show_date,
                ms.show_time,
                GROUP_CONCAT(bs.seat_number ORDER BY bs.seat_number) AS seat_numbers,
                MAX(ss.reserved_until) AS reserved_until
            FROM bookings b
            JOIN movie_shows ms
                ON ms.show_id = b.show_id
            LEFT JOIN booking_seats bs
                ON bs.booking_id = b.booking_id
            LEFT JOIN show_seats ss
                ON ss.show_id = b.show_id
                AND ss.seat_number = bs.seat_number
            WHERE b.booking_status = 'pending'
            GROUP BY
                b.booking_id,
                b.show_id,
                b.total_seats,
                b.total_amount,
                b.booking_status,
                b.razorpay_order_id,
                ms.show_date,
                ms.show_time
            ORDER BY b.booking_id DESC
        """)

        bookings = cursor.fetchall()

        for booking in bookings:
            booking['show_date'] = str(booking['show_date'])
            booking['show_time'] = str(booking['show_time'])
            booking['total_amount'] = float(booking['total_amount'])
            booking['reserved_until'] = (
                str(booking['reserved_until'])
                if booking['reserved_until'] else None
            )

        return jsonify({
            "status": "success",
            "bookings": bookings
        }), 200

    except Exception as e:
        print("Admin pending bookings error:", repr(e))
        return jsonify({
            "status": "failed",
            "message": "Unable to fetch pending bookings"
        }), 500

    finally:
        if cursor:
            cursor.close()
        if mydb:
            mydb.close()

@app.route('/admin/bookings/<int:booking_id>/release', methods=['POST'])
def admin_release_booking(booking_id):

    if not session.get('adminid'):
        return jsonify({
            "status": "failed",
            "message": "Please login as admin"
        }), 401

    mydb = None
    cursor = None

    try:
        mydb = mydb_pool.get_connection()
        cursor = mydb.cursor(dictionary=True)

        # Lock the pending booking
        cursor.execute("""
            SELECT booking_id, show_id, booking_status
            FROM bookings
            WHERE booking_id = %s
            FOR UPDATE
        """, (booking_id,))

        booking = cursor.fetchone()

        if not booking:
            mydb.rollback()
            return jsonify({
                "status": "failed",
                "message": "Booking not found"
            }), 404

        if booking['booking_status'] != 'pending':
            mydb.rollback()
            return jsonify({
                "status": "failed",
                "message": "Booking is not pending"
            }), 409

        # Check whether any seats are still actively reserved
        cursor.execute("""
            SELECT COUNT(*) AS active_seats
            FROM booking_seats bs
            JOIN show_seats ss
                ON ss.show_id = bs.show_id
                AND ss.seat_number = bs.seat_number
            WHERE bs.booking_id = %s
              AND ss.seat_status = 'reserved'
              AND ss.reserved_until > NOW()
        """, (booking_id,))

        active = cursor.fetchone()

        if active['active_seats'] > 0:
            mydb.rollback()
            return jsonify({
                "status": "failed",
                "message": "Reservation has not expired yet"
            }), 409

        # Release expired seats
        cursor.execute("""
            UPDATE show_seats ss
            JOIN booking_seats bs
                ON bs.show_id = ss.show_id
                AND bs.seat_number = ss.seat_number
            SET
                ss.seat_status = 'available',
                ss.reserved_until = NULL
            WHERE bs.booking_id = %s
              AND ss.seat_status = 'reserved'
              AND ss.reserved_until <= NOW()
        """, (booking_id,))

        released_count = cursor.rowcount

        # Update booking seat records
        cursor.execute("""
            UPDATE booking_seats
            SET seat_status = 'cancelled'
            WHERE booking_id = %s
              AND seat_status = 'pending'
        """, (booking_id,))

        # Mark booking as cancelled
        cursor.execute("""
            UPDATE bookings
            SET booking_status = 'cancelled'
            WHERE booking_id = %s
              AND booking_status = 'pending'
        """, (booking_id,))

        mydb.commit()

        return jsonify({
            "status": "success",
            "message": "Expired booking released successfully",
            "booking_id": booking_id,
            "released_seats": released_count
        }), 200

    except Exception as e:
        if mydb:
            mydb.rollback()

        print("Admin release booking error:", repr(e))

        return jsonify({
            "status": "failed",
            "message": "Unable to release booking"
        }), 500

    finally:
        if cursor:
            cursor.close()
        if mydb:
            mydb.close()

if __name__ == '__main__':
    app.run(
        debug=True,
        use_reloader=False,
        threaded=False
    )