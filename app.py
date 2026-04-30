from flask import Flask, request, jsonify
from flask_bcrypt import Bcrypt
import sqlite3
import jwt
import datetime
from functools import wraps
import logging

app = Flask(__name__)
bcrypt = Bcrypt(app)

# Çıkış yapan kullanıcıların token'larını burada tutacağız
blacklist = set()

# ÖNEMLİ: Bu anahtar videodaki "Tamper Test" için kritik!
app.config['SECRET_KEY'] = 'cok_gizli_bir_anahtar_123'

# Log dosyasını yapılandır
logging.basicConfig(
    filename='security.log', 
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

# 1. Veritabanı Bağlantısı
def get_db_connection():
    conn = sqlite3.connect('database.db')
    conn.row_factory = sqlite3.Row
    return conn

# 2. BEKÇİ FONKSİYONU (Token Doğrulama)
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        if 'Authorization' in request.headers:
            token = request.headers['Authorization']

        if not token:
            return jsonify({'message': 'Token eksik!'}), 401

        try:
            # Önce token kara listede mi kontrol et
            if token in blacklist:
                return jsonify({'message': 'Token geçersiz, lütfen tekrar giriş yapın!'}), 401
                
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
            
            conn = get_db_connection()
            current_user = conn.execute('SELECT * FROM users WHERE username = ?', (data['username'],)).fetchone()
            conn.close()
            
            if not current_user:
                return jsonify({'message': 'Kullanıcı bulunamadı!'}), 401
                
        except Exception as e:
            return jsonify({'message': 'Token geçersiz veya süresi dolmuş!'}), 401

        return f(current_user, *args, **kwargs)
    return decorated

# 3. KAYIT ROTASI (Register)
@app.route('/register', methods=['POST'])
def register():
    data = request.json
    username = data.get('username')
    password = data.get('password')
    role = data.get('role', 'User')

    if not username or not password:
        return jsonify({"error": "Kullanıcı adı ve şifre gerekli"}), 400

    hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (username, hashed_password, role)
        )
        conn.commit()
        conn.close()
        return jsonify({"message": f"{username} başarıyla kaydedildi!"}), 201
    except sqlite3.IntegrityError:
        return jsonify({"error": "Bu kullanıcı adı zaten alınmış"}), 400

# 4. GİRİŞ ROTASI (Login)[cite: 1]
@app.route('/login', methods=['POST'])
def login():
    auth = request.json
    if not auth or not auth.get('username') or not auth.get('password'):
        return jsonify({"message": "Eksik bilgi!"}), 401

    conn = get_db_connection()
    user = conn.execute('SELECT * FROM users WHERE username = ?', (auth.get('username'),)).fetchone()
    conn.close()

    if user and bcrypt.check_password_hash(user['password_hash'], auth.get('password')):
        token = jwt.encode({
            'username': user['username'],
            'role': user['role'],
            'iat': datetime.datetime.utcnow(),
            'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=1)
        }, app.config['SECRET_KEY'], algorithm="HS256")

        return jsonify({'token': token})

    return jsonify({"message": "Hatalı kullanıcı adı veya şifre!"}), 401

# 5. PROFİL ROTASI (Herkes Erişebilir)[cite: 1]
@app.route('/profile', methods=['GET'])
@token_required
def get_profile(current_user):
    return jsonify({
        'message': 'Giriş başarılı!',
        'username': current_user['username'],
        'role': current_user['role']
    })

# 6. SİLME ROTASI (Sadece Admin)[cite: 1]
@app.route('/user/<int:user_id>', methods=['DELETE'])
@token_required
def delete_user(current_user, user_id):
    if current_user['role'] != 'Admin':
        logging.info(f"YETKİSİZ ERİŞİM: {current_user['username']} kullanıcısı {user_id} IDsini silmeye çalıştı.")
        return jsonify({'message': 'Bu işlem için Admin yetkisi gerekiyor!'}), 403

    return jsonify({'message': f'Kullanıcı {user_id} başarıyla silindi.'})

# 7. ÇIKIŞ ROTASI (Logout)[cite: 1]
@app.route('/logout', methods=['POST'])
@token_required
def logout(current_user):
    token = request.headers['Authorization']
    blacklist.add(token) # Token geçersiz kılınır[cite: 1]
    return jsonify({'message': 'Başarıyla çıkış yapıldı!'})

# 8. SUNUCUYU BAŞLATMA[cite: 1]
if __name__ == '__main__':
    app.run(debug=True)