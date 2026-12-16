
import os
import hmac
import hashlib
import sqlite3
import secrets
from functools import wraps
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    g,
    jsonify,
    send_from_directory,
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "rekber.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
STATIC_FOLDER = os.path.join(BASE_DIR, "static")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}

FEE_PERCENT = 0.05
MIN_FEE = 2500
MIN_TX_AMOUNT = 10000
ADMIN_DANA_NUMBER = os.environ.get("ADMIN_DANA_NUMBER", "083163440051")
QR_IMAGE_FILENAME = os.environ.get("QR_IMAGE_FILENAME", "qr_dana.png")

WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "ubah-webhook-secret-produksi")
PAYMENT_PROVIDER = "DANA_QR_AND_WALLET"

PAID_OR_ACTIVE_STATUSES = ("DANA_DITAHAN", "AKUN_DISERAHKAN", "SELESAI")
ACTIVE_ESCROW_STATUSES = ("DANA_DITAHAN", "AKUN_DISERAHKAN")


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def save_proof_image(file_storage, prefix: str) -> str:
    if not file_storage or not file_storage.filename:
        return ""
    if not allowed_file(file_storage.filename):
        raise ValueError("Format gambar harus PNG, JPG, JPEG, atau WEBP.")
    ext = file_storage.filename.rsplit(".", 1)[1].lower()
    safe_name = secure_filename(f"{prefix}_{secrets.token_hex(6)}.{ext}")
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    file_storage.save(os.path.join(UPLOAD_FOLDER, safe_name))
    return safe_name


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    os.makedirs(STATIC_FOLDER, exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            balance INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT UNIQUE NOT NULL,
            creator_id INTEGER NOT NULL,
            role_in_deal TEXT NOT NULL,
            counterparty_contact TEXT NOT NULL,
            account_type TEXT NOT NULL,
            account_title TEXT NOT NULL,
            amount INTEGER NOT NULL,
            admin_fee INTEGER NOT NULL,
            total_pay INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'MENUNGGU_BAYAR',
            payment_method TEXT NOT NULL DEFAULT 'DANA',
            payment_proof TEXT NOT NULL DEFAULT '',
            handover_notes TEXT NOT NULL DEFAULT '',
            handover_proof TEXT NOT NULL DEFAULT '',
            dispute_reason TEXT NOT NULL DEFAULT '',
            payment_ref TEXT NOT NULL DEFAULT '',
            payment_url TEXT NOT NULL DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (creator_id) REFERENCES users (id)
        );

        CREATE TABLE IF NOT EXISTS fee_withdrawals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            admin_id INTEGER NOT NULL,
            amount INTEGER NOT NULL,
            dana_number TEXT NOT NULL,
            notes TEXT NOT NULL DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (admin_id) REFERENCES users (id)
        );

        CREATE TABLE IF NOT EXISTS wallet_ledger (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            tx_code TEXT NOT NULL DEFAULT '',
            entry_type TEXT NOT NULL,
            amount INTEGER NOT NULL,
            balance_after INTEGER NOT NULL,
            notes TEXT NOT NULL DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id)
        );

        CREATE TABLE IF NOT EXISTS topup_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            amount INTEGER NOT NULL,
            proof_file TEXT NOT NULL DEFAULT '',
            notes TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'MENUNGGU_KONFIRMASI',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id)
        );
    """)
    user_cols = [r[1] for r in db.execute("PRAGMA table_info(users)").fetchall()]
    if "balance" not in user_cols:
        db.execute("ALTER TABLE users ADD COLUMN balance INTEGER NOT NULL DEFAULT 0")

    tx_cols = [r[1] for r in db.execute("PRAGMA table_info(transactions)").fetchall()]
    tx_migrations = [
        ("handover_notes", "TEXT NOT NULL DEFAULT ''"),
        ("dispute_reason", "TEXT NOT NULL DEFAULT ''"),
        ("payment_ref", "TEXT NOT NULL DEFAULT ''"),
        ("payment_url", "TEXT NOT NULL DEFAULT ''"),
        ("payment_method", "TEXT NOT NULL DEFAULT 'DANA'"),
        ("payment_proof", "TEXT NOT NULL DEFAULT ''"),
        ("handover_proof", "TEXT NOT NULL DEFAULT ''"),
    ]
    for col_name, col_def in tx_migrations:
        if col_name not in tx_cols:
            db.execute(f"ALTER TABLE transactions ADD COLUMN {col_name} {col_def}")
    db.commit()
    db.close()


init_db()


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Silakan login terlebih dahulu.", "error")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Silakan login terlebih dahulu.", "error")
            return redirect(url_for("login"))
        db = get_db()
        user = db.execute("SELECT role FROM users WHERE id = ?", (session["user_id"],)).fetchone()
        if not user or user["role"] != "admin":
            flash("Akses khusus admin.", "error")
            return redirect(url_for("dashboard"))
        return f(*args, **kwargs)
    return decorated


def calc_fee(amount: int) -> int:
    return max(MIN_FEE, int(round(amount * FEE_PERCENT)))


def fmt_rp(num: int) -> str:
    return "Rp" + f"{int(num):,}".replace(",", ".")


app.jinja_env.filters["rp"] = fmt_rp


def get_user_balance(db, user_id: int) -> int:
    row = db.execute("SELECT balance FROM users WHERE id = ?", (user_id,)).fetchone()
    return int(row["balance"]) if row else 0


def get_fee_summary(db):
    placeholders = ",".join("?" for _ in PAID_OR_ACTIVE_STATUSES)
    total_earned = db.execute(
        f"SELECT COALESCE(SUM(admin_fee), 0) FROM transactions WHERE status IN ({placeholders})",
        PAID_OR_ACTIVE_STATUSES,
    ).fetchone()[0]
    total_withdrawn = db.execute(
        "SELECT COALESCE(SUM(amount), 0) FROM fee_withdrawals"
    ).fetchone()[0]
    available_fee = max(0, int(total_earned) - int(total_withdrawn))
    return int(total_earned), int(total_withdrawn), available_fee


def get_qr_image_url() -> str:
    qr_path = os.path.join(STATIC_FOLDER, QR_IMAGE_FILENAME)
    if os.path.isfile(qr_path):
        return url_for("static", filename=QR_IMAGE_FILENAME)
    return ""


@app.route("/uploads/<filename>")
@login_required
def uploaded_file(filename):
    safe = secure_filename(filename)
    return send_from_directory(UPLOAD_FOLDER, safe)


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if len(username) < 3 or "@" not in email or "." not in email.split("@")[-1] or len(password) < 6:
            flash("Isi username (min 3 huruf), email valid, dan password (min 6 karakter).", "error")
            return render_template("auth.html", mode="register")

        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, email, password_hash, balance) VALUES (?, ?, ?, 0)",
                (username, email, generate_password_hash(password)),
            )
            db.commit()
            flash("Akun berhasil dibuat. Silakan login.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Username atau email sudah terdaftar.", "error")

    return render_template("auth.html", mode="register")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        identifier = request.form.get("identifier", "").strip().lower()
        password = request.form.get("password", "")

        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE lower(username) = ? OR lower(email) = ?",
            (identifier, identifier),
        ).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            flash(f"Selamat datang, {user['username']}!", "success")
            return redirect(url_for("dashboard"))

        flash("Login gagal. Periksa kembali akun dan password Anda.", "error")

    return render_template("auth.html", mode="login")


@app.route("/logout")
def logout():
    session.clear()
    flash("Anda telah keluar.", "success")
    return redirect(url_for("login"))


@app.route("/dashboard", methods=["GET", "POST"])
@login_required
def dashboard():
    db = get_db()
    uid = session["user_id"]

    if request.method == "POST":
        form_type = request.form.get("form_type", "create_tx")

        if form_type == "join_code":
            search_code = request.form.get("search_code", "").strip().upper()
            tx = db.execute("SELECT code FROM transactions WHERE code = ?", (search_code,)).fetchone()
            if not tx:
                flash(f"Kode transaksi '{search_code}' tidak ditemukan.", "error")
                return redirect(url_for("dashboard"))
            return redirect(url_for("tx_detail", code=tx["code"]))

        if form_type == "request_topup":
            raw_topup = request.form.get("topup_amount", "0").strip()
            topup_notes = request.form.get("topup_notes", "").strip()
            try:
                topup_amount = int(raw_topup)
            except ValueError:
                topup_amount = 0

            if topup_amount < MIN_TX_AMOUNT:
                flash(f"Minimal isi saldo DANA adalah {fmt_rp(MIN_TX_AMOUNT)}.", "error")
            else:
                try:
                    proof_name = save_proof_image(request.files.get("topup_proof"), f"topup_{uid}")
                    db.execute(
                        """
                        INSERT INTO topup_requests (user_id, amount, proof_file, notes, status)
                        VALUES (?, ?, ?, ?, 'MENUNGGU_KONFIRMASI')
                        """,
                        (uid, topup_amount, proof_name, topup_notes or "Top-up saldo via QR / DANA Admin"),
                    )
                    db.commit()
                    flash(
                        f"Pengajuan isi saldo {fmt_rp(topup_amount)} terkirim. Menunggu konfirmasi admin DANA.",
                        "success",
                    )
                except ValueError as err:
                    flash(str(err), "error")
            return redirect(url_for("dashboard"))

        role_in_deal = request.form.get("role_in_deal", "BUYER")
        if role_in_deal not in ("BUYER", "SELLER"):
            role_in_deal = "BUYER"
        counterparty = request.form.get("counterparty_contact", "").strip()
        account_type = request.form.get("account_type", "Akun FB").strip()
        account_title = request.form.get("account_title", "").strip()
        raw_amount = request.form.get("amount", "0").strip()

        try:
            amount = int(raw_amount)
        except ValueError:
            amount = 0

        if not counterparty or not account_title or amount < MIN_TX_AMOUNT:
            flash(
                f"Lengkapi kontak lawan transaksi, judul akun, dan nominal minimal {fmt_rp(MIN_TX_AMOUNT)}.",
                "error",
            )
        else:
            admin_fee = calc_fee(amount)
            total_pay = amount + admin_fee
            code = "RKB-" + secrets.token_hex(3).upper()
            db.execute(
                """
                INSERT INTO transactions (
                    code, creator_id, role_in_deal, counterparty_contact,
                    account_type, account_title, amount, admin_fee, total_pay,
                    status, payment_method
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'MENUNGGU_BAYAR', 'DANA')
                """,
                (
                    code,
                    uid,
                    role_in_deal,
                    counterparty,
                    account_type,
                    account_title,
                    amount,
                    admin_fee,
                    total_pay,
                ),
            )
            db.commit()
            flash(f"Room rekber {code} berhasil dibuat! Bagikan kode ini ke lawan transaksi.", "success")
            return redirect(url_for("tx_detail", code=code))

    txs = db.execute(
        "SELECT * FROM transactions WHERE creator_id = ? ORDER BY id DESC",
        (uid,),
    ).fetchall()

    topups = db.execute(
        "SELECT * FROM topup_requests WHERE user_id = ? ORDER BY id DESC LIMIT 10",
        (uid,),
    ).fetchall()

    user = db.execute("SELECT role, balance FROM users WHERE id = ?", (uid,)).fetchone()
    is_admin = bool(user and user["role"] == "admin")
    user_balance = int(user["balance"]) if user else 0

    return render_template(
        "dashboard.html",
        username=session.get("username"),
        balance=user_balance,
        txs=txs,
        topups=topups,
        fee_percent=int(FEE_PERCENT * 100),
        min_fee=MIN_FEE,
        min_tx_amount=MIN_TX_AMOUNT,
        is_admin=is_admin,
        admin_dana_number=ADMIN_DANA_NUMBER,
        qr_image_url=get_qr_image_url(),
    )


@app.route("/tx/<code>", methods=["GET", "POST"])
@login_required
def tx_detail(code):
    db = get_db()
    uid = session["user_id"]
    tx = db.execute(
        """
        SELECT t.*, u.username AS creator_username
        FROM transactions t
        JOIN users u ON u.id = t.creator_id
        WHERE t.code = ?
        """,
        (code.upper(),),
    ).fetchone()

    if not tx:
        flash("Transaksi tidak ditemukan.", "error")
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        action = request.form.get("action", "")

        if action == "pay_with_balance":
            if tx["status"] != "MENUNGGU_BAYAR":
                flash("Transaksi sudah dibayar atau tidak berada pada status menunggu pembayaran.", "error")
            else:
                total_need = int(tx["total_pay"])
                db.execute("BEGIN IMMEDIATE")
                try:
                    u_row = db.execute("SELECT balance FROM users WHERE id = ?", (uid,)).fetchone()
                    current_bal = int(u_row["balance"]) if u_row else 0
                    if current_bal < total_need:
                        db.execute("ROLLBACK")
                        kurang = total_need - current_bal
                        flash(
                            f"Saldo Anda ({fmt_rp(current_bal)}) tidak cukup untuk total bayar {fmt_rp(total_need)} (termasuk fee admin {fmt_rp(tx['admin_fee'])}). Kurang {fmt_rp(kurang)}.",
                            "error",
                        )
                    else:
                        new_bal = current_bal - total_need
                        pay_ref = tx["payment_ref"] or f"DANA-{tx['code']}-{secrets.token_hex(2).upper()}"
                        db.execute("UPDATE users SET balance = ? WHERE id = ?", (new_bal, uid))
                        updated = db.execute(
                            """
                            UPDATE transactions
                            SET status = 'DANA_DITAHAN', payment_method = 'DANA', payment_ref = ?
                            WHERE id = ? AND status = 'MENUNGGU_BAYAR'
                            """,
                            (pay_ref, tx["id"]),
                        )
                        if updated.rowcount == 0:
                            db.execute("ROLLBACK")
                            flash("Status transaksi sudah berubah. Silakan muat ulang halaman.", "error")
                        else:
                            db.execute(
                                """
                                INSERT INTO wallet_ledger (user_id, tx_code, entry_type, amount, balance_after, notes)
                                VALUES (?, ?, 'ESCROW_HOLD', ?, ?, ?)
                                """,
                                (
                                    uid,
                                    tx["code"],
                                    -total_need,
                                    new_bal,
                                    f"Bayar rekber {tx['code']} (dana ditahan {fmt_rp(tx['amount'])} + fee admin {fmt_rp(tx['admin_fee'])})",
                                ),
                            )
                            db.commit()
                            flash(
                                f"Pembayaran berhasil! Fee admin {fmt_rp(tx['admin_fee'])} masuk ke saldo fee admin, dan dana pokok {fmt_rp(tx['amount'])} ditahan di sistem.",
                                "success",
                            )
                except Exception:
                    db.execute("ROLLBACK")
                    raise

        elif action == "submit_handover":
            if tx["status"] not in ACTIVE_ESCROW_STATUSES:
                flash("Serah terima akun hanya bisa dicatat saat dana sudah ditahan di sistem.", "error")
            else:
                notes = request.form.get("handover_notes", "").strip()
                if not notes:
                    flash("Isi catatan serah terima akun (email, 2FA, nomor pemulihan).", "error")
                else:
                    try:
                        proof_name = save_proof_image(request.files.get("handover_proof"), f"ho_{tx['code']}")
                        final_proof = proof_name or tx["handover_proof"]
                        db.execute(
                            """
                            UPDATE transactions
                            SET status = 'AKUN_DISERAHKAN', handover_notes = ?, handover_proof = ?
                            WHERE id = ? AND status IN ('DANA_DITAHAN', 'AKUN_DISERAHKAN')
                            """,
                            (notes, final_proof, tx["id"]),
                        )
                        db.commit()
                        flash("Catatan & bukti serah terima akun tersimpan.", "success")
                    except ValueError as err:
                        flash(str(err), "error")

        elif action == "confirm_complete":
            if tx["status"] not in ACTIVE_ESCROW_STATUSES:
                flash("Transaksi hanya bisa diselesaikan setelah dana ditahan di sistem.", "error")
            else:
                db.execute(
                    """
                    UPDATE transactions
                    SET status = 'SELESAI'
                    WHERE id = ? AND status IN ('DANA_DITAHAN', 'AKUN_DISERAHKAN')
                    """,
                    (tx["id"],),
                )
                db.commit()
                flash("Transaksi selesai! Dana hak penjual dilepas dan fee admin tetap tercatat di saldo admin.", "success")
        elif action == "raise_dispute":
            if tx["status"] not in ACTIVE_ESCROW_STATUSES:
                flash("Sengketa hanya dapat diajukan saat transaksi berada pada status dana ditahan atau akun diserahkan.", "error")
            else:
                reason = request.form.get("dispute_reason", "").strip()
                if not reason:
                    flash("Tuliskan alasan sengketa agar bisa ditinjau.", "error")
                else:
                    db.execute(
                        """
                        UPDATE transactions
                        SET status = 'SENGKETA', dispute_reason = ?
                        WHERE id = ? AND status IN ('DANA_DITAHAN', 'AKUN_DISERAHKAN')
                        """,
                        (reason, tx["id"]),
                    )
                    db.commit()
                    flash("Transaksi masuk status SENGKETA.", "error")

        return redirect(url_for("tx_detail", code=tx["code"]))

    tx = db.execute(
        """
        SELECT t.*, u.username AS creator_username
        FROM transactions t
        JOIN users u ON u.id = t.creator_id
        WHERE t.id = ?
        """,
        (tx["id"],),
    ).fetchone()
    seller_payout = int(tx["amount"])
    user_balance = get_user_balance(db, uid)

    return render_template(
        "tx_detail.html",
        tx=tx,
        seller_payout=seller_payout,
        user_balance=user_balance,
        admin_dana_number=ADMIN_DANA_NUMBER,
        qr_image_url=get_qr_image_url(),
        payment_provider=PAYMENT_PROVIDER,
    )


@app.route("/webhook/payment", methods=["POST"])
def webhook_payment():
    raw_body = request.get_data()
    sig_header = request.headers.get("X-Signature", "").strip()
    expected_sig = hmac.new(
        WEBHOOK_SECRET.encode("utf-8"), raw_body, hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(sig_header, expected_sig):
        return jsonify({"ok": False, "error": "Invalid signature"}), 401

    payload = request.get_json(silent=True) or {}
    code = str(payload.get("code", "")).strip().upper()
    event_status = str(payload.get("status", "")).strip().upper()
    payment_ref = str(payload.get("payment_ref", "")).strip()

    if not code or event_status not in ("PAID", "SETTLEMENT", "DANA_DITAHAN"):
        return jsonify({"ok": False, "error": "Invalid payload"}), 400

    db = get_db()
    tx = db.execute("SELECT * FROM transactions WHERE code = ?", (code,)).fetchone()
    if not tx:
        return jsonify({"ok": False, "error": "Transaction not found"}), 404

    paid_amount = payload.get("paid_amount")
    if paid_amount is not None:
        try:
            if int(paid_amount) < int(tx["total_pay"]):
                return jsonify({"ok": False, "error": "Insufficient payment amount"}), 400
        except (ValueError, TypeError):
            return jsonify({"ok": False, "error": "Invalid paid_amount"}), 400

    if tx["status"] == "MENUNGGU_BAYAR":
        db.execute(
            """
            UPDATE transactions
            SET status = 'DANA_DITAHAN', payment_method = 'DANA',
                payment_ref = COALESCE(NULLIF(?, ''), payment_ref)
            WHERE id = ? AND status = 'MENUNGGU_BAYAR'
            """,
            (payment_ref, tx["id"]),
        )
        db.commit()

    return jsonify({
        "ok": True,
        "code": code,
        "status": "DANA_DITAHAN",
        "admin_fee_recorded": tx["admin_fee"],
        "escrow_amount": tx["amount"],
    }), 200


@app.route("/admin", methods=["GET", "POST"])
@admin_required
def admin_panel():
    db = get_db()

    if request.method == "POST":
        action_type = request.form.get("action_type", "tx_resolution")

        if action_type == "withdraw_fee":
            _, _, available_fee = get_fee_summary(db)
            raw_wd = request.form.get("withdraw_amount", "0").strip()
            wd_notes = request.form.get("withdraw_notes", "").strip()
            try:
                wd_amount = int(raw_wd)
            except ValueError:
                wd_amount = 0

            if wd_amount <= 0:
                flash("Masukkan nominal penarikan fee admin yang valid.", "error")
            elif wd_amount > available_fee:
                flash(f"Saldo fee admin tersedia hanya {fmt_rp(available_fee)}.", "error")
            else:
                db.execute(
                    "INSERT INTO fee_withdrawals (admin_id, amount, dana_number, notes) VALUES (?, ?, ?, ?)",
                    (session["user_id"], wd_amount, ADMIN_DANA_NUMBER, wd_notes or "Tarik fee admin ke DANA"),
                )
                db.commit()
                flash(f"Penarikan {fmt_rp(wd_amount)} ke DANA {ADMIN_DANA_NUMBER} berhasil dicatat!", "success")
            return redirect(url_for("admin_panel"))

        if action_type == "approve_topup":
            topup_id = request.form.get("topup_id", "")
            topup = db.execute(
                "SELECT * FROM topup_requests WHERE id = ? AND status = 'MENUNGGU_KONFIRMASI'",
                (topup_id,),
            ).fetchone()
            if topup:
                db.execute("BEGIN IMMEDIATE")
                try:
                    u_row = db.execute("SELECT balance FROM users WHERE id = ?", (topup["user_id"],)).fetchone()
                    new_bal = (int(u_row["balance"]) if u_row else 0) + int(topup["amount"])
                    db.execute("UPDATE users SET balance = ? WHERE id = ?", (new_bal, topup["user_id"]))
                    db.execute(
                        "UPDATE topup_requests SET status = 'DISETUJUI' WHERE id = ? AND status = 'MENUNGGU_KONFIRMASI'",
                        (topup["id"],),
                    )
                    db.execute(
                        """
                        INSERT INTO wallet_ledger (user_id, tx_code, entry_type, amount, balance_after, notes)
                        VALUES (?, '', 'TOPUP_DANA', ?, ?, ?)
                        """,
                        (topup["user_id"], int(topup["amount"]), new_bal, f"Top-up DANA #{topup['id']} disetujui"),
                    )
                    db.commit()
                    flash(f"Top-up {fmt_rp(topup['amount'])} berhasil ditambahkan ke saldo pengguna.", "success")
                except Exception:
                    db.execute("ROLLBACK")
                    raise
            return redirect(url_for("admin_panel"))

        if action_type == "reject_topup":
            topup_id = request.form.get("topup_id", "")
            db.execute(
                "UPDATE topup_requests SET status = 'DITOLAK' WHERE id = ? AND status = 'MENUNGGU_KONFIRMASI'",
                (topup_id,),
            )
            db.commit()
            flash("Pengajuan top-up ditolak.", "success")
            return redirect(url_for("admin_panel"))

        tx_id = request.form.get("tx_id", "")
        resolution = request.form.get("resolution", "")
        tx = db.execute("SELECT * FROM transactions WHERE id = ?", (tx_id,)).fetchone()
        if tx:
            if resolution == "confirm_paid" and tx["status"] == "MENUNGGU_BAYAR":
                db.execute(
                    "UPDATE transactions SET status = 'DANA_DITAHAN', payment_method = 'DANA' WHERE id = ?",
                    (tx["id"],),
                )
                db.commit()
                flash(
                    f"Dana masuk {tx['code']} dikonfirmasi -> DANA_DITAHAN (fee admin otomatis tercatat).",
                    "success",
                )
            elif resolution == "resolve_complete" and tx["status"] == "SENGKETA":
                db.execute("UPDATE transactions SET status = 'SELESAI' WHERE id = ?", (tx["id"],))
                db.commit()
                flash(f"Transaksi {tx['code']} diselesaikan -> SELESAI.", "success")
            elif resolution == "back_to_escrow" and tx["status"] == "SENGKETA":
                db.execute("UPDATE transactions SET status = 'DANA_DITAHAN' WHERE id = ?", (tx["id"],))
                db.commit()
                flash(f"Status {tx['code']} dikembalikan ke DANA_DITAHAN.", "success")
            else:
                flash("Perubahan status tidak valid untuk status transaksi saat ini.", "error")
        return redirect(url_for("admin_panel"))

    all_txs = db.execute("""
        SELECT t.*, u.username AS creator_username
        FROM transactions t
        JOIN users u ON u.id = t.creator_id
        ORDER BY t.id DESC
    """).fetchall()

    pending_topups = db.execute("""
        SELECT tr.*, u.username
        FROM topup_requests tr
        JOIN users u ON u.id = tr.user_id
        WHERE tr.status = 'MENUNGGU_KONFIRMASI'
        ORDER BY tr.id ASC
    """).fetchall()

    total_earned, total_withdrawn, available_fee = get_fee_summary(db)

    dispute_count = db.execute(
        "SELECT COUNT(*) FROM transactions WHERE status = 'SENGKETA'"
    ).fetchone()[0]

    withdrawals = db.execute(
        "SELECT * FROM fee_withdrawals ORDER BY id DESC"
    ).fetchall()

    return render_template(
        "admin.html",
        txs=all_txs,
        pending_topups=pending_topups,
        total_earned=total_earned,
        total_withdrawn=total_withdrawn,
        available_fee=available_fee,
        dispute_count=dispute_count,
        withdrawals=withdrawals,
        admin_dana_number=ADMIN_DANA_NUMBER,
    )


if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host="0.0.0.0", port=5000, debug=debug_mode)
