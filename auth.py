import base64
import hmac
import json
import os
import re
import secrets
import threading
import uuid
from functools import wraps
from pathlib import Path

import mysql.connector
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask import (
    Blueprint,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorAttachment,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

auth_blueprint = Blueprint("auth", __name__)
PASSWORD_HASHER = PasswordHasher(type=Type.ID)
SCHEMA_PATH = Path(__file__).resolve().parent / "database" / "001_auth.sql"
_SCHEMA_READY = False
_SCHEMA_LOCK = threading.Lock()
_DUMMY_PASSWORD_HASH = PASSWORD_HASHER.hash(secrets.token_urlsafe(32))


class DatabaseConfigurationError(RuntimeError):
    pass


def current_mode():
    mode = current_app.config["LAB_MODE"]
    return mode if mode in {"vulnerable", "secure"} else "vulnerable"


def csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


@auth_blueprint.before_app_request
def ensure_csrf_token():
    if request.method != "POST":
        if request.endpoint in {"auth.auth_page", "index"}:
            csrf_token()
        return None

    supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
    if request.is_json:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify(error="Expected a JSON object."), 400
        supplied = supplied or payload.get("csrf_token")

    expected = session.get("csrf_token", "")
    if not supplied or not hmac.compare_digest(str(supplied), str(expected)):
        return jsonify(error="Invalid CSRF token."), 400
    return None


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user_id_hex = session.get("auth_user_id")
        if (
            user_id_hex
            and session.get("auth_mode") == current_mode()
            and session.get("auth_version") is not None
        ):
            try:
                user_id = bytes.fromhex(user_id_hex)
            except (TypeError, ValueError):
                session.clear()
                user = None
            else:
                try:
                    user = _get_user_by_id(user_id, current_mode())
                except (DatabaseConfigurationError, mysql.connector.Error) as error:
                    current_app.logger.error(
                        "Authentication database unavailable (%s).",
                        type(error).__name__,
                    )
                    return jsonify(error="Authentication database unavailable."), 503
            if user and user["auth_version"] == session["auth_version"]:
                return view(*args, **kwargs)
            session.clear()
        if request.path.startswith("/api/"):
            return jsonify(error="Please sign in to continue."), 401
        return redirect(url_for("auth.auth_page"))

    return wrapped


def _validate_username(value):
    if not isinstance(value, str):
        raise ValueError("Username must be text.")
    username = value.strip().lower()
    if not re.fullmatch(r"[a-z0-9._-]{3,32}", username):
        raise ValueError(
            "Use 3–32 letters, numbers, dots, underscores, or hyphens."
        )
    return username


def _validate_password(value):
    if not isinstance(value, str) or not 12 <= len(value) <= 128:
        raise ValueError("Password must be between 12 and 128 characters.")
    return value


def _hash_value(value):
    return PASSWORD_HASHER.hash(value)


def _verify_hash(value_hash, value):
    try:
        return PASSWORD_HASHER.verify(value_hash, value)
    except (InvalidHashError, VerificationError, VerifyMismatchError, TypeError):
        return False


def _new_recovery_code():
    return secrets.token_urlsafe(24)


def _db_connect():
    database = os.getenv("MYSQL_DATABASE")
    username = os.getenv("MYSQL_USER")
    if not database or not username:
        raise DatabaseConfigurationError(
            "MYSQL_DATABASE and MYSQL_USER must be configured."
        )
    password_provider = current_app.config.get("MYSQL_PASSWORD_PROVIDER")
    if not callable(password_provider):
        raise DatabaseConfigurationError(
            "A MySQL password provider must be configured."
        )
    return mysql.connector.connect(
        host=os.getenv("MYSQL_HOST", "127.0.0.1"),
        port=int(os.getenv("MYSQL_PORT", "3306")),
        user=username,
        password=password_provider(),
        database=database,
        connection_timeout=int(os.getenv("MYSQL_CONNECT_TIMEOUT", "5")),
        autocommit=False,
    )


def _ensure_schema():
    global _SCHEMA_READY
    if _SCHEMA_READY:
        return
    with _SCHEMA_LOCK:
        if _SCHEMA_READY:
            return
        connection = _db_connect()
        cursor = connection.cursor()
        try:
            schema = SCHEMA_PATH.read_text(encoding="utf-8")
            for statement in schema.split(";"):
                if statement.strip():
                    cursor.execute(statement)
            connection.commit()
            _SCHEMA_READY = True
        finally:
            cursor.close()
            connection.close()


def _db_cursor(dictionary=True):
    _ensure_schema()
    connection = _db_connect()
    cursor = connection.cursor(dictionary=dictionary)
    return connection, cursor


def _get_user(username, mode=None):
    connection, cursor = _db_cursor()
    try:
        cursor.execute(
            """
            SELECT user_id, mode, username, password_hash, recovery_code_hash,
                   auth_version
            FROM lab_users
            WHERE mode = %s AND username = %s
            """,
            (mode or current_mode(), username),
        )
        return cursor.fetchone()
    finally:
        cursor.close()
        connection.close()


def _get_user_by_id(user_id, mode):
    connection, cursor = _db_cursor()
    try:
        cursor.execute(
            """
            SELECT user_id, mode, username, auth_version
            FROM lab_users
            WHERE mode = %s AND user_id = %s
            """,
            (mode, user_id),
        )
        return cursor.fetchone()
    finally:
        cursor.close()
        connection.close()


def _get_credentials(user_id):
    connection, cursor = _db_cursor()
    try:
        cursor.execute(
            """
            SELECT credential_id, public_key, sign_count
            FROM webauthn_credentials
            WHERE user_id = %s
            """,
            (user_id,),
        )
        return cursor.fetchall()
    finally:
        cursor.close()
        connection.close()


def _set_authenticated_user(user_id, username, auth_version=0):
    session.clear()
    session["auth_user_id"] = user_id.hex()
    session["auth_username"] = username
    session["auth_mode"] = current_mode()
    session["auth_version"] = auth_version
    return csrf_token()


def _save_pending_webauthn(action, username, options, user_id=None):
    session["pending_webauthn"] = {
        "action": action,
        "username": username,
        "user_id": user_id.hex() if user_id else None,
        "challenge": base64.urlsafe_b64encode(options.challenge)
        .rstrip(b"=")
        .decode("ascii"),
    }


def _consume_pending_webauthn(action):
    pending = session.get("pending_webauthn")
    if not isinstance(pending, dict) or pending.get("action") != action:
        return None
    session.pop("pending_webauthn", None)
    return pending


def _webauthn_registration_options(username, user_id, exclude_credentials=None):
    return generate_registration_options(
        rp_id=current_app.config["WEBAUTHN_RP_ID"],
        rp_name=current_app.config["WEBAUTHN_RP_NAME"],
        user_id=user_id,
        user_name=username,
        user_display_name=username,
        attestation=AttestationConveyancePreference.NONE,
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.PLATFORM,
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=exclude_credentials or [],
    )


def _webauthn_authentication_options(username, action):
    user = _get_user(username)
    credentials = _get_credentials(user["user_id"]) if user else []
    options = generate_authentication_options(
        rp_id=current_app.config["WEBAUTHN_RP_ID"],
        allow_credentials=[
            PublicKeyCredentialDescriptor(id=bytes(row["credential_id"]))
            for row in credentials
        ],
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    _save_pending_webauthn(
        action,
        username,
        options,
        user["user_id"] if user else None,
    )
    return options


def _json_options(options):
    return jsonify(json.loads(options_to_json(options)))


def _webauthn_expectations(pending):
    return {
        "expected_challenge": base64url_to_bytes(pending["challenge"]),
        "expected_origin": current_app.config["WEBAUTHN_ORIGIN"],
        "expected_rp_id": current_app.config["WEBAUTHN_RP_ID"],
    }


def _valid_credential_payload(credential):
    return (
        isinstance(credential, dict)
        and isinstance(credential.get("rawId"), str)
        and isinstance(credential.get("response"), dict)
    )


def _store_credential(cursor, user_id, verification, credential):
    cursor.execute(
        """
        INSERT INTO webauthn_credentials
            (credential_id, user_id, public_key, sign_count)
        VALUES (%s, %s, %s, %s)
        """,
        (
            verification.credential_id,
            user_id,
            verification.credential_public_key,
            verification.sign_count,
        ),
    )


def _recover_user_with_passkey(username, recovery_code):
    user = _get_user(username, mode="secure")
    if not user or not _verify_hash(user["recovery_code_hash"], recovery_code):
        return None
    credentials = _get_credentials(user["user_id"])
    options = _webauthn_registration_options(
        username,
        user["user_id"],
        [
            PublicKeyCredentialDescriptor(id=bytes(row["credential_id"]))
            for row in credentials
        ],
    )
    _save_pending_webauthn(
        "recover",
        username,
        options,
        user["user_id"],
    )
    return options


@auth_blueprint.errorhandler(DatabaseConfigurationError)
@auth_blueprint.errorhandler(mysql.connector.Error)
def handle_database_error(error):
    current_app.logger.error(
        "Authentication database unavailable (%s).", type(error).__name__
    )
    return jsonify(error="Authentication database unavailable."), 503


@auth_blueprint.get("/auth")
def auth_page():
    return render_template(
        "auth.html",
        mode=current_mode(),
        csrf_token=csrf_token(),
        username=session.get("auth_username"),
    )


@auth_blueprint.post("/api/auth/password/signup")
def password_signup():
    if current_mode() != "vulnerable":
        return jsonify(error="Password signup is only available in vulnerable mode."), 404
    data = request.get_json(silent=True) or {}
    try:
        username = _validate_username(data.get("username"))
        password = _validate_password(data.get("password"))
    except ValueError as error:
        return jsonify(error=str(error)), 400

    user_id = uuid.uuid4().bytes
    recovery_code = _new_recovery_code()
    connection, cursor = _db_cursor(dictionary=False)
    try:
        cursor.execute(
            """
            INSERT INTO lab_users
                (user_id, mode, username, password_hash, recovery_code_hash)
            VALUES (%s, 'vulnerable', %s, %s, %s)
            """,
            (
                user_id,
                username,
                _hash_value(password),
                _hash_value(recovery_code),
            ),
        )
        connection.commit()
    except mysql.connector.IntegrityError:
        connection.rollback()
        return jsonify(error="That username is already registered."), 409
    finally:
        cursor.close()
        connection.close()

    new_csrf_token = _set_authenticated_user(user_id, username)
    return jsonify(
        ok=True,
        recovery_code=recovery_code,
        csrf_token=new_csrf_token,
        message="Account created. Save your one-time recovery code now.",
    ), 201


@auth_blueprint.post("/api/auth/password/login")
def password_login():
    if current_mode() != "vulnerable":
        return jsonify(error="Password login is only available in vulnerable mode."), 404
    data = request.get_json(silent=True) or {}
    try:
        username = _validate_username(data.get("username"))
        password = _validate_password(data.get("password"))
    except ValueError as error:
        return jsonify(error=str(error)), 400

    user = _get_user(username, mode="vulnerable")
    password_hash = (
        user["password_hash"]
        if user and user["password_hash"]
        else _DUMMY_PASSWORD_HASH
    )
    password_is_valid = _verify_hash(password_hash, password)
    if (
        not user
        or not user["password_hash"]
        or not password_is_valid
    ):
        return jsonify(error="Invalid username or password."), 401

    if PASSWORD_HASHER.check_needs_rehash(password_hash):
        connection, cursor = _db_cursor(dictionary=False)
        try:
            cursor.execute(
                "UPDATE lab_users SET password_hash = %s WHERE user_id = %s",
                (_hash_value(password), user["user_id"]),
            )
            connection.commit()
        finally:
            cursor.close()
            connection.close()

    new_csrf_token = _set_authenticated_user(
        user["user_id"],
        user["username"],
        user["auth_version"],
    )
    return jsonify(ok=True, csrf_token=new_csrf_token)


@auth_blueprint.post("/api/auth/password/recover")
def password_recover():
    if current_mode() != "vulnerable":
        return jsonify(error="Password recovery is only available in vulnerable mode."), 404
    data = request.get_json(silent=True) or {}
    try:
        username = _validate_username(data.get("username"))
        new_password = _validate_password(data.get("new_password"))
    except ValueError as error:
        return jsonify(error=str(error)), 400
    recovery_code = data.get("recovery_code")
    if not isinstance(recovery_code, str) or not 1 <= len(recovery_code) <= 256:
        return jsonify(error="Enter your recovery code."), 400

    user = _get_user(username, mode="vulnerable")
    if not user or not _verify_hash(user["recovery_code_hash"], recovery_code):
        return jsonify(error="Username or recovery code is invalid."), 400

    next_recovery_code = _new_recovery_code()
    connection, cursor = _db_cursor(dictionary=False)
    try:
        cursor.execute(
            """
            UPDATE lab_users
            SET password_hash = %s, recovery_code_hash = %s,
                auth_version = auth_version + 1
            WHERE user_id = %s
            """,
            (
                _hash_value(new_password),
                _hash_value(next_recovery_code),
                user["user_id"],
            ),
        )
        connection.commit()
    finally:
        cursor.close()
        connection.close()
    return jsonify(
        ok=True,
        recovery_code=next_recovery_code,
        message="Password reset. Save your new one-time recovery code.",
    )


@auth_blueprint.post("/api/auth/password/delete")
def password_delete():
    if current_mode() != "vulnerable":
        return jsonify(error="Password deletion is only available in vulnerable mode."), 404
    data = request.get_json(silent=True) or {}
    try:
        username = _validate_username(data.get("username"))
        password = _validate_password(data.get("password"))
    except ValueError as error:
        return jsonify(error=str(error)), 400
    if data.get("confirm_delete") not in {True, "on"}:
        return jsonify(error="Confirm account deletion before continuing."), 400

    user = _get_user(username, mode="vulnerable")
    if (
        not user
        or not user["password_hash"]
        or not _verify_hash(user["password_hash"], password)
    ):
        return jsonify(error="Invalid username or password."), 401

    connection, cursor = _db_cursor(dictionary=False)
    try:
        cursor.execute("DELETE FROM lab_users WHERE user_id = %s", (user["user_id"],))
        connection.commit()
    finally:
        cursor.close()
        connection.close()
    if session.get("auth_user_id") == user["user_id"].hex():
        session.clear()
    return jsonify(ok=True, message="Account deleted.")


@auth_blueprint.post("/api/auth/webauthn/signup/options")
def webauthn_signup_options():
    if current_mode() != "secure":
        return jsonify(error="Windows Hello signup is only available in secure mode."), 404
    data = request.get_json(silent=True) or {}
    try:
        username = _validate_username(data.get("username"))
    except ValueError as error:
        return jsonify(error=str(error)), 400
    if _get_user(username, mode="secure"):
        return jsonify(error="That username is already registered."), 409

    user_id = uuid.uuid4().bytes
    options = _webauthn_registration_options(username, user_id)
    _save_pending_webauthn("signup", username, options, user_id)
    return _json_options(options)


@auth_blueprint.post("/api/auth/webauthn/signup/finish")
def webauthn_signup_finish():
    if current_mode() != "secure":
        return jsonify(error="Windows Hello signup is only available in secure mode."), 404
    pending = _consume_pending_webauthn("signup")
    credential = request.get_json(silent=True)
    if not pending or not _valid_credential_payload(credential):
        return jsonify(error="Start signup again and retry Windows Hello."), 400
    try:
        verification = verify_registration_response(
            credential=credential,
            require_user_verification=True,
            **_webauthn_expectations(pending),
        )
    except (WebAuthnException, ValueError, TypeError) as error:
        current_app.logger.info("Rejected WebAuthn registration (%s).", type(error).__name__)
        return jsonify(error="Windows Hello registration could not be verified."), 400

    user_id = bytes.fromhex(pending["user_id"])
    recovery_code = _new_recovery_code()
    connection, cursor = _db_cursor(dictionary=False)
    try:
        cursor.execute(
            """
            INSERT INTO lab_users
                (user_id, mode, username, password_hash, recovery_code_hash)
            VALUES (%s, 'secure', %s, NULL, %s)
            """,
            (user_id, pending["username"], _hash_value(recovery_code)),
        )
        _store_credential(cursor, user_id, verification, credential)
        connection.commit()
    except mysql.connector.IntegrityError:
        connection.rollback()
        return jsonify(error="That username or Windows Hello credential is already registered."), 409
    finally:
        cursor.close()
        connection.close()

    new_csrf_token = _set_authenticated_user(user_id, pending["username"])
    return jsonify(
        ok=True,
        recovery_code=recovery_code,
        csrf_token=new_csrf_token,
        message="Windows Hello registered. Save your one-time recovery code now.",
    ), 201


@auth_blueprint.post("/api/auth/webauthn/login/options")
def webauthn_login_options():
    if current_mode() != "secure":
        return jsonify(error="Windows Hello login is only available in secure mode."), 404
    data = request.get_json(silent=True) or {}
    try:
        username = _validate_username(data.get("username"))
    except ValueError as error:
        return jsonify(error=str(error)), 400
    options = _webauthn_authentication_options(username, "login")
    return _json_options(options)


@auth_blueprint.post("/api/auth/webauthn/login/finish")
def webauthn_login_finish():
    if current_mode() != "secure":
        return jsonify(error="Windows Hello login is only available in secure mode."), 404
    return _finish_webauthn_authentication("login")


@auth_blueprint.post("/api/auth/webauthn/recovery/options")
def webauthn_recovery_options():
    if current_mode() != "secure":
        return jsonify(error="Windows Hello recovery is only available in secure mode."), 404
    data = request.get_json(silent=True) or {}
    try:
        username = _validate_username(data.get("username"))
    except ValueError as error:
        return jsonify(error=str(error)), 400
    recovery_code = data.get("recovery_code")
    if not isinstance(recovery_code, str) or not 1 <= len(recovery_code) <= 256:
        return jsonify(error="Enter your recovery code."), 400
    options = _recover_user_with_passkey(username, recovery_code)
    if not options:
        return jsonify(error="Username or recovery code is invalid."), 400
    return _json_options(options)


@auth_blueprint.post("/api/auth/webauthn/recovery/finish")
def webauthn_recovery_finish():
    if current_mode() != "secure":
        return jsonify(error="Windows Hello recovery is only available in secure mode."), 404
    pending = _consume_pending_webauthn("recover")
    credential = request.get_json(silent=True)
    if not pending or not _valid_credential_payload(credential):
        return jsonify(error="Start recovery again and retry Windows Hello."), 400
    try:
        verification = verify_registration_response(
            credential=credential,
            require_user_verification=True,
            **_webauthn_expectations(pending),
        )
    except (WebAuthnException, ValueError, TypeError) as error:
        current_app.logger.info("Rejected WebAuthn recovery (%s).", type(error).__name__)
        return jsonify(error="Windows Hello recovery could not be verified."), 400

    user_id = bytes.fromhex(pending["user_id"])
    recovery_code = _new_recovery_code()
    connection, cursor = _db_cursor(dictionary=False)
    try:
        cursor.execute(
            "DELETE FROM webauthn_credentials WHERE user_id = %s",
            (user_id,),
        )
        _store_credential(cursor, user_id, verification, credential)
        cursor.execute(
            """
            UPDATE lab_users
            SET recovery_code_hash = %s, auth_version = auth_version + 1
            WHERE user_id = %s
            """,
            (_hash_value(recovery_code), user_id),
        )
        connection.commit()
    except mysql.connector.IntegrityError:
        connection.rollback()
        return jsonify(error="This Windows Hello credential is already linked to an account."), 409
    finally:
        cursor.close()
        connection.close()

    user = _get_user_by_id(user_id, "secure")
    new_csrf_token = _set_authenticated_user(
        user_id,
        pending["username"],
        user["auth_version"],
    )
    return jsonify(
        ok=True,
        recovery_code=recovery_code,
        csrf_token=new_csrf_token,
        message="Windows Hello reset. Save your new one-time recovery code.",
    )


@auth_blueprint.post("/api/auth/webauthn/delete/options")
def webauthn_delete_options():
    if current_mode() != "secure":
        return jsonify(error="Windows Hello account deletion is only available in secure mode."), 404
    data = request.get_json(silent=True) or {}
    try:
        username = _validate_username(data.get("username"))
    except ValueError as error:
        return jsonify(error=str(error)), 400
    if data.get("confirm_delete") not in {True, "on"}:
        return jsonify(error="Confirm account deletion before continuing."), 400
    options = _webauthn_authentication_options(username, "delete")
    return _json_options(options)


@auth_blueprint.post("/api/auth/webauthn/delete/finish")
def webauthn_delete_finish():
    if current_mode() != "secure":
        return jsonify(error="Windows Hello account deletion is only available in secure mode."), 404
    return _finish_webauthn_authentication("delete")


def _finish_webauthn_authentication(action):
    pending = _consume_pending_webauthn(action)
    credential = request.get_json(silent=True)
    if not pending or not _valid_credential_payload(credential):
        return jsonify(error="Start Windows Hello verification again."), 400
    if not pending.get("user_id"):
        return jsonify(error="Username or Windows Hello credential is invalid."), 401

    user_id = bytes.fromhex(pending["user_id"])
    try:
        credential_id = base64url_to_bytes(credential["rawId"])
    except (TypeError, ValueError):
        return jsonify(error="Windows Hello verification failed."), 401
    connection, cursor = _db_cursor()
    try:
        cursor.execute(
            """
            SELECT c.credential_id, c.public_key, c.sign_count, u.user_id,
                   u.username, u.auth_version
            FROM webauthn_credentials AS c
            JOIN lab_users AS u ON u.user_id = c.user_id
            WHERE c.credential_id = %s AND c.user_id = %s AND u.mode = 'secure'
            """,
            (credential_id, user_id),
        )
        record = cursor.fetchone()
    finally:
        cursor.close()
        connection.close()

    if not record or record["username"] != pending["username"]:
        return jsonify(error="Username or Windows Hello credential is invalid."), 401
    try:
        verification = verify_authentication_response(
            credential=credential,
            credential_public_key=bytes(record["public_key"]),
            credential_current_sign_count=int(record["sign_count"]),
            require_user_verification=True,
            **_webauthn_expectations(pending),
        )
    except (WebAuthnException, ValueError, TypeError) as error:
        current_app.logger.info("Rejected WebAuthn authentication (%s).", type(error).__name__)
        return jsonify(error="Windows Hello verification failed."), 401

    connection, cursor = _db_cursor(dictionary=False)
    try:
        if action == "delete":
            cursor.execute(
                "DELETE FROM lab_users WHERE user_id = %s",
                (user_id,),
            )
            connection.commit()
        else:
            cursor.execute(
                """
                UPDATE webauthn_credentials
                SET sign_count = %s
                WHERE credential_id = %s
                """,
                (verification.new_sign_count, credential_id),
            )
            connection.commit()
    finally:
        cursor.close()
        connection.close()

    if action == "delete":
        if session.get("auth_user_id") == user_id.hex():
            session.clear()
        return jsonify(ok=True, message="Account deleted.")

    new_csrf_token = _set_authenticated_user(
        user_id,
        record["username"],
        record["auth_version"],
    )
    return jsonify(ok=True, csrf_token=new_csrf_token)


@auth_blueprint.post("/api/auth/logout")
@login_required
def logout():
    session.clear()
    if request.form:
        return redirect(url_for("auth.auth_page"))
    return jsonify(ok=True)
