"""凭证加密与密码校验。

设计：
- 用户主密码 = 登录密码，首次运行设置。
- 数据库只存密码校验哈希（PBKDF2-HMAC-SHA256 + 随机盐），不存明文。
- 设备凭证用 Fernet 对称加密，密钥由主密码经 PBKDF2 派生（独立盐）。
- 派生出的密钥只保存在服务端内存的会话里，进程重启即失效，需重新登录。
"""
import base64
import hashlib
import hmac
import os

from cryptography.fernet import Fernet, InvalidToken

_ITERATIONS = 200_000


def new_salt() -> str:
    return base64.b64encode(os.urandom(16)).decode()


def hash_password(password: str, salt_b64: str) -> str:
    dk = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), base64.b64decode(salt_b64), _ITERATIONS
    )
    return base64.b64encode(dk).decode()


def verify_password(password: str, salt_b64: str, expected_hash_b64: str) -> bool:
    return hmac.compare_digest(hash_password(password, salt_b64), expected_hash_b64)


def derive_fernet_key(password: str, kdf_salt_b64: str) -> bytes:
    """由主密码派生 Fernet 密钥（32 字节，urlsafe base64）。"""
    dk = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), base64.b64decode(kdf_salt_b64), _ITERATIONS, dklen=32
    )
    return base64.urlsafe_b64encode(dk)


def encrypt_text(fernet_key: bytes, plaintext: str) -> str:
    if plaintext == "":
        return ""
    return Fernet(fernet_key).encrypt(plaintext.encode()).decode()


def decrypt_text(fernet_key: bytes, token: str) -> str:
    if not token:
        return ""
    try:
        return Fernet(fernet_key).decrypt(token.encode()).decode()
    except InvalidToken:
        return ""
