from app.crypto import SecretVault, hash_password, redact_secrets, verify_password


def test_secret_vault_roundtrip():
    vault = SecretVault("test-master-secret-key")
    payload = {"api_key": "unifi-secret-123", "is_unifi_os": True}
    encrypted = vault.encrypt_dict(payload)
    assert "unifi-secret-123" not in encrypted
    assert vault.decrypt_dict(encrypted) == payload


def test_password_hashing():
    hashed = hash_password("SuperSecure!2026")
    assert hashed.startswith("scrypt$")
    assert verify_password("SuperSecure!2026", hashed) is True
    assert verify_password("WrongPassword", hashed) is False


def test_secret_redaction():
    data = {
        "name": "Lab Controller",
        "api_key": "live-key",
        "nested": {"password": "pw", "safe": "ok"},
    }
    redacted = redact_secrets(data)
    assert redacted["api_key"] == "***REDACTED***"
    assert redacted["nested"]["password"] == "***REDACTED***"
    assert redacted["nested"]["safe"] == "ok"
