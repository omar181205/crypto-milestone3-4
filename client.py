# client.py - the mobile app (Milestone 3)
# 1. Checks the server's certificate with the trusted CA root certificate
# 2. Checks the server's signature on its Diffie-Hellman public key (stops man-in-the-middle)
# 3. Makes the session key with ephemeral Diffie-Hellman
# 4. Signs every transaction with the client's RSA key, then encrypts it with AES-256-GCM

import socket
import secrets                 # normal Python library, used for random nonces
import rsa
import dh
import pki
from gcm import gcm_encrypt
from protocol import send_message, receive_message, pack, int_to_bytes, bytes_to_int

HOST = "127.0.0.1"
PORT = 5000
EXPECTED_SERVER = "LegacyBankServer"

ca_public = pki.load_public_key("keys/ca_root_certificate.txt")
client_fields = pki.load_fields("keys/client_private.txt")
client_id = client_fields["client_id"]
client_private = (int(client_fields["d"]), int(client_fields["n"]))

client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.connect((HOST, PORT))

# ---------- handshake ----------
hello = receive_message(client)
cert_name = hello["cert_name"].decode()
server_public = (bytes_to_int(hello["cert_e"]), bytes_to_int(hello["cert_n"]))

if cert_name != EXPECTED_SERVER or not pki.verify_certificate(cert_name, server_public,
                                                                hello["cert_signature"], ca_public):
    print("Certificate check FAILED - not signed by the trusted CA. Stopping.")
    client.close()
    raise SystemExit
print("1. Server certificate checked with the CA root certificate: OK")

if not rsa.verify(hello["dh_public"], hello["dh_signature"], server_public):
    print("DH signature check FAILED - possible man-in-the-middle. Stopping.")
    client.close()
    raise SystemExit
print("2. Server's signature on its DH public key: OK")

dh_private, dh_public = dh.make_keys()                  # NEW keys for this session
send_message(client, {"dh_public": int_to_bytes(dh_public)})
session_key = dh.secret_to_aes_key(dh.shared_secret(dh_private, bytes_to_int(hello["dh_public"])))
print("3. Session key created with ephemeral Diffie-Hellman (AES-256)")
print()

# ---------- transactions ----------
while True:
    transaction = input("Enter transaction (or press Enter to quit): ")
    if transaction.strip() == "":
        break

    # 1. sign the transaction with the client's private RSA key
    data = transaction.encode()
    signature = rsa.sign(data, client_private)
    inner = pack({"transaction": data, "signature": signature})

    # 2. encrypt with AES-256-GCM (new nonce every time; client_id is the associated data)
    nonce = secrets.token_bytes(12)
    ciphertext, tag = gcm_encrypt(session_key, nonce, inner, aad=client_id.encode())

    send_message(client, {"client_id": client_id.encode(), "nonce": nonce,
                          "ciphertext": ciphertext, "tag": tag})
    print("   signed with RSA, encrypted with AES-256-GCM")
    print("   ciphertext (first 32 bytes):", ciphertext[:32].hex(), "...")
    print("   tag:", tag.hex())

    reply = receive_message(client)
    print("   server says:", reply["status"].decode())

client.close()