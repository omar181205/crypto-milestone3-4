# server.py - the bank mainframe (Milestone 3)
# 1. Signed Diffie-Hellman handshake (proves the server's identity, new key every session)
# 2. Receives transactions encrypted with AES-256-GCM
# 3. Checks every transaction's digital signature with the client's public key (truststore)

import socket
import rsa
import dh
import pki
from gcm import gcm_decrypt
from protocol import send_message, receive_message, unpack, int_to_bytes, bytes_to_int

HOST = "127.0.0.1"
PORT = 5000

server_private = pki.load_private_key("keys/server_private.txt")
certificate = pki.load_certificate("keys/server_certificate.txt")
truststore = pki.load_truststore("keys/truststore.txt")

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind((HOST, PORT))
server.listen(1)
print("Server waiting for the client...")

conn, address = server.accept()
print("Client connected:", address)

# ---------- handshake ----------
dh_private, dh_public = dh.make_keys()                  # NEW keys for this session
dh_public_bytes = int_to_bytes(dh_public)
dh_signature = rsa.sign(dh_public_bytes, server_private)
send_message(conn, {
    "cert_name": certificate["name"].encode(),
    "cert_e": int_to_bytes(certificate["e"]),
    "cert_n": int_to_bytes(certificate["n"]),
    "cert_signature": certificate["ca_signature"],
    "dh_public": dh_public_bytes,
    "dh_signature": dh_signature,
})
print("Sent certificate + DH public key signed with the server's RSA key")

reply = receive_message(conn)
client_dh_public = bytes_to_int(reply["dh_public"])
session_key = dh.secret_to_aes_key(dh.shared_secret(dh_private, client_dh_public))
print("Session key created with ephemeral Diffie-Hellman (AES-256)")
print()

# ---------- transactions ----------
while True:
    message = receive_message(conn)
    if message is None:
        break

    client_id = message["client_id"].decode()

    # 1. decrypt with AES-256-GCM (the client_id is the "associated data": not secret, but protected)
    try:
        inner = gcm_decrypt(session_key, message["nonce"], message["ciphertext"],
                            message["tag"], aad=message["client_id"])
    except ValueError as error:
        print("REJECTED:", error)
        send_message(conn, {"status": b"rejected"})
        continue

    # 2. check the client's digital signature with its public key from the truststore
    fields = unpack(inner)
    transaction = fields["transaction"]
    signature = fields["signature"]

    if client_id in truststore and rsa.verify(transaction, signature, truststore[client_id]):
        print("ACCEPTED (tag OK, signature OK) from", client_id + ":", transaction.decode())
        send_message(conn, {"status": b"accepted"})
    else:
        print("REJECTED: signature check failed for", client_id)
        send_message(conn, {"status": b"rejected"})

conn.close()
server.close()