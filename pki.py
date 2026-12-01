import os                      
import rsa

KEYS = "keys"
SERVER_NAME = "LegacyBankServer"
CLIENT_ID = "omar"


def save_fields(path, fields):
    with open(path, "w") as file:
        for name, value in fields.items():
            file.write(name + "=" + str(value) + "\n")


def load_fields(path):
    fields = {}
    with open(path) as file:
        for line in file:
            line = line.strip()
            if line:
                name, value = line.split("=", 1)
                fields[name] = value
    return fields


def load_private_key(path):
    f = load_fields(path)
    return (int(f["d"]), int(f["n"]))


def load_public_key(path):
    f = load_fields(path)
    return (int(f["e"]), int(f["n"]))

def certificate_bytes(name, public_key):
    # the exact bytes the CA signs: name | e | n
    e, n = public_key
    return (name + "|" + str(e) + "|" + str(n)).encode()


def make_certificate(name, public_key, ca_private_key):
    signature = rsa.sign(certificate_bytes(name, public_key), ca_private_key)
    return {"name": name, "e": public_key[0], "n": public_key[1], "ca_signature": signature.hex()}


def load_certificate(path):
    f = load_fields(path)
    return {"name": f["name"], "e": int(f["e"]), "n": int(f["n"]),
            "ca_signature": bytes.fromhex(f["ca_signature"])}


def verify_certificate(name, public_key, ca_signature, ca_public_key):
    # True only if the CA really signed this name + public key
    return rsa.verify(certificate_bytes(name, public_key), ca_signature, ca_public_key)


def load_truststore(path):
    # each line: client_id=e,n
    store = {}
    for client_id, value in load_fields(path).items():
        e, n = value.split(",")
        store[client_id] = (int(e), int(n))
    return store


if __name__ == "__main__":
    if not os.path.exists(KEYS):
        os.mkdir(KEYS)

    print("1. Making the CA key pair...")
    ca_public, ca_private = rsa.generate_keys()
    save_fields(KEYS + "/ca_private.txt", {"d": ca_private[0], "n": ca_private[1]})
    save_fields(KEYS + "/ca_root_certificate.txt", {"name": "LegacyBankRootCA", "e": ca_public[0], "n": ca_public[1]})

    print("2. Making the server key pair and its certificate (signed by the CA)...")
    server_public, server_private = rsa.generate_keys()
    save_fields(KEYS + "/server_private.txt", {"d": server_private[0], "n": server_private[1]})
    save_fields(KEYS + "/server_certificate.txt", make_certificate(SERVER_NAME, server_public, ca_private))

    print("3. Making the client key pair and adding it to the server's truststore...")
    client_public, client_private = rsa.generate_keys()
    save_fields(KEYS + "/client_private.txt", {"client_id": CLIENT_ID, "d": client_private[0], "n": client_private[1]})
    save_fields(KEYS + "/truststore.txt", {CLIENT_ID: str(client_public[0]) + "," + str(client_public[1])})

    print()
    print("Done. Files in the 'keys' folder:")
    print("  ca_private.txt          - CA's secret key (only the CA uses it)")
    print("  ca_root_certificate.txt - CA's public key, trusted by the CLIENT")
    print("  server_private.txt      - server's secret RSA key")
    print("  server_certificate.txt  - server's public key signed by the CA")
    print("  client_private.txt      - client's secret RSA key")
    print("  truststore.txt          - client public keys, trusted by the SERVER")