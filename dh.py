import secrets                 
import hashlib                 

P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
G = 2


def make_keys():

    private = 2 + secrets.randbelow(P - 4)
    public = pow(G, private, P)
    return private, public


def shared_secret(my_private, other_public):

    if other_public <= 1 or other_public >= P - 1:
        raise ValueError("bad Diffie-Hellman public value")
    return pow(other_public, my_private, P)

def secret_to_aes_key(secret):
    secret_bytes = secret.to_bytes((P.bit_length() + 7) // 8, "big")
    return hashlib.sha256(secret_bytes).digest()

if __name__ == "__main__":
    # test: Alice and Bob each make keys, then both compute the shared secret
    print("Prime p has", P.bit_length(), "bits")

    alice_private, alice_public = make_keys()
    bob_private, bob_public = make_keys()

    alice_secret = shared_secret(alice_private, bob_public)
    bob_secret = shared_secret(bob_private, alice_public)

    print("Alice and Bob got the same secret:", alice_secret == bob_secret)
    print("AES key from the secret:", secret_to_aes_key(alice_secret).hex())