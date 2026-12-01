from aes import aes_encrypt_block, expand_key
def xor_bytes(a, b):
    return bytes([x ^ y for x, y in zip(a, b)])

def gf128_multiply(x, y):
    
    R = 0xE1 << 120
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z = z ^ v
        if v & 1:
            v = (v >> 1) ^ R
        else:
            v = v >> 1
    return z

def ghash(h, aad, ciphertext):
    def pad16(data):
        while len(data) % 16 != 0:
            data = data + b"\x00"
        return data

    data = pad16(aad) + pad16(ciphertext)
    data = data + (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")

    y = 0
    for i in range(0, len(data), 16):
        block = int.from_bytes(data[i:i + 16], "big")
        y = gf128_multiply(y ^ block, h)
    return y.to_bytes(16, "big")

def next_counter(counter_block):
    number = int.from_bytes(counter_block[12:], "big")
    number = (number + 1) % (2 ** 32)
    return counter_block[:12] + number.to_bytes(4, "big")

def counter_mode(round_keys, first_counter, data):

    result = b""
    counter = first_counter
    for i in range(0, len(data), 16):
        keystream = aes_encrypt_block(counter, round_keys)
        chunk = data[i:i + 16]
        result = result + xor_bytes(chunk, keystream[:len(chunk)])
        counter = next_counter(counter)
    return result

def gcm_encrypt(key, nonce, plaintext, aad=b""):
    if len(nonce) != 12:
        raise ValueError("GCM nonce must be 12 bytes")
    round_keys = expand_key(key)
    h = int.from_bytes(aes_encrypt_block(bytes(16), round_keys), "big")
    j0 = nonce + b"\x00\x00\x00\x01"

    ciphertext = counter_mode(round_keys, next_counter(j0), plaintext)
    tag = xor_bytes(aes_encrypt_block(j0, round_keys), ghash(h, aad, ciphertext))
    return ciphertext, tag

def gcm_decrypt(key, nonce, ciphertext, tag, aad=b""):
    if len(nonce) != 12:
        raise ValueError("GCM nonce must be 12 bytes")
    round_keys = expand_key(key)
    h = int.from_bytes(aes_encrypt_block(bytes(16), round_keys), "big")
    j0 = nonce + b"\x00\x00\x00\x01"

    expected_tag = xor_bytes(aes_encrypt_block(j0, round_keys), ghash(h, aad, ciphertext))
    difference = 0
    for x, y in zip(expected_tag, tag):
        difference = difference | (x ^ y)
    if difference != 0 or len(tag) != 16:
        raise ValueError("GCM tag check FAILED: the data was changed or the key is wrong")

    return counter_mode(round_keys, next_counter(j0), ciphertext)


if __name__ == "__main__":
    key = bytes.fromhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
    nonce = bytes.fromhex("cafebabefacedbaddecaf888")
    plaintext = bytes.fromhex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
    aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    ciphertext, tag = gcm_encrypt(key, nonce, plaintext, aad)
    print("Tag     :", tag.hex())
    print("Expected: 76fc6ece0f4e1768cddf8853bb2d551b")
    print("Decrypt back OK:", gcm_decrypt(key, nonce, ciphertext, tag, aad) == plaintext)

    changed = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    try:
        gcm_decrypt(key, nonce, changed, tag, aad)
        print("Tamper test: NOT detected (bad)")
    except ValueError:
        print("Tamper test: change detected (good)")