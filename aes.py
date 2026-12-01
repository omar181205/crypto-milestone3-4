# aes.py - AES-256 block cipher written from scratch (no libraries)
# AES encrypts one 16-byte (128-bit) block with a 32-byte (256-bit) key.
# AES-256 has 14 rounds. Each round: SubBytes, ShiftRows, MixColumns, AddRoundKey.
# (GCM mode only needs the ENCRYPT direction of AES, so that is all we write.)


# ---------- maths in GF(2^8): the "byte field" AES works in ----------

def gf_multiply(a, b):
    # multiply two bytes the AES way (like normal multiplication, but XOR instead of +,
    # and reduce with the AES polynomial 0x11B so the result stays one byte)
    result = 0
    for i in range(8):
        if b & 1:
            result = result ^ a
        high_bit = a & 0x80
        a = (a << 1) & 0xFF
        if high_bit:
            a = a ^ 0x1B
        b = b >> 1
    return result


def gf_inverse(a):
    # the number x where gf_multiply(a, x) == 1 (0 has no inverse, AES uses 0)
    if a == 0:
        return 0
    for x in range(1, 256):
        if gf_multiply(a, x) == 1:
            return x

def make_sbox():
    sbox = []
    for value in range(256):
        inv = gf_inverse(value)
        result = inv
        for shift in range(1, 5):
            result = result ^ (((inv << shift) | (inv >> (8 - shift))) & 0xFF)
        result = result ^ 0x63
        sbox.append(result)
    return sbox


SBOX = make_sbox()


# ---------- key expansion: 32-byte key -> 15 round keys of 16 bytes ----------

def expand_key(key):
    if len(key) != 32:
        raise ValueError("AES-256 needs a 32-byte key")
    words = []
    for i in range(8):
        words.append(list(key[i * 4:i * 4 + 4]))

    rcon = 1
    for i in range(8, 60):
        temp = words[i - 1][:]
        if i % 8 == 0:
            temp = temp[1:] + temp[:1]                 
            temp = [SBOX[b] for b in temp]             
            temp[0] = temp[0] ^ rcon                   
            rcon = gf_multiply(rcon, 2)
        elif i % 8 == 4:
            temp = [SBOX[b] for b in temp]
        new_word = []
        for j in range(4):
            new_word.append(words[i - 8][j] ^ temp[j])
        words.append(new_word)

    round_keys = []
    for r in range(15):
        round_key = []
        for w in words[r * 4:r * 4 + 4]:
            round_key = round_key + w
        round_keys.append(round_key)
    return round_keys



def add_round_key(state, round_key):
    return [state[i] ^ round_key[i] for i in range(16)]


def sub_bytes(state):
    return [SBOX[b] for b in state]


def shift_rows(state):
    # the state is 4 columns of 4 bytes; row r moves left by r places
    new_state = [0] * 16
    for col in range(4):
        for row in range(4):
            new_state[col * 4 + row] = state[((col + row) % 4) * 4 + row]
    return new_state

def mix_columns(state):
    new_state = []
    for col in range(4):
        a = state[col * 4:col * 4 + 4]
        new_state.append(gf_multiply(a[0], 2) ^ gf_multiply(a[1], 3) ^ a[2] ^ a[3])
        new_state.append(a[0] ^ gf_multiply(a[1], 2) ^ gf_multiply(a[2], 3) ^ a[3])
        new_state.append(a[0] ^ a[1] ^ gf_multiply(a[2], 2) ^ gf_multiply(a[3], 3))
        new_state.append(gf_multiply(a[0], 3) ^ a[1] ^ a[2] ^ gf_multiply(a[3], 2))
    return new_state

def aes_encrypt_block(block, round_keys):
    if len(block) != 16:
        raise ValueError("AES works on 16-byte blocks")
    state = add_round_key(list(block), round_keys[0])
    for r in range(1, 14):
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[r])

    state = sub_bytes(state)
    state = shift_rows(state)
    state = add_round_key(state, round_keys[14])
    return bytes(state)


if __name__ == "__main__":
    # official test from the AES standard (FIPS-197, appendix C.3)
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
    ciphertext = aes_encrypt_block(plaintext, expand_key(key))
    print("Ciphertext:", ciphertext.hex())
    print("Expected  : 8ea2b7ca516745bfeafc49904b496089")