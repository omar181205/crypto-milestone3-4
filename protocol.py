def int_to_bytes(number):
    return number.to_bytes((number.bit_length() + 7) // 8 or 1, "big")

def bytes_to_int(data):
    return int.from_bytes(data, "big")

def pack(fields):
   
    lines = []
    for name, value in fields.items():
        lines.append(name + "=" + value.hex())
    return "\n".join(lines).encode()

def unpack(data):
    fields = {}
    for line in data.decode().split("\n"):
        name, value = line.split("=", 1)
        fields[name] = bytes.fromhex(value)
    return fields

def receive_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            return None              # the other side closed the connection
        data = data + chunk
    return data

def send_message(sock, fields):
    data = pack(fields)
    sock.sendall(len(data).to_bytes(4, "big") + data)

def receive_message(sock):
    header = receive_exact(sock, 4)
    if header is None:
        return None
    size = int.from_bytes(header, "big")
    data = receive_exact(sock, size)
    if data is None:
        return None
    return unpack(data)

if __name__ == "__main__":

    fields = {"name": b"omar", "amount": b"500", "number": int_to_bytes(123456789)}
    data = pack(fields)
    print("Packed message:")
    print(data.decode())
    back = unpack(data)
    print("Unpacked the same as before:", back == fields)
    print("Number back:", bytes_to_int(back["number"]))