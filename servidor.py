from pyngrok import ngrok, conf
import socket
import hashlib
import logging
import os
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

logging.basicConfig(
    format='%(asctime)s %(levelname)s: %(message)s',
    level=logging.INFO,
    force=True
)


def recvall(sock, n):
    data = b''
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            return None
        data += packet
    return data

def eh_arquivo_texto(conteudo):
    try:
        conteudo.decode('utf-8')
        return True
    except UnicodeDecodeError:
        return False

# ================ NGROK CONFIG ===================
# O token do ngrok vem da variável de ambiente NGROK_AUTHTOKEN (nunca no código).
# Sem token, o servidor escuta só na rede local (porta 5002).
NGROK_AUTHTOKEN = os.getenv("NGROK_AUTHTOKEN")
if NGROK_AUTHTOKEN:
    conf.get_default().auth_token = NGROK_AUTHTOKEN
    tunnel = ngrok.connect(5002, "tcp")
    print("ngrok public URL:", tunnel.public_url)
else:
    print("NGROK_AUTHTOKEN não definido: escutando apenas em 0.0.0.0:5002")

# ================ DH PARAMS ===================
p = 7919
g = 5
private_key = 123 
public_key = pow(g, private_key, p)

def criptografar_e_enviar(file_path):
    if not os.path.isfile(file_path):
        print("Arquivo não encontrado.")
        return

    filename = os.path.basename(file_path).encode()

    server = socket.socket()
    server.bind(('0.0.0.0', 5002))
    server.listen(1)
    print("Aguardando conexão...")
    conn, addr = server.accept()
    print("Conectado por", addr)

    # Envia nome do arquivo
    conn.sendall(len(filename).to_bytes(4, 'big'))
    conn.sendall(filename)

    # Envia DH params
    dh_params = f"{p},{g},{public_key}".encode()
    conn.sendall(len(dh_params).to_bytes(4, 'big'))
    conn.sendall(dh_params)

    # Recebe chave pública do cliente
    client_pub = int(conn.recv(1024).decode())
    shared_key = pow(client_pub, private_key, p)
    print(f"Chave compartilhada no servidor: {shared_key}")

    aes_key = hashlib.sha256(str(shared_key).encode()).digest()[:16]

    # Criptografa o arquivo
    with open(file_path, 'rb') as f:
        data = f.read()

    cipher = AES.new(aes_key, AES.MODE_CBC)
    iv = cipher.iv
    encrypted = cipher.encrypt(pad(data, AES.block_size))
    hash_digest = hashlib.sha256(data).hexdigest().encode()
    payload = iv + encrypted + hash_digest

    conn.sendall(len(payload).to_bytes(8, 'big'))
    conn.sendall(payload)
    print("Arquivo enviado para o cliente.")

    # ============= RECEBE ARQUIVO DO CLIENTE =============
    print("Aguardando arquivo de retorno do cliente...")
    raw = conn.recv(4)
    if not raw:
        print("Nenhum arquivo recebido do cliente.")
        return
    fname_len = int.from_bytes(raw, 'big')
    fname = conn.recv(fname_len).decode()

    # Sanitize filename
    if ".." in fname or "/" in fname or "\\" in fname:
        print("Nome de arquivo inválido. Possível tentativa de exploração.")
        conn.close()
        server.close()
        return

    if not fname.endswith(".txt"):
        print(f"Arquivo '{fname}' não permitido. Apenas arquivos .txt são aceitos.")
        conn.close()
        server.close()
        return

    raw = conn.recv(8)
    pay_len = int.from_bytes(raw, 'big')
    data = recvall(conn, pay_len)

    iv2 = data[:16]
    encrypted2 = data[16:-64]
    hash_recv = data[-64:].decode()

    cipher2 = AES.new(aes_key, AES.MODE_CBC, iv2)
    decrypted = unpad(cipher2.decrypt(encrypted2), AES.block_size)
    hash_check = hashlib.sha256(decrypted).hexdigest()

    if hash_check != hash_recv:
        print("Hash incorreto. Arquivo corrompido.")
        conn.close()
        server.close()
        return

    if not eh_arquivo_texto(decrypted):
        print("O conteúdo do arquivo recebido não parece ser texto válido.")
        conn.close()
        server.close()
        return

    os.makedirs("arquivos_recebidos", exist_ok=True)
    save_path = os.path.join("arquivos_recebidos", fname)
    with open(save_path, "wb") as f:
        f.write(decrypted)
    print(f"Arquivo '{fname}' recebido do cliente e salvo com sucesso.")

    conn.close()
    server.close()

if __name__ == "__main__":
    file_path = 'arquivo_inicial.txt'
    criptografar_e_enviar(file_path)