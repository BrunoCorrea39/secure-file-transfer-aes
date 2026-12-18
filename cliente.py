# cliente.py

import socket
import hashlib
import os
import logging
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad, pad

# Configuração de logging com timestamp. Se Python ≥3.8, force=True garante reconfiguração.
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

# Endereço do servidor: use o host/porta exibidos pelo ngrok no servidor,
# ou localhost:5002 para testar na mesma máquina.
NGROK_HOST = os.getenv("SERVER_HOST", "localhost")
NGROK_PORT = int(os.getenv("SERVER_PORT", "5002"))

def main():
    # Exibe info de cwd para depuração
    logging.info(f"Client CWD: {os.getcwd()}")
    logging.info(f"Arquivos no CWD: {os.listdir(os.getcwd())}")

    client = socket.socket()
    logging.info(f"Conectando a {NGROK_HOST}:{NGROK_PORT}…")
    try:
        client.connect((NGROK_HOST, NGROK_PORT))
    except ConnectionRefusedError:
        logging.error(f"Conexão recusada ao tentar {NGROK_HOST}:{NGROK_PORT}. Verifique se o servidor está rodando e se host/porta estão corretos.")
        return
    logging.info("Conectado com sucesso!")

    # 1. Recebe nome do arquivo
    raw = recvall(client, 4)
    if not raw:
        logging.error("Falha ao receber tamanho do nome do arquivo.")
        client.close()
        return
    name_len = int.from_bytes(raw, 'big')
    filename_bytes = recvall(client, name_len)
    if not filename_bytes:
        logging.error("Falha ao receber nome do arquivo.")
        client.close()
        return
    filename = filename_bytes.decode()
    logging.info(f"Arquivo recebido: {filename}")

    # 2. Recebe parâmetros DH
    raw = recvall(client, 4)
    if not raw:
        logging.error("Falha ao receber tamanho dos parâmetros DH.")
        client.close()
        return
    param_len = int.from_bytes(raw, 'big')
    dh_data_bytes = recvall(client, param_len)
    if not dh_data_bytes:
        logging.error("Falha ao receber dados DH.")
        client.close()
        return
    dh_data = dh_data_bytes.decode()
    try:
        p, g, server_pub = map(int, dh_data.split(','))
    except Exception as e:
        logging.error(f"Erro ao parsear parâmetros DH: {e}")
        client.close()
        return
    logging.info(f"DH: p={p}, g={g}, server_pub={server_pub}")

    # 3. Gera chave compartilhada
    private_key = 789   
    public_key = pow(g, private_key, p)
    client.send(str(public_key).encode())
    shared_key = pow(server_pub, private_key, p)
    logging.info(f"Chave compartilhada no cliente: {shared_key}")

    aes_key = hashlib.sha256(str(shared_key).encode()).digest()[:16]

    # 4. Recebe payload do servidor
    raw = recvall(client, 8)
    if not raw:
        logging.error("Falha ao receber tamanho do payload criptografado.")
        client.close()
        return
    payload_len = int.from_bytes(raw, 'big')
    data = recvall(client, payload_len)
    if not data:
        logging.error("Falha ao receber payload criptografado.")
        client.close()
        return

    iv = data[:16]
    encrypted = data[16:-64]
    received_hash = data[-64:].decode()

    try:
        cipher = AES.new(aes_key, AES.MODE_CBC, iv)
        original = unpad(cipher.decrypt(encrypted), AES.block_size)
    except Exception as e:
        logging.error(f"Erro ao descriptografar payload: {e}")
        client.close()
        return

    calc_hash = hashlib.sha256(original).hexdigest()
    if calc_hash == received_hash:
        os.makedirs("arquivos_recebidos", exist_ok=True)
        output_path = os.path.join("arquivos_recebidos", filename)
        with open(output_path, "wb") as f:
            f.write(original)
        logging.info(f"Arquivo salvo em: {output_path}")
    else:
        logging.error("Hash incorreto. Arquivo corrompido.")
        client.close()
        return

    # 5. Envia um arquivo de volta para o servidor
    logging.info("Enviando arquivo de volta para o servidor...")
    file_to_send = 'confirmacao.txt'
    if not os.path.isfile(file_to_send):
        logging.error(f"Arquivo para envio não encontrado: {file_to_send}")
        client.close()
        return

    return_filename = os.path.basename(file_to_send).encode()
    return_filename_len = len(return_filename)

    with open(file_to_send, "rb") as f:
        file_data = f.read()

    try:
        cipher2 = AES.new(aes_key, AES.MODE_CBC)
        iv2 = cipher2.iv
        encrypted2 = cipher2.encrypt(pad(file_data, AES.block_size))
    except Exception as e:
        logging.error(f"Erro ao criptografar arquivo de retorno: {e}")
        client.close()
        return

    hash2 = hashlib.sha256(file_data).hexdigest().encode()
    payload2 = iv2 + encrypted2 + hash2

    try:
        client.sendall(return_filename_len.to_bytes(4, 'big'))
        client.sendall(return_filename)
        client.sendall(len(payload2).to_bytes(8, 'big'))
        client.sendall(payload2)
    except Exception as e:
        logging.error(f"Erro ao enviar payload de retorno: {e}")
        client.close()
        return

    logging.info(f"Arquivo '{return_filename.decode()}' enviado com sucesso!")
    client.close()

if __name__ == "__main__":
    main()
