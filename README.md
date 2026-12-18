# Transferência segura de arquivos — Diffie-Hellman + AES-CBC + SHA-256

> 🇬🇧 [English summary below](#english-summary)

Cliente e servidor em **Python com sockets TCP** que trocam arquivos de forma cifrada e com verificação de integridade. As duas pontas combinam uma chave secreta com **Diffie-Hellman** (a chave nunca passa pela rede), cifram os dados com **AES-128 em modo CBC** e conferem cada arquivo com **SHA-256**. Para testar entre redes diferentes, o servidor pode ser exposto por um túnel TCP do **ngrok**.

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![PyCryptodome](https://img.shields.io/badge/PyCryptodome-AES-informational)
![TCP sockets](https://img.shields.io/badge/sockets-TCP-lightgrey)
![ngrok](https://img.shields.io/badge/ngrok-túnel_TCP-1F1E37?logo=ngrok&logoColor=white)

---

## Protocolo

```mermaid
sequenceDiagram
    participant S as Servidor
    participant C as Cliente
    S->>C: nome do arquivo
    S->>C: parâmetros DH (p, g, chave pública do servidor)
    C->>S: chave pública do cliente
    Note over S,C: as duas pontas calculam o mesmo segredo<br/>chave AES = SHA-256(segredo)[:16]
    S->>C: IV + arquivo cifrado (AES-CBC) + hash SHA-256 do original
    Note over C: decifra, recalcula o hash e só salva se bater
    C->>S: arquivo de confirmação, cifrado do mesmo jeito
    Note over S: valida nome, extensão, hash e conteúdo antes de salvar
```

- **Mensagens com tamanho prefixado** (4 ou 8 bytes) e a função `recvall`, que garante que o payload inteiro chegue antes de processar, mesmo que o TCP entregue os dados em pedaços.
- **IV aleatório** a cada envio.
- **Defesas no servidor** ao receber o arquivo de volta: bloqueia *path traversal* (`..`, `/`, `\`), aceita só `.txt`, recusa conteúdo que não é texto e descarta arquivos cujo hash não confere.

## Testes realizados

| Chave correta: arquivo recebido e confirmação devolvida | Chave errada: o padding falha e nada é salvo |
| --- | --- |
| ![Sucesso](docs/img/cliente-sucesso.jpg) | ![Chave errada](docs/img/cliente-chave-errada.jpg) |

Com o conteúdo adulterado, o hash não confere e o arquivo é descartado:

![Hash incorreto](docs/img/cliente-hash-falha.jpg)

## Como rodar

```bash
pip install -r requirements.txt

# Terminal 1 — servidor (na mesma máquina ou na rede local)
python servidor.py

# Terminal 2 — cliente
python cliente.py
```

Para testar entre redes diferentes, defina `NGROK_AUTHTOKEN` antes de iniciar o servidor. Ele mostra um endereço como `tcp://8.tcp.ngrok.io:20505`, e o cliente se conecta com `SERVER_HOST=8.tcp.ngrok.io SERVER_PORT=20505 python cliente.py`.

## Limitações conhecidas

O trabalho é didático e mostra o funcionamento de cada peça. Para uso real, eu mudaria:

- **Parâmetros do Diffie-Hellman:** `p = 7919` e as chaves privadas fixas servem para demonstração. O correto é usar grupos padronizados de 2048 bits ou ECDH (X25519), com chaves geradas a cada sessão.
- **Autenticação:** sem certificados ou assinaturas, um atacante no meio do caminho poderia se passar pelo servidor.
- **Integridade:** um hash simples do arquivo detecta corrupção, mas não substitui um MAC. AES-GCM, ou um HMAC sobre o texto cifrado, protegeria também contra adulteração intencional.

Na prática, a recomendação é usar TLS, que resolve tudo isso de uma vez.

## Autores

- **Bruno Correa Borges Silva** — [@BrunoCorrea39](https://github.com/BrunoCorrea39)
- **Thomaz Maldonado Bonfim**

Disciplina de Segurança e Auditoria de Sistemas, Engenharia de Computação, UTFPR Apucarana (2026/1).

---

## English summary

A Python TCP client/server that exchanges files securely: **Diffie-Hellman** key agreement (the secret never travels), key derivation with **SHA-256**, encryption with **AES-128-CBC** and a random IV, and **SHA-256** integrity checks. Messages are length-prefixed with a `recvall` loop, and the server rejects path traversal, non-`.txt` names, non-text content and hash mismatches. An optional **ngrok** TCP tunnel allows tests across networks. The README lists what a production version would change: standard 2048-bit DH or X25519, authentication, AEAD (AES-GCM) or HMAC, or simply TLS.
