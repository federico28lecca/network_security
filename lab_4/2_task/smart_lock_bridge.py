"""
Bridge TCP per il challenge "Smart lock".

Ascolta sulla porta indicata e dialoga con il checker usando il protocollo
testuale "BLE over TCP" descritto nella traccia:

    NOTIFY 0x<handle challenge> <challenge, 8 cifre hex>
    WRITE  0x<handle comando>   <frame, 22 cifre hex>
    NOTIFY 0x<handle status>    <status frame>

Ogni frame di 11 byte (opcode, counter a 2 byte little endian, challenge
a 4 byte, CRC-32 a 4 byte little endian) viene offuscato con uno XOR
contro un keystream fisso ricavato dall'analisi della cattura.
"""

from __future__ import annotations

import socket
import sys
import threading
import zlib

XOR_KEYSTREAM: bytes = bytes.fromhex("4ccbca85f9fb61353ac1a5")
WRITE_HANDLE: int = 0x0037

HIGHEST_COUNTER_SEEN: int = 37    # valore massimo osservato nella cattura
READ_TIMEOUT_SECONDS: float = 3.0  # attesa massima per la NOTIFY di stato

# stato condiviso tra le connessioni, protetto da lock
_sync_lock = threading.Lock()
_running_counter = HIGHEST_COUNTER_SEEN
_active_opcode = 0x01  # si alterna automaticamente se il lock rifiuta il frame


def reserve_next_counter() -> int:
    """Restituisce un valore di counter non ancora usato, incrementando quello globale."""
    global _running_counter
    with _sync_lock:
        _running_counter += 1
        return _running_counter


def get_active_opcode() -> int:
    """Restituisce l'opcode correntemente in uso per i frame di comando."""
    with _sync_lock:
        return _active_opcode


def toggle_opcode() -> None:
    """Alterna l'opcode tra 0x01 e 0x02, da usare al prossimo tentativo."""
    global _active_opcode
    with _sync_lock:
        _active_opcode = 0x02 if _active_opcode == 0x01 else 0x01
        print(f"    [!] nessuna risposta valida: provo opcode {_active_opcode:#04x} alla prossima connessione")


def encode_command_frame(opcode: int, counter: int, challenge: bytes) -> bytes:
    """
    Costruisce il frame di comando da 11 byte e lo cifra con XOR.

    :param opcode: codice operazione (1 byte)
    :param counter: valore di counter, codificato little endian su 2 byte
    :param challenge: challenge di 4 byte ricevuta dal lock
    :return: frame cifrato di 11 byte pronto per il WRITE
    """
    assert len(challenge) == 4
    payload = bytes([opcode]) + counter.to_bytes(2, "little") + challenge
    checksum = zlib.crc32(payload) & 0xFFFFFFFF
    full_payload = payload + checksum.to_bytes(4, "little")
    return bytes(b ^ k for b, k in zip(full_payload, XOR_KEYSTREAM))


def decode_status_frame(cipher: bytes) -> dict[str, int | str | bool]:
    """
    Decifra un frame di stato ricevuto dal lock e ne verifica il CRC.

    :param cipher: frame cifrato di 11 byte
    :return: dizionario con opcode, counter, challenge (hex) e flag crc_ok
    """
    plain = bytes(c ^ k for c, k in zip(cipher, XOR_KEYSTREAM))
    opcode, counter_bytes, challenge, crc_bytes = plain[0], plain[1:3], plain[3:7], plain[7:11]
    counter_value = int.from_bytes(counter_bytes, "little")
    crc_ok = (zlib.crc32(plain[:7]) & 0xFFFFFFFF) == int.from_bytes(crc_bytes, "little")
    return {
        "opcode": opcode,
        "counter": counter_value,
        "challenge": challenge.hex(),
        "crc_ok": crc_ok,
    }


def parse_protocol_line(line: str) -> tuple[str, int, bytes]:
    """
    Interpreta una riga del protocollo testuale (NOTIFY/WRITE).

    :param line: riga ricevuta, es. "NOTIFY 0x0012 aabbccdd"
    :return: tupla (comando, handle, dati come bytes)
    """
    fields = line.strip().split()
    command = fields[0]
    handle = int(fields[1], 16)
    payload = bytes.fromhex(fields[2]) if len(fields) > 2 else b""
    return command, handle, payload


def serve_client(connection: socket.socket, address: tuple) -> None:
    """
    Gestisce una singola connessione del checker: riceve la challenge,
    invia il frame di comando e valuta l'eventuale risposta di stato.

    :param connection: socket della connessione accettata
    :param address: indirizzo del peer
    """
    print(f"[+] connessione da {address}")
    connection.settimeout(READ_TIMEOUT_SECONDS)
    stream = connection.makefile("rw", encoding="ascii", newline="\n")
    try:
        first_line = stream.readline()
        if not first_line:
            print("    connessione chiusa subito (nessun dato)")
            return
        print("<-", first_line.strip())

        command, _handle, challenge = parse_protocol_line(first_line)
        if command != "NOTIFY" or len(challenge) != 4:
            print("    riga inattesa, chiudo")
            return

        counter = reserve_next_counter()
        opcode = get_active_opcode()
        frame = encode_command_frame(opcode, counter, challenge)

        # --- parte di scrittura: lasciata invariata come richiesto ---
        out = f"WRITE 0x{WRITE_HANDLE:04x} {frame.hex()}\n"
        print("->", out.strip(), f"(counter={counter}, opcode={opcode:#04x})")
        stream.write(out)
        stream.flush()
        # --- fine parte invariata ---

        try:
            response_line = stream.readline()
        except socket.timeout:
            response_line = ""

        if response_line:
            print("<-", response_line.strip())
            try:
                _rcmd, _rhandle, status_data = parse_protocol_line(response_line)
                status_info = decode_status_frame(status_data)
                outcome = "SUCCESS" if status_info["opcode"] == 0 and status_info["crc_ok"] else "FAIL"
                print(f"    status decodificato: {status_info}  -> {outcome}")
                if outcome != "SUCCESS":
                    toggle_opcode()
            except Exception as error:
                print("    (impossibile decodificare la risposta:", error, ")")
        else:
            print("    nessuna risposta, connessione chiusa")
            toggle_opcode()
    finally:
        stream.close()
        connection.close()


def start_server(bind_host: str = "0.0.0.0", port: int = 9101) -> None:
    """
    Avvia il server TCP in ascolto e smista ogni connessione su un thread.

    :param bind_host: indirizzo su cui fare il bind
    :param port: porta TCP su cui ascoltare
    """
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((bind_host, port))
    server_socket.listen(5)
    print(f"[*] in ascolto su {bind_host}:{port} (opcode iniziale={get_active_opcode():#04x}) ...")
    try:
        while True:
            client_socket, client_address = server_socket.accept()
            worker = threading.Thread(target=serve_client, args=(client_socket, client_address), daemon=True)
            worker.start()
    except KeyboardInterrupt:
        pass
    finally:
        server_socket.close()


if __name__ == "__main__":
    host_arg = sys.argv[1] if len(sys.argv) > 1 else "0.0.0.0"
    port_arg = int(sys.argv[2]) if len(sys.argv) > 2 else 9101
    start_server(host_arg, port_arg)
