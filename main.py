import argparse
import random
import socket
import time
import errno
import struct
import os
import sys
import ipaddress
import concurrent.futures
from selectors import DefaultSelector, EVENT_READ

from scapy.all import IP, TCP, ICMP, sr1, send
from scapy.all import conf
from scapy.layers.inet import IP, TCP, ICMP

# Отключаем отладочный вывод Scapy
conf.verb = 0

SYN_ACK = 0x12
RST_FLAG = 0x04
MASK32 = 0xFFFFFFFF
MSS = 1460

def make_dns_query():
    transaction_id = random.getrandbits(16)
    header = struct.pack(
        "!HHHHHH",
        transaction_id,
        0x0100,  # обычный запрос
        1,       # один вопрос
        0, 0, 0)
    question = (b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1))
    return transaction_id, header + question


def is_dns_response(data, transaction_id):
    if len(data) < 12:
        return False
    response_id, flags = struct.unpack("!HH", data[:4])
    return response_id == transaction_id and bool(flags & 0x8000)


def recv_exact(sock, size):
    result = bytearray()
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        if not chunk:
            return None
        result.extend(chunk)
    return bytes(result)


def guess_tcp_protocol(ip, port, timeout): #распознает HTTP DNS ECHO поверх TCP
    # HTTP
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            request = (
                f"GET / HTTP/1.0\r\n"
                f"Host: {ip}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            sock.sendall(request)
            if sock.recv(1024).startswith(b"HTTP/"):
                return "HTTP"
    except OSError:
        pass

    # DNS
    transaction_id, query = make_dns_query()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(struct.pack("!H", len(query)) + query)
            size_data = recv_exact(sock, 2)
            if size_data:
                response_size = struct.unpack("!H", size_data)[0]
                if response_size >= 12:
                    response = recv_exact(sock, response_size)
                    if response and is_dns_response(response, transaction_id):
                        return "DNS"
    except OSError:
        pass

    #Echo
    token = b"portscan-echo-" + os.urandom(16)
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(token)
            if recv_exact(sock, len(token)) == token:
                return "ECHO"
    except OSError:
        pass
    return None


def scan_TCP(ip, ports, timeout=2.0, window=100, do_guess=False):
    source_port = random.randint(40000, 60000)
    sock = conf.L3socket()
    sel = DefaultSelector()
    sel.register(sock.fileno(), EVENT_READ)

    pending = {}
    results = {}

    def del_old_port(now):
        while pending:
            port = next(iter(pending))
            send_time, _ = pending[port]
            if now - send_time < timeout:
                break
            del pending[port]
            if port not in results:
                results[port] = ("фильтрация", timeout * 1000, None, None)


    def handle_packet(packet):
        ip_layer = packet.getlayer(IP)
        tcp_layer = packet.getlayer(TCP)

        if packet.haslayer(ICMP):
            icmp_ip = packet.getlayer(IP)
            if icmp_ip and icmp_ip.src == ip:
                pass

        if not ip_layer or not tcp_layer:
            return

        if ip_layer.src != ip or tcp_layer.dport != source_port:
            return

        port = tcp_layer.sport
        if port not in pending:
            return

        send_time, seq = pending[port]

        if tcp_layer.ack != ((seq + 1) & MASK32):
            return

        flags = int(tcp_layer.flags)
        d_t_ms = (time.monotonic() - send_time) * 1000

        if (flags & SYN_ACK) == SYN_ACK:
            error_rst = None
            try:
                rst_packet = IP(dst=ip) / TCP(
                    sport=source_port, dport=port, flags="R", seq=tcp_layer.ack
                )
                sock.send(rst_packet)
            except Exception as e:
                error_rst = f"open, но не удалось отправить RST: {e}"

            app_proto = guess_tcp_protocol(ip, port, timeout) if do_guess else None

            results[port] = ("open", d_t_ms, app_proto, error_rst)
            del pending[port]

        elif flags & RST_FLAG:
            results[port] = ("closed", d_t_ms, None, None)
            del pending[port]

    def poll():
        now = time.monotonic()
        del_old_port(now)
        if not pending:
            return

        oldest_time = next(iter(pending.values()))[0]
        wait_time = max(0.0, oldest_time + timeout - now)

        if sel.select(wait_time):
            try:
                packet = sock.recv()
                if packet is not None:
                    handle_packet(packet)
            except Exception:
                pass

        del_old_port(time.monotonic())

    try:
        for port in ports:
            while len(pending) >= window:
                poll()

            seq = random.getrandbits(32)
            now = time.monotonic()
            pending[port] = (now, seq)

            syn_packet = IP(dst=ip) / TCP(
                sport=source_port,
                dport=port,
                flags="S",
                seq=seq,
                options=[("MSS", MSS)],
            )

            try:
                sock.send(syn_packet)
            except Exception as e:
                del pending[port]
                results[port] = ("error", None, None, str(e))
                continue

        while pending:
            poll()

    finally:
        sel.close()
        sock.close()

    return results


def error_UDP(e):
    if (
        isinstance(e, ConnectionRefusedError)
        or e.errno in (errno.ECONNREFUSED, errno.ECONNRESET)
        or getattr(e, "winerror", None) == 10054
    ):
        return "closed", None
    return "error", str(e)


def scan_UDP(ip, ports, timeout=2.0, window=100, do_guess=False):
    sel = DefaultSelector()
    pending = {}
    results = {}

    def close_socket(port, status="unknown", protocol=None, error=None):
        if port in pending:
            s, _, _ = pending.pop(port)
            try:
                sel.unregister(s)
            except Exception:
                pass
            s.close()
            if port not in results:
                results[port] = (status, None, protocol, error)

    def del_old_port(now):
        while pending:
            port = next(iter(pending))
            if now - pending[port][1] < timeout:
                break
            close_socket(port, status="unknown")

    def poll():
        now = time.monotonic()
        del_old_port(now)
        if not pending:
            return

        oldest = next(iter(pending.values()))[1]
        wait_time = max(0.0, oldest + timeout - now)

        for key, _ in sel.select(wait_time):
            port = key.data
            s, _, meta = pending[port]

            try:
                data = s.recv(4096)
                protocol = None

                if do_guess and meta:
                    if meta.get("type") == "ECHO" and data == meta.get("token"):
                        protocol = "ECHO"
                    elif meta.get("type") == "DNS" and is_dns_response(data, meta.get("txid")):
                        protocol = "DNS"

                close_socket(port, status="open", protocol=protocol)

            except OSError as e:
                #обработка исключений из udp_exchange
                err_state, err_desc = error_UDP(e)
                if err_state == "closed":
                    close_socket(port, status="closed")
                else:
                    close_socket(port, status="error", error=err_desc)

        del_old_port(time.monotonic())

    try:
        for port in ports:
            while len(pending) >= window:
                poll()

            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setblocking(False)

            meta = {}
            if port == 53:
                txid, payload = make_dns_query()
                meta = {"type": "DNS", "txid": txid}
            else:
                token = b"portscan-echo-" + os.urandom(16)
                payload = token
                meta = {"type": "ECHO", "token": token}

            #udp_exchange
            try:
                s.connect((ip, port))
                s.send(payload)
            except OSError as e:
                err_state, err_desc = error_UDP(e)
                s.close()
                results[port] = (err_state, None, None, err_desc)
                continue

            sel.register(s, EVENT_READ, port)
            pending[port] = (s, time.monotonic(), meta)

        while pending:
            poll()

    finally:
        for port in list(pending):
            close_socket(port, status="unknown")
        sel.close()

    return results


def parse_targets(target_specs):
    selected = set()

    for target in target_specs:
        if "/" in target:
            protocol, port_spec = target.split("/", 1)
        else:
            protocol, port_spec = target, ""

        protocol = protocol.lower()
        if protocol not in ("tcp", "udp"):
            raise ValueError(
                f"неизвестный протокол в аргументе {target!r}; "
                "ожидается tcp или udp"
            )

        if not port_spec:
            ranges = [(1, 65535)]
        else:
            ranges = []
            for part in port_spec.split(","):
                part = part.strip()
                if not part:
                    raise ValueError(f"пустой порт в аргументе {target!r}")

                bounds = part.split("-")
                if len(bounds) == 1:
                    if not bounds[0].isascii() or not bounds[0].isdigit():
                        raise ValueError(f"неверный порт: {part!r}")
                    start = end = int(bounds[0])

                elif len(bounds) == 2:
                    if (not bounds[0].isascii()
                        or not bounds[0].isdigit()
                        or not bounds[1].isascii()
                        or not bounds[1].isdigit()
                    ):
                        raise ValueError(f"неверный диапазон портов: {part!r}")

                    start, end = int(bounds[0]), int(bounds[1])
                    if start > end:
                        raise ValueError(
                            f"начало диапазона больше конца: {part!r}"
                        )

                else:
                    raise ValueError(f"неверный диапазон портов: {part!r}")

                if not (1 <= start <= 65535 and 1 <= end <= 65535):
                    raise ValueError(
                        f"порт должен быть в диапазоне 1–{65535}: {part!r}"
                    )
                ranges.append((start, end))

        for start, end in ranges:
            for port in range(start, end + 1):
                selected.add((protocol, port))
    protocol_order = {"tcp": 0, "udp": 1}
    return sorted(selected, key=lambda item: (protocol_order[item[0]], item[1]))


def chunkify(lst, n):
    """Делит список на n приблизительно равных частей."""
    if not lst:
        return []
    n = min(n, len(lst))
    k, m = divmod(len(lst), n)
    return [lst[i * k + min(i, m):(i + 1) * k + min(i + 1, m)] for i in range(n)]


def scan(ip, protocol, ports_chunk, timeout, do_guess):
    if protocol == "tcp":
        results = scan_TCP(ip, ports_chunk, timeout=timeout, window=100, do_guess=do_guess)
    else:
        results = scan_UDP(ip, ports_chunk, timeout=timeout, window=100, do_guess=do_guess)

    fin_res = []
    for port, (state, d_t_ms, app_protocol, error) in results.items():
        fin_res.append(
            (protocol.upper(),
            port,
            state,
            d_t_ms,
            app_protocol,
            error)
        )
    return fin_res


def main():
    parser = argparse.ArgumentParser(prog="portscan")

    parser.add_argument("--timeout", type=float, default=2.0,
                        help="таймаут ожидания ответа (по умолчанию 2с)")
    parser.add_argument("-j", "--num-threads", type=int, default=1,
                        help="число потоков")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="подробный режим")
    parser.add_argument("-g", "--guess", action="store_true",
                        help="определение протокола прикладного уровня")

    parser.add_argument("ip_address", metavar="IP_ADDRESS")
    parser.add_argument("targets", nargs="*", metavar="PROTO[/PORTS]")

    args = parser.parse_args()

    if args.timeout <= 0:
        parser.error("--timeout должен быть больше нуля")
    if args.num_threads < 1:
        parser.error("--num-threads должен быть не меньше 1")
    if not args.targets:
        parser.error("укажите tcp[/PORTS] и/или udp[/PORTS]")

    try:
        target_ip = str(ipaddress.IPv4Address(args.ip_address))
        tasks = parse_targets(args.targets)
    except ValueError as exc:
        parser.error(str(exc))

    open_ports = []
    errors = set()

    tcp_ports = [port for proto, port in tasks if proto == "tcp"]
    udp_ports = [port for proto, port in tasks if proto == "udp"]
    tcp_chunks = chunkify(tcp_ports, args.num_threads)
    udp_chunks = chunkify(udp_ports, args.num_threads)

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.num_threads) as executor:
        futures = []

        for chunk in tcp_chunks:
            futures.append(
                executor.submit(scan, target_ip, "tcp", chunk, args.timeout, args.guess)
            )

        for chunk in udp_chunks:
            futures.append(
                executor.submit(scan, target_ip, "udp", chunk, args.timeout, args.guess)
            )

        for future in concurrent.futures.as_completed(futures):
            try:
                batch_results = future.result()
            except Exception as exc:
                errors.add(str(exc))
                continue

            for protocol, port, state, d_t_ms, app_protocol, error in batch_results:
                if state == "open":
                    open_ports.append((protocol, port, d_t_ms, app_protocol))
                if error:
                    errors.add(error)

    open_ports.sort(key=lambda item: (item[0] != "TCP", item[1]))

    for protocol, port, d_t_ms, app_protocol in open_ports:
        columns = [protocol, str(port)]
        if args.verbose:
            if protocol == "TCP" and d_t_ms is not None:
                columns.append(f"{d_t_ms:.2f}")
            else:
                columns.append("-")
        if args.guess:
            columns.append(app_protocol or "-")
        print(" ".join(columns))

    for error in sorted(errors):
        print(f"portscan: {error}", file=sys.stderr)


if __name__ == "__main__":
    main()