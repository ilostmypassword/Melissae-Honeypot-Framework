#!/usr/bin/env python3
import asyncio
import os
import logging
import math
import pwd
import random
import secrets
import signal
import struct
import sys
import time
from collections import Counter
from typing import Dict, List, NamedTuple, Optional, Tuple

LOG_FILE = os.environ.get('MODBUS_LOG_FILE', '/host-logs/modbus/modbus.log')

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s | %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S',
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class Model(NamedTuple):
    vendor: str
    code: str
    versions: Tuple[str, ...]
    # What the device adds to these three when it is asked for more: most add nothing
    url: str = ""
    product: str = ""
    sizes: Tuple[int, ...] = (512, 1024, 2048, 4096)


SCHNEIDER = "Schneider Electric"
# The controllers and meters that a scan of port 502 commonly finds
MODELS = {
    "m340": Model(SCHNEIDER, "BMX P34 2020", ("v2.10", "v2.20", "v2.40", "v2.50", "v2.60", "v2.70", "v2.80", "v2.90", "v3.01", "v3.10")),
    "m340-can": Model(SCHNEIDER, "BMX P34 20302", ("v2.40", "v2.50", "v2.70", "v2.90", "v3.01")),
    "m340-noe": Model(SCHNEIDER, "BMX NOE 0100", ("V2.30", "V2.60", "V2.80", "V2.90", "V3.10")),
    "m580": Model(SCHNEIDER, "BME P58 2040", ("v2.10", "v2.50", "v2.80", "v3.10", "v3.20"), sizes=(1024, 2048, 4096, 8192)),
    "premium": Model(SCHNEIDER, "TSXETY4103", ("V4.0", "V5.0", "V5.5", "V5.7")),
    "quantum": Model(SCHNEIDER, "140 NOE 771 01", ("V4.60", "V5.00", "V6.00", "V6.10")),
    "m221-16": Model(SCHNEIDER, "TM221CE16R", ("V1.3.3.4", "V1.5.1.0", "V1.6.0.1", "V1.6.2.0", "V1.10.2.2")),
    "m221-24": Model(SCHNEIDER, "TM221CE24R", ("V1.5.0.0", "V1.6.0.1", "V1.6.1.0", "V1.7.1.0", "V1.10.2.2")),
    "m221-40": Model(SCHNEIDER, "TM221CE40R", ("V1.4.0.0", "V1.5.1.0", "V1.6.0.1", "V1.6.2.0", "V1.11.0.1")),
    "m241": Model(SCHNEIDER, "TM241CE24R", ("V4.0.6.41", "V5.0.8.4", "V5.1.9.14"), sizes=(1024, 2048, 4096, 8192)),
    "meter-710": Model(SCHNEIDER, "PM710", ("v02.020", "v03.050", "v03.110"), sizes=(4096, 8192)),
    "meter-5560": Model(SCHNEIDER, "METSEPM5560", ("01.05.05", "02.03.01", "02.07.00", "10.06.03"), "http://www.schneider-electric.com",
                        "PowerLogic PM5560", (8192, 16384)),
    # Its own server has no identification request: it says that it does not know the function
    "siemens": Model("Siemens AG", "", ()),
}


# One table of values as a running installation has them: many unused, some set
# once, and measures that move slowly around a value
class Table:
    def __init__(self, rng: random.Random, size: int, moving: float, highest: int):
        self.values = [0] * size
        self.moves: Dict[int, Tuple[float, float, float]] = {}
        first = 0
        while first < size:
            length = rng.randint(4, 40)
            kind = rng.random()
            for i in range(first, min(first + length, size)):
                if kind < 0.35:
                    self.values[i] = rng.choice((0, 1, 5, 10, 50, 60, 100, 250, 500, 1000, 1500, rng.randint(0, highest)))
                elif kind < 0.35 + moving:
                    base = rng.uniform(20, highest)
                    self.values[i] = int(base)
                    self.moves[i] = (base * rng.uniform(0.002, 0.04), rng.uniform(300, 7000), rng.uniform(0, 6.3))
            first += length + rng.choice((0, 0, rng.randint(5, 90)))

    def __len__(self) -> int:
        return len(self.values)

    def read(self, start: int, quantity: int) -> List[int]:
        now, out = time.time(), []
        for i in range(start, start + quantity):
            value = self.values[i]
            if i in self.moves:
                height, period, shift = self.moves[i]
                value += round(height * math.sin(now / period + shift) + random.uniform(-0.15, 0.15) * height)
            out.append(max(0, min(value, 0xFFFF)))
        return out

    def write(self, start: int, values: List[int]) -> None:
        for i, value in enumerate(values, start):
            self.values[i] = value
            self.moves.pop(i, None)


class ModbusHoneypot:
    # The same device after a restart: a controller does not change its model or version
    def __init__(self, device_profile: Optional[str] = None, seed: str = ""):
        rng = random.Random(f"modbus|{seed or secrets.token_hex(16)}")
        name = rng.choice(sorted(MODELS))
        self.name = device_profile if device_profile in MODELS else name
        self.model = MODELS[self.name]
        self.version = rng.choice(self.model.versions) if self.model.versions else ""
        highest = rng.choice((400, 1000, 4000, 10000, 27648))
        sizes = [rng.choice(self.model.sizes) for _ in range(4)]
        self.holding, self.inputs = Table(rng, sizes[0], 0.2, highest), Table(rng, sizes[1], 0.45, highest)
        self.coils = [int(rng.random() < 0.3) if rng.random() < 0.4 else 0 for _ in range(sizes[2])]
        self.discrete = [int(rng.random() < 0.4) if rng.random() < 0.5 else 0 for _ in range(sizes[3])]
        logger.info(f"Device: {self.model.vendor} {self.model.code} {self.version}".rstrip())


class ConnectionLogger:
    def log_connection(self, client_ip: str, action: str):
        logger.info(f"{client_ip} | {action}")

connection_logger = ConnectionLogger()

MBAP_HEADER_LEN = 7
MAX_PDU_LEN = 253
MAX_READ_BITS = 2000
MAX_READ_REGISTERS = 125
MAX_WRITE_COILS = 1968
MAX_WRITE_REGISTERS = 123
IDLE_TIMEOUT = 120
MAX_CONNECTIONS = 512
MAX_CONNECTIONS_PER_IP = 32

ILLEGAL_FUNCTION = 0x01
ILLEGAL_DATA_ADDRESS = 0x02
ILLEGAL_DATA_VALUE = 0x03

FUNCTION_NAMES = {
    1: "Read Coils",
    2: "Read Discrete Inputs",
    3: "Read Holding Registers",
    4: "Read Input Registers",
    5: "Write Single Coil",
    6: "Write Single Register",
    15: "Write Multiple Coils",
    16: "Write Multiple Registers",
    43: "Read Device Identification",
}
READ_FUNCTIONS = {1, 2, 3, 4, 43}
WRITE_FUNCTIONS = {5, 6, 15, 16}


class ModbusError(Exception):
    def __init__(self, code: int):
        super().__init__(code)
        self.code = code


def _pack_bits(bits) -> bytes:
    out = bytearray((len(bits) + 7) // 8)
    for i, bit in enumerate(bits):
        if bit:
            out[i // 8] |= 1 << (i % 8)
    return bytes(out)


class ModbusDevice:
    def __init__(self, honeypot: ModbusHoneypot):
        self.model, self.version = honeypot.model, honeypot.version
        self.coils, self.discrete_inputs = honeypot.coils, honeypot.discrete
        self.holding, self.input_regs = honeypot.holding, honeypot.inputs

    @staticmethod
    def _range(table, start: int, qty: int, max_qty: int):
        if not 1 <= qty <= max_qty:
            raise ModbusError(ILLEGAL_DATA_VALUE)
        if start + qty > len(table):
            raise ModbusError(ILLEGAL_DATA_ADDRESS)

    def handle(self, fc: int, data: bytes) -> bytes:
        if fc in (1, 2):
            if len(data) != 4:
                raise ModbusError(ILLEGAL_DATA_VALUE)
            start, qty = struct.unpack('>HH', data)
            table = self.coils if fc == 1 else self.discrete_inputs
            self._range(table, start, qty, MAX_READ_BITS)
            payload = _pack_bits(table[start:start + qty])
            return bytes([len(payload)]) + payload

        if fc in (3, 4):
            if len(data) != 4:
                raise ModbusError(ILLEGAL_DATA_VALUE)
            start, qty = struct.unpack('>HH', data)
            table = self.holding if fc == 3 else self.input_regs
            self._range(table, start, qty, MAX_READ_REGISTERS)
            values = table.read(start, qty)
            return bytes([qty * 2]) + struct.pack(f'>{qty}H', *values)

        if fc == 5:
            if len(data) != 4:
                raise ModbusError(ILLEGAL_DATA_VALUE)
            addr, value = struct.unpack('>HH', data)
            if value not in (0x0000, 0xFF00):
                raise ModbusError(ILLEGAL_DATA_VALUE)
            self._range(self.coils, addr, 1, 1)
            self.coils[addr] = 1 if value == 0xFF00 else 0
            return data

        if fc == 6:
            if len(data) != 4:
                raise ModbusError(ILLEGAL_DATA_VALUE)
            addr, value = struct.unpack('>HH', data)
            self._range(self.holding, addr, 1, 1)
            self.holding.write(addr, [value])
            return data

        if fc == 15:
            if len(data) < 5:
                raise ModbusError(ILLEGAL_DATA_VALUE)
            start, qty, count = struct.unpack('>HHB', data[:5])
            if count != (qty + 7) // 8 or len(data) != 5 + count:
                raise ModbusError(ILLEGAL_DATA_VALUE)
            self._range(self.coils, start, qty, MAX_WRITE_COILS)
            raw = data[5:]
            for i in range(qty):
                self.coils[start + i] = (raw[i // 8] >> (i % 8)) & 1
            return data[:4]

        if fc == 16:
            if len(data) < 5:
                raise ModbusError(ILLEGAL_DATA_VALUE)
            start, qty, count = struct.unpack('>HHB', data[:5])
            if count != qty * 2 or len(data) != 5 + count:
                raise ModbusError(ILLEGAL_DATA_VALUE)
            self._range(self.holding, start, qty, MAX_WRITE_REGISTERS)
            self.holding.write(start, list(struct.unpack(f'>{qty}H', data[5:])))
            return data[:4]

        if fc == 43:
            return self._device_identification(data)

        raise ModbusError(ILLEGAL_FUNCTION)

    def _device_objects(self):
        objects = [self.model.vendor, self.model.code, self.version]
        return objects + [self.model.url, self.model.product] if self.model.product else objects

    def _device_identification(self, data: bytes) -> bytes:
        if not data or data[0] != 0x0E or not self.version:
            raise ModbusError(ILLEGAL_FUNCTION)
        if len(data) != 3:
            raise ModbusError(ILLEGAL_DATA_VALUE)
        code, obj_id = data[1], data[2]
        objects = self._device_objects()
        if code == 4:
            if obj_id >= len(objects):
                raise ModbusError(ILLEGAL_DATA_ADDRESS)
            ids = [obj_id]
        elif code in (1, 2, 3):
            last = 3 if code == 1 else len(objects)
            first = obj_id if obj_id < last else 0
            ids = list(range(first, last))
        else:
            raise ModbusError(ILLEGAL_DATA_VALUE)
        body = bytearray()
        for i in ids:
            value = objects[i].encode('ascii', 'replace')[:64]
            body += bytes([i, len(value)]) + value
        conformity = 0x82 if len(objects) > 3 else 0x81
        return bytes([0x0E, code, conformity, 0x00, 0x00, len(ids)]) + bytes(body)


class ModbusTCPServer:
    def __init__(self, honeypot: ModbusHoneypot):
        self.honeypot = honeypot
        self.device = ModbusDevice(honeypot)
        self.connections = Counter()

    def process_frame(self, client_ip: str, frame: bytes) -> bytes:
        tid, _pid, _length, unit = struct.unpack('>HHHB', frame[:MBAP_HEADER_LEN])
        pdu = frame[MBAP_HEADER_LEN:]
        fc = pdu[0]
        name = FUNCTION_NAMES.get(fc, f"Function {fc}")

        if fc in READ_FUNCTIONS:
            connection_logger.log_connection(client_ip, f"Read request - {name}")
        elif fc in WRITE_FUNCTIONS:
            connection_logger.log_connection(client_ip, f"Write request - {name}")
        else:
            connection_logger.log_connection(client_ip, f"Unknown request - Function {fc}")

        try:
            resp_pdu = bytes([fc]) + self.device.handle(fc, pdu[1:])
        except ModbusError as e:
            resp_pdu = bytes([(fc | 0x80) & 0xFF, e.code])
        return struct.pack('>HHHB', tid, 0, len(resp_pdu) + 1, unit) + resp_pdu

    async def handle_client(self, reader, writer):
        addr = writer.get_extra_info('peername')
        client_ip = addr[0] if addr else "unknown"

        if self.connections.total() >= MAX_CONNECTIONS or self.connections[client_ip] >= MAX_CONNECTIONS_PER_IP:
            connection_logger.log_connection(client_ip, "Connection refused - Too many connections")
            writer.close()
            return
        self.connections[client_ip] += 1
        connection_logger.log_connection(client_ip, "Connection established")

        buffer = b''
        try:
            while True:
                data = await asyncio.wait_for(reader.read(4096), timeout=IDLE_TIMEOUT)
                if not data:
                    break
                buffer += data
                while len(buffer) >= MBAP_HEADER_LEN:
                    _tid, pid, length = struct.unpack('>HHH', buffer[:6])
                    if pid != 0 or not 2 <= length <= MAX_PDU_LEN + 1:
                        connection_logger.log_connection(client_ip, "Unknown request - Malformed frame")
                        return
                    frame_len = 6 + length
                    if len(buffer) < frame_len:
                        break
                    frame, buffer = buffer[:frame_len], buffer[frame_len:]
                    writer.write(self.process_frame(client_ip, frame))
                await writer.drain()

        except asyncio.TimeoutError:
            pass
        except (ConnectionError, OSError) as e:
            connection_logger.log_connection(client_ip, f"Connection error: {e.__class__.__name__}")
        finally:
            self.connections[client_ip] -= 1
            if not self.connections[client_ip]:
                del self.connections[client_ip]
            connection_logger.log_connection(client_ip, "Connection closed")
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass

async def run_server(honeypot: ModbusHoneypot):
    server_instance = ModbusTCPServer(honeypot)
    
    server = await asyncio.start_server(
        server_instance.handle_client,
        '0.0.0.0',
        502
    )
    
    logger.info("Modbus server started on port 502")
    
    async with server:
        await server.serve_forever()

# The folder of the log belongs to the account that installed the sensor, whose number is
# not known here: the log is opened as root, before this
def drop_privileges(account):
    os.setgroups([])
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)


if __name__ == "__main__":
    # As PID 1 of the container, Python ignores SIGTERM unless it is handled
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    if os.getuid() == 0:
        drop_privileges(pwd.getpwnam("modbus"))

    honeypot = ModbusHoneypot(sys.argv[1] if len(sys.argv) > 1 else None, os.environ.pop("DECOY_SEED", ""))
    
    try:
        asyncio.run(run_server(honeypot))
    except KeyboardInterrupt:
        logger.info("Server stopped by user")
    except Exception as e:
        logger.error(f"Server error: {e}")

