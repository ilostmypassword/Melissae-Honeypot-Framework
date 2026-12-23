#!/usr/bin/env python3
import asyncio
import os
import logging
import random
import signal
import string
import struct
import sys
from collections import Counter
from typing import Dict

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

class DeviceProfile:
    def __init__(self, profile_type: str):
        self.profile_type = profile_type
        self.serial = self._generate_serial()
        self.firmware = self._generate_firmware()
        self.device_info = self._create_device_info()
        
    def _generate_serial(self) -> str:
        if self.profile_type == "siemens":
            return f"S7-{random.randint(100000, 999999)}"
        else:
            return f"M340-{random.randint(10000, 99999)}-{random.choice(string.ascii_uppercase)}"
    
    def _generate_firmware(self) -> str:
        if self.profile_type == "siemens":
            major = random.randint(3, 4)
            minor = random.randint(0, 9)
            patch = random.randint(0, 99)
            return f"V{major}.{minor}.{patch}"
        else:
            return f"V{random.randint(2, 3)}.{random.randint(10, 30)}"
    
    def _create_device_info(self) -> Dict:
        if self.profile_type == "siemens":
            return {
                "VendorName": "Siemens AG",
                "ProductCode": "S7-1200",
                "VendorUrl": "http://www.siemens.com/",
                "ProductName": "SIMATIC S7-1200",
                "ModelName": "CPU 1214C AC/DC/Rly",
                "MajorMinorRevision": self.firmware,
                "SerialNumber": self.serial,
                "DeviceName": f"PLC-{self.serial[-6:]}"
            }
        else:
            return {
                "VendorName": "Schneider Electric",
                "ProductCode": "M340",
                "VendorUrl": "http://www.schneider-electric.com/",
                "ProductName": "Modicon M340",
                "ModelName": "BMXP342020",
                "MajorMinorRevision": self.firmware,
                "SerialNumber": self.serial,
                "DeviceName": f"M340-{self.serial[-5:]}"
            }
    
    def get_registers(self) -> Dict:
        if self.profile_type == "siemens":
            return {
                'hr': [0] * 1000,
                'ir': [random.randint(0, 100) for _ in range(1000)],
                'co': [0] * 1000,
                'di': [random.randint(0, 1) for _ in range(1000)]
            }
        else:
            return {
                'hr': [0] * 2000,
                'ir': [random.randint(0, 255) for _ in range(2000)],
                'co': [0] * 2000,
                'di': [random.randint(0, 1) for _ in range(2000)]
            }

class ModbusHoneypot:
    def __init__(self, device_profile: str = "siemens"):
        self.device = DeviceProfile(device_profile)
        logger.info(f"Initialized {device_profile.upper()} device profile - Serial: {self.device.serial}, Firmware: {self.device.firmware}")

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
        self.info = honeypot.device.device_info
        regs = honeypot.device.get_registers()
        self.coils = regs['co']
        self.discrete_inputs = regs['di']
        self.holding = regs['hr']
        self.input_regs = regs['ir']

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
            values = table[start:start + qty]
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
            self.holding[addr] = value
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
            self.holding[start:start + qty] = list(struct.unpack(f'>{qty}H', data[5:]))
            return data[:4]

        if fc == 43:
            return self._device_identification(data)

        raise ModbusError(ILLEGAL_FUNCTION)

    def _device_objects(self):
        return [
            self.info['VendorName'],
            self.info['ProductCode'],
            self.info['MajorMinorRevision'],
            self.info['VendorUrl'],
            self.info['ProductName'],
            self.info['ModelName'],
            self.info['DeviceName'],
        ]

    def _device_identification(self, data: bytes) -> bytes:
        if not data or data[0] != 0x0E:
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
        return bytes([0x0E, code, 0x82, 0x00, 0x00, len(ids)]) + bytes(body)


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
    
    logger.info("Modbus honeypot server started on port 502")
    logger.info(f"Device type: {honeypot.device.profile_type.upper()}")
    logger.info(f"Serial: {honeypot.device.serial}")
    logger.info(f"Firmware: {honeypot.device.firmware}")
    
    async with server:
        await server.serve_forever()

if __name__ == "__main__":
    # As PID 1 of the container, Python ignores SIGTERM unless it is handled
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

    device_profile = sys.argv[1] if len(sys.argv) > 1 else "siemens"
    if device_profile not in ["siemens", "schneider"]:
        device_profile = "siemens"
    
    honeypot = ModbusHoneypot(device_profile)
    
    try:
        asyncio.run(run_server(honeypot))
    except KeyboardInterrupt:
        logger.info("Server stopped by user")
    except Exception as e:
        logger.error(f"Server error: {e}")

