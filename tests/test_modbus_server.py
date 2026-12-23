import asyncio
import importlib.util
import struct

import pytest

from conftest import REPO

READ_COILS = struct.pack(">HHHBBHH", 1, 0, 6, 1, 1, 0, 8)


@pytest.fixture
def modbus(tmp_path, monkeypatch):
    monkeypatch.setenv("MODBUS_LOG_FILE", str(tmp_path / "modbus.log"))
    spec = importlib.util.spec_from_file_location("modbus_server", REPO / "modules" / "modbus" / "server" / "server.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    events = []
    monkeypatch.setattr(module.connection_logger, "log_connection", lambda ip, action: events.append((ip, action)))
    module.events = events
    return module


def serve(modbus, scenario):
    async def main():
        decoy = modbus.ModbusTCPServer(modbus.ModbusHoneypot("siemens"))
        server = await asyncio.start_server(decoy.handle_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        async def connect(source):
            return await asyncio.open_connection("127.0.0.1", port, local_addr=(source, 0))

        try:
            return await asyncio.wait_for(scenario(connect), 20)
        finally:
            server.close()

    return asyncio.run(main())


async def ask(connection):
    reader, writer = connection
    try:
        writer.write(READ_COILS)
        return await asyncio.wait_for(reader.read(100), 5)
    except ConnectionError:
        return b""


def test_one_client_cannot_block_the_others(modbus):
    async def scenario(connect):
        flood = [await connect("127.0.0.1") for _ in range(300)]
        answer = await ask(await connect("127.0.0.2"))
        served = sum(bool(a) for a in await asyncio.gather(*(ask(c) for c in flood)))
        for _, writer in flood:
            writer.close()
        await asyncio.sleep(0.2)
        again = await ask(await connect("127.0.0.1"))
        return answer, served, again

    answer, served, again = serve(modbus, scenario)
    assert answer[7] == again[7] == 1
    assert served == modbus.MAX_CONNECTIONS_PER_IP
    refused = [e for e in modbus.events if e == ("127.0.0.1", "Connection refused - Too many connections")]
    assert len(refused) == 300 - modbus.MAX_CONNECTIONS_PER_IP


def test_frames_are_answered_in_pieces_or_together(modbus):
    async def scenario(connect):
        reader, writer = await connect("127.0.0.1")
        for byte in READ_COILS:
            writer.write(bytes([byte]))
            await writer.drain()
        first = await reader.readexactly(10)
        writer.write(READ_COILS * 3)
        return first, await reader.readexactly(30)

    first, three = serve(modbus, scenario)
    assert three == first * 3
