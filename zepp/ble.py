"""BLE transport for Zepp OS watches (Windows/Linux/macOS) using bleak."""
import asyncio
import logging
from bleak import BleakClient, BleakScanner
from .session import ZeppSession, AuthError, EP_BATTERY, EP_SERVICES, parse_auth_key
from .filetransfer import FileTransfer, ENDPOINT as EP_FILE_TRANSFER

log = logging.getLogger("zepp.ble")

CHAR_WRITE = "00000016-0000-3512-2118-0009af100700"   # phone -> watch
CHAR_READ = "00000017-0000-3512-2118-0009af100700"    # watch -> phone (notify) + our ACKs

# Только для file transfer v3 (данные идут отдельными характеристиками).
# Значения из Gadgetbridge: HuamiService.UUID_CHARACTERISTIC_ZEPP_OS_FILE_TRANSFER_V3_SEND / _RECEIVE.
CHAR_FT_V3_SEND = "00000023-0000-3512-2118-0009af100700"
CHAR_FT_V3_RECV = "00000024-0000-3512-2118-0009af100700"


async def scan(seconds: float = 8.0):
    return await BleakScanner.discover(timeout=seconds)


class ZeppBle:
    def __init__(self, address: str, auth_key_text: str):
        self.address = address
        self.client = BleakClient(address)
        self.loop = asyncio.get_event_loop()
        self.session = ZeppSession(parse_auth_key(auth_key_text), self._chunk, self._ack)
        self._auth = self.loop.create_future()
        self.session.on_auth_done = lambda err: self._auth.set_exception(err) if err else self._auth.set_result(True)
        self._svc = self.loop.create_future()
        self._tx = asyncio.Queue()
        self._ft = None
        self._v3_ready = False
        self._upload_fut = None

    # ZeppSession callbacks are sync -> push to queue, pump writes in a task
    def _chunk(self, c): self._tx.put_nowait((CHAR_WRITE, c))
    def _ack(self, c): self._tx.put_nowait((CHAR_READ, c))

    def _use_write_response(self, uuid) -> bool:
        if uuid in (CHAR_WRITE, CHAR_READ):
            return False
        try:                                            # для v3-характеристики смотрим, что она умеет
            props = self.client.services.get_characteristic(uuid).properties
            return "write-without-response" not in props
        except Exception:
            return False

    async def _pump(self):
        try:
            while True:
                uuid, data = await self._tx.get()
                await self.client.write_gatt_char(uuid, data, response=self._use_write_response(uuid))
        except asyncio.CancelledError:
            raise
        except Exception as e:                          # не даём упасть молча: будим тех, кто ждёт
            log.error("ошибка записи в BLE: %r", e)
            for fut in (self._auth, self._upload_fut):
                if fut is not None and not fut.done():
                    fut.set_exception(e)

    async def connect(self, timeout: float = 20.0):
        await self.client.connect()
        try:
            self.session.set_mtu(self.client.mtu_size)
        except Exception:
            pass
        self._pump_task = asyncio.create_task(self._pump())
        await self.client.start_notify(CHAR_READ, lambda _c, d: self.session.on_notify(bytes(d)))
        self.session.start_auth()
        await asyncio.wait_for(self._auth, timeout)            # raises AuthError on wrong key

    async def battery(self):
        fut = self.loop.create_future()
        self.session.handlers[EP_BATTERY] = lambda p: fut.done() or fut.set_result(self.session.parse_battery(p))
        self.session.request_services()
        await asyncio.sleep(1.0)
        self.session.request_battery()
        return await asyncio.wait_for(fut, 10)

    # ------------------------------------------------------------ file transfer
    def _mtu(self) -> int:
        try:
            return int(self.client.mtu_size)
        except Exception:
            return 23

    async def _wait_services(self, timeout: float = 10.0):
        if self.session.services:
            return
        fut = self.loop.create_future()

        def handler(p):
            if p and p[0] == 0x04 and not fut.done():
                fut.set_result(True)

        self.session.handlers[EP_SERVICES] = handler
        self.session.request_services()
        await asyncio.wait_for(fut, timeout)

    async def _ensure_file_transfer(self, enable_v3: bool = True, timeout: float = 10.0) -> FileTransfer:
        await self._wait_services()
        if EP_FILE_TRANSFER not in self.session.services:
            raise RuntimeError("Часы не сообщили сервис передачи файлов (endpoint 0x000D)")

        if self._ft is None:
            self._ft = FileTransfer(
                send_endpoint=lambda payload: self.session.call(EP_FILE_TRANSFER, payload),
                write_v3=lambda data: self._tx.put_nowait((CHAR_FT_V3_SEND, data)),
                get_mtu=self._mtu,
            )
            self.session.handlers[EP_FILE_TRANSFER] = self._ft.on_payload

        if self._ft.version is None:
            fut = self.loop.create_future()
            self._ft.on_capabilities = lambda: fut.done() or fut.set_result(True)
            self._ft.request_capabilities()
            await asyncio.wait_for(fut, timeout)

        if self._ft.version >= 3 and enable_v3 and not self._v3_ready:
            if not CHAR_FT_V3_SEND or not CHAR_FT_V3_RECV:
                raise RuntimeError(
                    "Часы используют file transfer v3, а UUID его характеристик в zepp/ble.py "
                    "(CHAR_FT_V3_SEND / CHAR_FT_V3_RECV) ещё не заполнены")
            await self.client.start_notify(CHAR_FT_V3_SEND, lambda _c, d: self._ft.on_v3_notify(bytes(d)))
            try:                                        # скачивание с часов нам не нужно, поэтому не критично
                await self.client.start_notify(CHAR_FT_V3_RECV, lambda _c, d: None)
            except Exception as e:
                log.warning("не удалось включить уведомления FILE_TRANSFER_V3_RECEIVE: %r", e)
            self._v3_ready = True
        return self._ft

    async def file_transfer_info(self) -> dict:
        ft = await self._ensure_file_transfer(enable_v3=False)
        return {"version": ft.version, "chunk_size": ft.chunk_size,
                "compressed_chunk_size": ft.compressed_chunk_size, "services": list(ft.services)}

    async def upload_file(self, url: str, filename: str, data: bytes, on_progress=None, timeout: float = 120.0):
        ft = await self._ensure_file_transfer()
        fut = self.loop.create_future()
        self._upload_fut = fut

        def done(ok, reason):
            if not fut.done():
                fut.set_result((ok, reason))

        ft.upload(url, filename, data, on_progress, done)
        ok, reason = await asyncio.wait_for(fut, timeout)
        if not ok:
            raise RuntimeError(f"Загрузка не удалась: {reason}")

    async def close(self):
        task = getattr(self, "_pump_task", None)
        if task:
            task.cancel()
        await self.client.disconnect()
