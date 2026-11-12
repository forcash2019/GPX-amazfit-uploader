"""
python demo.py scan
python demo.py battery <MAC/UUID> <0xAUTHKEY>
python demo.py ftinfo <MAC/UUID> <0xAUTHKEY>                       # какая версия file transfer у часов
python demo.py gpx-info <файл.gpx>                                 # проверка GPX без часов
python demo.py upload-gpx <MAC/UUID> <0xAUTHKEY> <файл.gpx> [имя]  # загрузить маршрут на часы
Ключ -v перед командой включает подробный лог:  python demo.py -v upload-gpx ...
"""
import asyncio, logging, os, sys
from zepp.gpxroute import parse_gpx, encode_route, ROUTE_URL


def route_from_gpx(path, name=None):
    gpx = parse_gpx(path)
    route_name = name or gpx.name or os.path.splitext(os.path.basename(path))[0]
    data, filename = encode_route(gpx.points, gpx.waypoints, route_name)
    return gpx, route_name, data, filename


async def main(args):
    cmd = args[0] if args else ""
    if cmd == "scan":
        from zepp.ble import scan
        for d in await scan():
            print(d.address, d.name)
    elif cmd == "battery":
        from zepp.ble import ZeppBle
        z = ZeppBle(args[1], args[2])
        await z.connect()
        print("authenticated ✓")
        print(await z.battery())
        await z.close()
    elif cmd == "ftinfo":
        from zepp.ble import ZeppBle
        z = ZeppBle(args[1], args[2])
        await z.connect()
        print("authenticated ✓")
        try:
            info = await z.file_transfer_info()
            print(info)
        finally:
            await z.close()
    elif cmd == "gpx-info":
        gpx, route_name, data, filename = route_from_gpx(args[1])
        print(f"имя маршрута : {route_name}")
        print(f"точек трека  : {len(gpx.points)}")
        print(f"путевых точек: {len(gpx.waypoints)}")
        print(f"файл для часов: {filename}, {len(data)} байт")
    elif cmd == "upload-gpx":
        from zepp.ble import ZeppBle
        gpx, route_name, data, filename = route_from_gpx(args[3], args[4] if len(args) > 4 else None)
        print(f"маршрут «{route_name}»: {len(gpx.points)} точек, {len(gpx.waypoints)} путевых, "
              f"{len(data)} байт -> {filename}")
        z = ZeppBle(args[1], args[2])
        await z.connect()
        print("authenticated ✓")
        last = {"p": -1}

        def progress(done):
            pct = done * 100 // len(data)
            if pct // 10 != last["p"] // 10 or done >= len(data):
                last["p"] = pct
                print(f"  отправлено {pct}%")

        try:
            await z.upload_file(ROUTE_URL, filename, data, progress)
            print("маршрут загружен ✓  (смотрите в меню маршрутов на часах)")
        finally:
            await z.close()
    else:
        print(__doc__)


if __name__ == "__main__":
    argv = sys.argv[1:]
    verbose = "-v" in argv
    argv = [a for a in argv if a != "-v"]
    logging.basicConfig(level=logging.DEBUG if verbose else logging.WARNING,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s")
    asyncio.run(main(argv))
