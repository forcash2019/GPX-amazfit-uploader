"""Проверка конвертера GPX -> файл маршрута (без часов и Bluetooth)."""
import struct
from zepp.gpxroute import parse_gpx, encode_route, geodesic_distance, truncate_pad_string, Point, Waypoint

GPX = """<?xml version="1.0"?>
<gpx version="1.1" xmlns="http://www.topografix.com/GPX/1/1">
  <metadata><name>Тест</name></metadata>
  <wpt lat="55.7510" lon="37.6180"><ele>150</ele><name>Старт</name></wpt>
  <trk><name>trk</name><trkseg>
    <trkpt lat="55.7500" lon="37.6170"><ele>140.6</ele></trkpt>
    <trkpt lat="55.7510" lon="37.6180"><ele>150</ele></trkpt>
    <trkpt lat="55.7520" lon="37.6190"></trkpt>
  </trkseg></trk>
</gpx>""".encode("utf-8")

# 1. эталон Винсенти (Flinders Peak -> Buninyong)
d = geodesic_distance(-37.951033416667, 144.424867888889, -37.652821138889, 143.926495527778)
assert abs(d - 54972.271) < 0.01, d

# 2. разбор
g = parse_gpx(GPX)
assert g.name == "Тест" and len(g.points) == 3 and len(g.waypoints) == 1
assert g.points[2].alt == 0.0 and g.waypoints[0].name == "Старт"

# 3. структура файла
data, fn = encode_route(g.points, g.waypoints, "Тест", timestamp=1_700_000_000)
assert fn == "track_1700000000.dat"
assert len(data) == 92 + (8 + 68 * 1) + (8 + 14 * 3), len(data)
u32 = lambda o: struct.unpack_from("<I", data, o)[0]
i32 = lambda o: struct.unpack_from("<i", data, o)[0]
assert (u32(0), u32(4), u32(8), u32(12)) == (0, 0x54, 1, 1_700_000_000)
assert i32(16) == int(55.7500 * 3_000_000) and i32(20) == int(55.7520 * 3_000_000)
assert i32(24) == int(37.6170 * 3_000_000) and i32(28) == int(37.6190 * 3_000_000)
assert (i32(32), i32(36)) == (0, 150)                         # minAlt (точка без ele -> 0), maxAlt
assert data[40:88].rstrip(b"\0").decode() == "Тест" and u32(88) == 0
assert (u32(92), u32(96)) == (2, 68) and u32(100) == 0x1A
wp_end = 92 + 8 + 68
assert (u32(wp_end), u32(wp_end + 4)) == (1, 14 * 3)
p0 = wp_end + 8
assert u32(p0) == 0                                           # дистанция до первой точки
dist1 = u32(p0 + 14)
assert abs(dist1 - geodesic_distance(55.75, 37.617, 55.751, 37.618)) < 1.0
assert struct.unpack_from("<H", data, p0 + 12)[0] == 140     # (int)140.6 = 140

# 4. отрицательные координаты -> дополнительный код, как (int) в Java
neg, _ = encode_route([Point(-33.5, -70.25, -5.0)], [], "s", timestamp=1)
assert struct.unpack_from("<i", neg, 16)[0] == int(-33.5 * 3_000_000)
assert struct.unpack_from("<i", neg, 32)[0] == -5

# 5. имя: максимум 47 байт, символ не режется пополам
nm = truncate_pad_string("я" * 40)
assert len(nm) == 48 and nm[47] == 0 and nm.rstrip(b"\0").decode() == "я" * 23

# 6. пустой GPX
try:
    encode_route([], [], "x")
    raise SystemExit("ожидалась ошибка")
except ValueError:
    pass
print("test_gpx OK: размер файла", len(data), "байт")
