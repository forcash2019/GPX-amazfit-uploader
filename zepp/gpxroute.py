"""
GPX -> файл маршрута Zepp OS (track_<время>.dat).

Порт Gadgetbridge ZeppOsGpxRouteFile (AGPLv3).  Формат (всё little-endian):

  заголовок (92 байта):
    u32 0 | u32 0x54 | u32 1 | u32 время(сек) |
    i32 minLat*3e6 | i32 maxLat*3e6 | i32 minLon*3e6 | i32 maxLon*3e6 |
    i32 minAlt | i32 maxAlt | имя (48 байт, UTF-8, добито нулями) | u32 0
  если есть путевые точки (wpt):
    u32 2 | u32 N*68 | N раз: u32 0x1a, i32 lat, i32 lon, i32 alt, имя(48), u32 0
  точки трека:
    u32 1 | u32 N*14 | N раз: u32 накопленная_дистанция_м, i32 lat, i32 lon, u16 alt
"""
from __future__ import annotations

import math
import struct
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

COORD_MULTIPLIER = 3_000_000.0
ROUTE_URL = "sport://file_transfer?appId=7073283073&params={}"
NAME_BYTES = 48


@dataclass
class Point:
    lat: float
    lon: float
    alt: float = 0.0          # нет <ele> в GPX -> 0


@dataclass
class Waypoint(Point):
    name: str = ""


@dataclass
class GpxData:
    name: Optional[str] = None
    points: List[Point] = field(default_factory=list)
    waypoints: List[Waypoint] = field(default_factory=list)


# --------------------------------------------------------------------------
# Разбор GPX
# --------------------------------------------------------------------------
def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child_text(elem, name: str) -> Optional[str]:
    for c in elem:
        if _local(c.tag) == name and c.text:
            return c.text.strip()
    return None


def _point(elem) -> Point:
    ele = _child_text(elem, "ele")
    return Point(float(elem.attrib["lat"]), float(elem.attrib["lon"]), float(ele) if ele else 0.0)


def parse_gpx(source) -> GpxData:
    """source: путь к файлу, файловый объект или bytes."""
    if isinstance(source, (bytes, bytearray)):
        root = ET.fromstring(bytes(source))
    else:
        root = ET.parse(source).getroot()

    trkpts, rtepts, wpts = [], [], []
    name = None
    for el in root.iter():
        tag = _local(el.tag)
        if tag == "trkpt":
            trkpts.append(_point(el))
        elif tag == "rtept":
            rtepts.append(_point(el))
        elif tag == "wpt":
            p = _point(el)
            wpts.append(Waypoint(p.lat, p.lon, p.alt, _child_text(el, "name") or ""))
        elif tag in ("metadata", "trk", "rte") and name is None:
            name = _child_text(el, "name")

    return GpxData(name=name, points=trkpts or rtepts, waypoints=wpts)


# --------------------------------------------------------------------------
# Расстояние (Android Location.distanceTo считает по эллипсоиду WGS-84)
# --------------------------------------------------------------------------
def _haversine(lat1, lon1, lat2, lon2) -> float:
    r = 6371008.8
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(h))


def geodesic_distance(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Формулы Винсенти (обратная задача), WGS-84, метры."""
    if lat1 == lat2 and lon1 == lon2:
        return 0.0
    a = 6378137.0
    f = 1 / 298.257223563
    b = (1 - f) * a
    L = math.radians(lon2 - lon1)
    U1 = math.atan((1 - f) * math.tan(math.radians(lat1)))
    U2 = math.atan((1 - f) * math.tan(math.radians(lat2)))
    sinU1, cosU1, sinU2, cosU2 = math.sin(U1), math.cos(U1), math.sin(U2), math.cos(U2)
    lam = L
    for _ in range(200):
        sinLam, cosLam = math.sin(lam), math.cos(lam)
        sinSigma = math.sqrt((cosU2 * sinLam) ** 2 + (cosU1 * sinU2 - sinU1 * cosU2 * cosLam) ** 2)
        if sinSigma == 0:
            return 0.0
        cosSigma = sinU1 * sinU2 + cosU1 * cosU2 * cosLam
        sigma = math.atan2(sinSigma, cosSigma)
        sinAlpha = cosU1 * cosU2 * sinLam / sinSigma
        cos2Alpha = 1 - sinAlpha ** 2
        cos2SigmaM = cosSigma - 2 * sinU1 * sinU2 / cos2Alpha if cos2Alpha != 0 else 0.0
        C = f / 16 * cos2Alpha * (4 + f * (4 - 3 * cos2Alpha))
        prev = lam
        lam = L + (1 - C) * f * sinAlpha * (
            sigma + C * sinSigma * (cos2SigmaM + C * cosSigma * (-1 + 2 * cos2SigmaM ** 2)))
        if abs(lam - prev) < 1e-12:
            break
    else:
        return _haversine(lat1, lon1, lat2, lon2)      # почти антиподы
    u2 = cos2Alpha * (a * a - b * b) / (b * b)
    A = 1 + u2 / 16384 * (4096 + u2 * (-768 + u2 * (320 - 175 * u2)))
    B = u2 / 1024 * (256 + u2 * (-128 + u2 * (74 - 47 * u2)))
    dSigma = B * sinSigma * (cos2SigmaM + B / 4 * (
        cosSigma * (-1 + 2 * cos2SigmaM ** 2)
        - B / 6 * cos2SigmaM * (-3 + 4 * sinSigma ** 2) * (-3 + 4 * cos2SigmaM ** 2)))
    return b * A * (sigma - dSigma)


# --------------------------------------------------------------------------
# Кодирование
# --------------------------------------------------------------------------
def _u32(v: int) -> bytes:
    return struct.pack("<I", v & 0xFFFFFFFF)


def _u16(v: int) -> bytes:
    return struct.pack("<H", v & 0xFFFF)


def _coord(v: float) -> bytes:
    return _u32(int(v * COORD_MULTIPLIER))          # int() усекает к нулю, как (int) в Java


def truncate_pad_string(s: str) -> bytes:
    """48 байт: UTF-8, не больше 47 байт (не режем символ посередине), добито нулями."""
    b = (s or "").encode("utf-8")[:47].decode("utf-8", "ignore").encode("utf-8")
    return b + b"\x00" * (NAME_BYTES - len(b))


def encode_route(points, waypoints, track_name: str, timestamp: Optional[int] = None) -> Tuple[bytes, str]:
    """Возвращает (байты файла, имя файла 'track_<время>.dat')."""
    if not points:
        raise ValueError("В GPX нет точек трека (trkpt/rtept)")
    ts = int(time.time()) if timestamp is None else int(timestamp)

    lats = [p.lat for p in points]
    lons = [p.lon for p in points]
    alts = [p.alt for p in points]

    out = bytearray()
    out += _u32(0) + _u32(0x54) + _u32(1) + _u32(ts)
    out += _coord(min(lats)) + _coord(max(lats)) + _coord(min(lons)) + _coord(max(lons))
    out += _u32(int(min(alts))) + _u32(int(max(alts)))
    out += truncate_pad_string(track_name) + _u32(0)

    if waypoints:
        out += _u32(2) + _u32(len(waypoints) * 68)
        for w in waypoints:
            out += _u32(0x1A) + _coord(w.lat) + _coord(w.lon) + _u32(int(w.alt))
            out += truncate_pad_string(w.name) + _u32(0)

    out += _u32(1) + _u32(len(points) * 14)
    total = 0.0
    prev = points[0]
    for p in points:
        total += geodesic_distance(prev.lat, prev.lon, p.lat, p.lon)
        out += _u32(int(total)) + _coord(p.lat) + _coord(p.lon) + _u16(int(p.alt))
        prev = p

    return bytes(out), f"track_{ts}.dat"
