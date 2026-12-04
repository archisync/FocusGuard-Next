"""Reproducible, dependency-free shield icons for the native resource bundle."""
from pathlib import Path
import struct


def inside(x, y, points):
    hit = False
    for i, (a, b) in enumerate(points):
        c, d = points[i - 1]
        if (b > y) != (d > y) and x < (c - a) * (y - b) / (d - b) + a:
            hit = not hit
    return hit


def distance(x, y, a, b, c, d):
    t = max(0, min(1, ((x-a)*(c-a)+(y-b)*(d-b))/((c-a)**2+(d-b)**2)))
    return ((x-a-t*(c-a))**2+(y-b-t*(d-b))**2)**.5


def bitmap(size, test):
    shape = [(0.50, 0.04), (0.91, 0.20), (0.87, 0.58), (0.76, 0.79), (0.5, 0.96), (0.24, 0.79), (0.13, 0.58), (0.09, 0.20)]
    pixels = bytearray()
    # Production and test share the sky-blue brand. Only the small T badge differs.
    color = (2, 132, 199)
    for y in range(size-1, -1, -1):
        for x in range(size):
            r = g = b = a = 0
            for sy in range(3):
                for sx in range(3):
                    xx, yy = (x+(sx+.5)/3)/size, (y+(sy+.5)/3)/size
                    badge = test and .60 < xx < .95 and .65 < yy < .96
                    if not inside(xx, yy, shape) and not badge:
                        continue
                    rr, gg, bb = color
                    if min(distance(xx, yy, .29, .46, .45, .62), distance(xx, yy, .45, .62, .73, .33)) < .052:
                        rr = gg = bb = 255
                    if badge:
                        rr, gg, bb = (251, 191, 36)
                        if xx < .616 or xx > .934 or yy < .666 or yy > .944:
                            rr, gg, bb = (180, 116, 13)
                        if (.659 < xx < .891 and .710 < yy < .749) or (.752 < xx < .796 and .733 < yy < .901):
                            rr, gg, bb = (89, 53, 5)
                    r += rr; g += gg; b += bb; a += 255
            alpha = a//9
            if a:
                count = a/255
                pixels.extend((int(b/count), int(g/count), int(r/count), alpha))
            else:
                pixels.extend((0, 0, 0, 0))
    mask = bytes(((size+31)//32)*4*size)
    return struct.pack('<IiiHHIIiiII', 40, size, size*2, 1, 32, 0, len(pixels), 0, 0, 0, 0) + pixels + mask


def create(name, test):
    sizes = [16, 24, 32, 48, 64, 128, 256]
    blobs = [bitmap(size, test) for size in sizes]
    offset = 6+16*len(sizes)
    header = struct.pack('<HHH', 0, 1, len(sizes))
    for size, blob in zip(sizes, blobs):
        header += struct.pack('<BBBBHHII', size if size < 256 else 0, size if size < 256 else 0, 0, 0, 1, 32, len(blob), offset)
        offset += len(blob)
    Path(__file__).with_name(name).write_bytes(header+b''.join(blobs))


if __name__ == '__main__':
    create('focusguard.ico', False)
    create('focusguard_test.ico', True)
