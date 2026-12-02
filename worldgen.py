import pygame
import sys
import math
import random
import functools

pygame.init()

display = pygame.display.set_mode((640, 480), pygame.RESIZABLE)
clock = pygame.time.Clock()

@functools.cache
def coordstoseed(x, y, slug):
  return (0xfa25ecb78d5da178 * slug + 0x95d953d9b6d7b31d * x + 0x922e70ca7043d447 * y) & ((2 << 64) - 1)

rand = random.Random()
def gridrandseed(x, y, slug):
  rand.seed(coordstoseed(x, y, slug = slug))

@functools.cache
def gridrandvec(x, y, slug):
  gridrandseed(x, y, slug = slug)
  return rand.uniform(-1, 1), rand.uniform(-1, 1)

@functools.cache
def gridrandpos(x, y, slug):
  gridrandseed(x, y, slug = slug)
  return rand.uniform(0, 1), rand.uniform(0, 1)

@functools.cache
def gridrand(x, y, slug):
  gridrandseed(x, y, slug = slug)
  return rand.random()

# try to keep points away from each other
@functools.cache
def gridrandpos2(x, y, slug):
  margin = 0.3
  kick = 0.4
  px,py = gridrandpos(x, y, slug = slug)
  if px < margin and 1 - gridrandpos(x - 1, y, slug = slug)[0] < margin:
    px += kick
  if 1 - px < margin and gridrandpos(x + 1, y, slug = slug)[0] < margin:
    px -= kick
  if py < margin and 1 - gridrandpos(x, y - 1, slug = slug)[1] < margin:
    py += kick
  if 1 - py < margin and gridrandpos(x, y + 1, slug = slug)[1] < margin:
    py -= kick
  return px, py

def smoothstep(v):
  return (3 - 2 * v) * v * v

def dot(v1, v2):
  x1,y1 = v1
  x2,y2 = v2
  return x1 * x2 + y1 * y2

def dist(v1, v2):
  x1,y1 = v1
  x2,y2 = v2
  dx = x2 - x1
  dy = y2 - y1
  return math.sqrt(dx * dx + dy * dy)

@functools.cache
def perlin(x, y, slug):
  gx,gy = math.floor(x), math.floor(y)
  v = 0
  for ix in (gx, gx + 1):
    for iy in (gy, gy + 1):
      grad = gridrandvec(ix, iy, slug = slug)
      value = dot((x - ix, y - iy), grad)
      weight = smoothstep(1 - abs(x - ix)) * smoothstep(1 - abs(y - iy))
      v += value * weight
  return v

@functools.cache
def worley(x, y, slug):
  d = 4
  gx,gy = math.floor(x), math.floor(y)
  for ix in (gx - 1, gx, gx + 1):
    for iy in (gy - 1, gy, gy + 1):
      d = min(d, dist((x - ix, y - iy), gridrandpos(ix, iy, slug = slug)))
  return d

@functools.cache
def worley2(x, y, slug):
  d = 4
  gx,gy = math.floor(x), math.floor(y)
  for ix in (gx - 1, gx, gx + 1):
    for iy in (gy - 1, gy, gy + 1):
      d = min(d, dist((x - ix, y - iy), gridrandpos2(ix, iy, slug = slug)))
  return d

@functools.cache
def worley3(x, y, slug):
  d = 1
  gx,gy = math.floor(x), math.floor(y)
  for ix in (gx - 1, gx, gx + 1):
    for iy in (gy - 1, gy, gy + 1):
      if gridrand(ix, iy, slug = slug) < 0.1:
        d = min(d, dist((x - ix, y - iy), gridrandpos2(ix, iy, slug = slug)))
  return d

def generate(x, y):
  x /= 1
  y /= 1
  v = worley3(x / 10, y / 10, slug = 0)
  return v * 3

colors = [
  (0, 0, 0),
  (255, 0, 0),
  (0, 0, 255),
  (0, 255, 0),
]

s = 3

# # worley noise, but points close to each other are pushed apart
# def generate(x, y):
#   x /= 1
#   y /= 1
#   v = worley2(x / 20, y / 20, slug = 0)
#   v = min(v, abs(x / 20 - round(x / 20)) * 10, abs(y / 20 - round(y / 20)) * 10)
#   return v * 3
#
# while True:
#   for event in pygame.event.get():
#     if event.type == pygame.QUIT:
#       sys.exit()
#   display.fill((255, 255, 255))
#   for x in range(640 // s + 1):
#     for y in range(480 // s + 1):
#       pygame.draw.rect(display, colors[math.floor(generate(x + 500, y + 500)) % len(colors)], ((x * s, y * s, 5, 5)))
#   for xi in range(int(640 / s / 20) + 1):
#     for yi in range(int(480 / s / 20) + 1):
#       x = xi * s * 20
#       y = yi * s * 20
#       pygame.draw.rect(display, (255, 255, 0), (x, y, s * 20, s * 20), width = 1)
#       x1,y1 = gridrandpos(xi + 25, yi + 25, slug = 0)
#       x1 = x + x1 * 20 * s
#       y1 = y + y1 * 20 * s
#       pygame.draw.circle(display, (255, 255, 0), (x1, y1), s)
#       x2,y2 = gridrandpos2(xi + 25, yi + 25, slug = 0)
#       x2 = x + x2 * 20 * s
#       y2 = y + y2 * 20 * s
#       pygame.draw.circle(display, (0, 255, 0), (x2, y2), s)
#   for xi in range(50):
#     for yi in range(50):
#       x2,y2 = gridrandpos2(xi, yi, slug = 0)
#       pygame.draw.circle(display, (255, 255, 255), (x2 * 20 * s, y2 * 20 * s), 1)
#       pygame.draw.circle(display, (255, 255, 255), (x2 * 20 * s, y2 * 20 * s), 1)
#   pygame.display.flip()
#   clock.tick(60)

while True:
  for event in pygame.event.get():
    if event.type == pygame.QUIT:
      sys.exit()
  display.fill((255, 255, 255))
  for x in range(640 // s + 1):
    for y in range(480 // s + 1):
      pygame.draw.rect(display, colors[math.floor(generate(x + 500, y + 500)) % len(colors)], ((x * s, y * s, 5, 5)))
  for xi in range(int(640 / s / 10) + 1):
    for yi in range(int(480 / s / 10) + 1):
      x = xi * s * 10
      y = yi * s * 10
      pygame.draw.rect(display, (255, 255, 0), (x, y, s * 10, s * 10), width = 1)
  pygame.display.flip()
  clock.tick(60)