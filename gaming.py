import pygame
import sys
import collections
import math

class Pos(collections.namedtuple('Pos', ['x', 'y'])):
  @staticmethod
  def new(*p):
    match p:
      case [[x, y]]:
        return Pos(x, y)
      case [x, y]:
        return Pos(x, y)
    raise ValueError("unsupported Pos initialization")

  def __add__(self, that):
    x,y = self
    match that:
      case Vec(x = dx, y = dy) | (dx, dy):
        return Pos(x + dx, y + dy)
    return NotImplemented

  def __sub__(self, that):
    x,y = self
    match that:
      case Vec(x = dx, y = dy) | (dx, dy):
        return Pos(x - dx, y - dy)
      case Pos(x = x2, y = y2):
        return Vec(x - x2, y - y2)
    return NotImplemented

  @staticmethod
  def lerp(t, a, b):
    return Pos(*(Vec(*a) * (1 - t) + Vec(*b) * t))

class Vec(collections.namedtuple('Vec', ['x', 'y'])):
  @staticmethod
  def new(*p):
    match p:
      case [[x, y]]:
        return Vec(x, y)
      case [x, y]:
        return Vec(x, y)
    raise ValueError("unsupported Vec initialization")

  def __add__(self, that):
    x,y = self
    match that:
      case Vec(x = dx, y = dy):
        return Vec(x + dx, y + dy)
      case Pos(x = x2, y = y2):
        return Pos(x + x2, y + y2)
    return NotImplemented

  def __sub__(self, that):
    x,y = self
    match that:
      case Vec(x = dx, y = dy):
        return Vec(x - dx, y - dy)
    return NotImplemented

  def __mul__(self, that):
    x,y = self
    match that:
      case float():
        return Vec(x * that, y * that)
    return NotImplemented

  def __truediv__(self, that):
    return self * (1 / that)

  def __neg__(self):
    return -1 * self

  def round(self):
    return Vec(round(self.x), round(self.y))

  def floor(self):
    return Vec(math.floor(self.x), math.floor(self.y))

class Player:
  def __init__(self, pos):
    self.pos = Pos.new(pos)
    self.vel = Vec.new(0, 0)

  def update(self):
    self.pos += self.vel
    xv,yv = self.vel
    xv = 2 * ((pygame.K_RIGHT in keyspressed) - (pygame.K_LEFT in keyspressed))
    if pygame.K_UP in framepressed:
      yv = -6
    else:
      yv += 0.2
    self.vel = Vec(xv, yv)

  def draw(self, camera):
    camera.rect((0, 0, 0), self.pos, (20, 20))

class Camera:
  def __init__(self, display):
    self.display = display
    self.pos = Vec(0, 0)

  def rect(self, color, pos, size):
    pygame.draw.rect(self.display, color, (Pos(0, 0) - self.pos.round() + Vec.new(pos), size))

  def bounds(self):
    return pygame.Rect(self.pos, self.display.size)

class Chunk:
  def __init__(self, pos):
    self.pos = Pos.new(pos)

class World:
  def __init__(self):
    self.chunks = {}

  def genchunk(self, pos):
    cx,cy = pos
    if (cx, cy) not in self.chunks:
      self.chunks[(cx, cy)] = [[(i * 17 + j * 12 + i * j * 5 + i * i * i * j * 18 + i * j * j * 51) & 0b10000100 == 0 for i in range(cx * 16, cx * 16 + 16)] for j in range(cy * 16, cy * 16 + 16)]

  def cbounds(self, pos):
    cx,cy = pos
    return pygame.Rect((cx * 16 * 16, cy * 16 * 16), (16 * 16, 16 * 16))

  def cpos(self, pos):
    cx,cy = (Vec.new(pos) / 16 / 16).floor()
    return Pos(cx, cy)

  def draw(self, camera):
    cambounds = camera.bounds()
    cx1,cy1 = self.cpos(cambounds.topleft)
    cx2,cy2 = self.cpos(cambounds.bottomright)
    for cx in range(cx1, cx2 + 1):
      for cy in range(cy1, cy2 + 1):
        if (cx, cy) in self.chunks:
          chunk = self.chunks[(cx, cy)]
          for tx in range(0, 16):
            for ty in range(0, 16):
              tile = chunk[ty][tx]
              colors = {0: None, 1: (0, 0, 0)}
              if colors[tile] is not None:
                camera.rect(colors[tile], ((cx * 16 + tx) * 16, (cy * 16 + ty) * 16), (16, 16))
  
  def genfrom(self, pos):
    cx,cy = self.cpos(pos)
    for dx in range(-2, 2 + 1):
      for dy in range(-2, 2 + 1):
        self.genchunk((cx + dx, cy + dy))

pygame.init()

display = pygame.display.set_mode((640, 480), pygame.RESIZABLE)
clock = pygame.time.Clock()
camera = Camera(display)
player = Player((100, 100))
world = World()

keyspressed = set()

while True:
  framepressed = set()
  for event in pygame.event.get():
    if event.type == pygame.QUIT:
      sys.exit()
    if event.type == pygame.KEYDOWN:
      keyspressed.add(event.key)
      framepressed.add(event.key)
    if event.type == pygame.KEYUP:
      keyspressed.discard(event.key)

  if pygame.K_r in framepressed:
    player.pos = Pos(0, 0)
    player.vel = Vec(0, 0)
  if pygame.K_p in framepressed:
    print(f'player at ({float(player.pos.x):.2f}, {float(player.pos.y):.2f}) - velocity ({float(player.vel.x):.2f}, {float(player.vel.y):.2f})')
    print(f'{len(world.chunks)} chunks generated')

  player.update()
  camera.pos = Vec.new(player.pos) - Vec(320, 240)
  world.genfrom(player.pos)

  display.fill((255, 255, 255))
  player.draw(camera)
  world.draw(camera)
  camera.rect((0, 255, 0), (200, 200), (50, 50))

  pygame.display.flip()
  clock.tick(60)